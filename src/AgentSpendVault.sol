// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IPQVerifier} from "./interfaces/IPQVerifier.sol";

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

/// @title AgentSpendVault
/// @notice Holds a stablecoin (tUSD8 on Aevum testnet) for a human owner and lets AI agents
///         spend it only inside limits the owner signed with a post-quantum key.
///
///         The owner never needs an ECDSA key here. Every owner action (grant, revoke,
///         withdraw) is an ML-DSA signature (FIPS 204, e.g. a qID key) checked on-chain by
///         an IPQVerifier. The agent uses an ordinary EOA as a session key, and that key can
///         do exactly one thing: pay the payee the owner named, up to the limit, until expiry.
///
///         A stolen or prompt-injected agent key can lose at most what is left of one grant.
///         A forged or edited grant fails the ML-DSA check, so the agent cannot raise its own
///         limit or change the payee.
contract AgentSpendVault {
    /// @notice What the owner signs to let an agent spend.
    struct Grant {
        address agent; // the agent's session key (EOA) allowed to call pay()
        address payee; // the only address money can go to
        uint256 limit; // total the agent may spend under this grant (token units)
        uint256 maxPerPayment; // cap for one payment
        uint64 validUntil; // unix seconds
        uint64 nonce; // owner-chosen, makes each grant unique
        bytes32 purpose; // hash of a human-readable purpose, shown in UIs and events
    }

    struct GrantState {
        address agent;
        address payee;
        uint256 limit;
        uint256 maxPerPayment;
        uint256 spent;
        uint64 validUntil;
        bool revoked;
    }

    bytes32 public constant GRANT_TYPEHASH = keccak256("QID-AEVUM/AgentSpendGrant/v1");
    bytes32 public constant REVOKE_TYPEHASH = keccak256("QID-AEVUM/RevokeGrant/v1");
    bytes32 public constant WITHDRAW_TYPEHASH = keccak256("QID-AEVUM/Withdraw/v1");

    IERC20 public immutable token;
    IPQVerifier public immutable verifier;
    bytes32 public immutable ownerKeyId; // keccak256 of the owner's ML-DSA public key

    mapping(bytes32 => GrantState) public grants;
    mapping(uint64 => bool) public withdrawNonceUsed;

    event GrantActivated(
        bytes32 indexed grantId,
        address indexed agent,
        address indexed payee,
        uint256 limit,
        uint256 maxPerPayment,
        uint64 validUntil,
        bytes32 purpose
    );
    event Paid(bytes32 indexed grantId, address indexed payee, uint256 amount, uint256 spent, bytes32 memo);
    event GrantRevoked(bytes32 indexed grantId);
    event Withdrawn(address indexed to, uint256 amount, uint64 nonce);

    error BadPQSignature();
    error GrantExists();
    error UnknownGrant();
    error NotGrantAgent();
    error GrantExpired();
    error GrantIsRevoked();
    error ExceedsPerPayment(uint256 amount, uint256 maxPerPayment);
    error ExceedsLimit(uint256 amount, uint256 remaining);
    error ZeroAmount();
    error NonceUsed();
    error TransferFailed();

    constructor(IERC20 token_, IPQVerifier verifier_, bytes32 ownerKeyId_) {
        token = token_;
        verifier = verifier_;
        ownerKeyId = ownerKeyId_;
    }

    // ---------------------------------------------------------------- messages the owner signs

    /// @notice Bytes the owner signs (ML-DSA) to create a grant. Bound to this chain and vault.
    function grantMessage(Grant calldata g) public view returns (bytes memory) {
        return abi.encode(
            GRANT_TYPEHASH,
            block.chainid,
            address(this),
            g.agent,
            g.payee,
            g.limit,
            g.maxPerPayment,
            g.validUntil,
            g.nonce,
            g.purpose
        );
    }

    function grantId(Grant calldata g) public view returns (bytes32) {
        return keccak256(grantMessage(g));
    }

    function revokeMessage(bytes32 id) public view returns (bytes memory) {
        return abi.encode(REVOKE_TYPEHASH, block.chainid, address(this), id);
    }

    function withdrawMessage(address to, uint256 amount, uint64 nonce) public view returns (bytes memory) {
        return abi.encode(WITHDRAW_TYPEHASH, block.chainid, address(this), to, amount, nonce);
    }

    // ---------------------------------------------------------------- owner actions (PQ-signed)

    /// @notice Activates a grant. Anyone may submit it (usually the agent); only a valid ML-DSA
    ///         signature by the owner's key makes it count.
    function activate(Grant calldata g, bytes calldata ownerSig) external returns (bytes32 id) {
        bytes memory message = grantMessage(g);
        id = keccak256(message);
        if (grants[id].agent != address(0)) revert GrantExists();
        if (!verifier.verify(ownerKeyId, message, ownerSig)) revert BadPQSignature();
        if (g.validUntil <= block.timestamp) revert GrantExpired();
        grants[id] = GrantState(g.agent, g.payee, g.limit, g.maxPerPayment, 0, g.validUntil, false);
        emit GrantActivated(id, g.agent, g.payee, g.limit, g.maxPerPayment, g.validUntil, g.purpose);
    }

    /// @notice Revokes a grant at once. Owner-signed, so any relayer can submit it.
    function revoke(bytes32 id, bytes calldata ownerSig) external {
        GrantState storage s = grants[id];
        if (s.agent == address(0)) revert UnknownGrant();
        if (!verifier.verify(ownerKeyId, revokeMessage(id), ownerSig)) revert BadPQSignature();
        s.revoked = true;
        emit GrantRevoked(id);
    }

    /// @notice Moves funds out of the vault. Owner-signed.
    function withdraw(address to, uint256 amount, uint64 nonce, bytes calldata ownerSig) external {
        if (withdrawNonceUsed[nonce]) revert NonceUsed();
        if (!verifier.verify(ownerKeyId, withdrawMessage(to, amount, nonce), ownerSig)) revert BadPQSignature();
        withdrawNonceUsed[nonce] = true;
        if (!token.transfer(to, amount)) revert TransferFailed();
        emit Withdrawn(to, amount, nonce);
    }

    // ---------------------------------------------------------------- agent action (cheap)

    /// @notice The agent pays the grant's payee. No PQ verification here: the grant was
    ///         verified once at activation, so each payment costs about as much as a transfer.
    function pay(bytes32 id, uint256 amount, bytes32 memo) external {
        GrantState storage s = grants[id];
        if (s.agent == address(0)) revert UnknownGrant();
        if (msg.sender != s.agent) revert NotGrantAgent();
        if (s.revoked) revert GrantIsRevoked();
        if (block.timestamp >= s.validUntil) revert GrantExpired();
        if (amount == 0) revert ZeroAmount();
        if (amount > s.maxPerPayment) revert ExceedsPerPayment(amount, s.maxPerPayment);
        uint256 left = s.limit - s.spent;
        if (amount > left) revert ExceedsLimit(amount, left);
        s.spent += amount;
        emit Paid(id, s.payee, amount, s.spent, memo);
        if (!token.transfer(s.payee, amount)) revert TransferFailed();
    }

    /// @notice Convenience for funding: pulls tokens the caller approved.
    function deposit(uint256 amount) external {
        if (!token.transferFrom(msg.sender, address(this), amount)) revert TransferFailed();
    }

    function remaining(bytes32 id) external view returns (uint256) {
        GrantState storage s = grants[id];
        return s.limit - s.spent;
    }

    function balance() external view returns (uint256) {
        return token.balanceOf(address(this));
    }
}
