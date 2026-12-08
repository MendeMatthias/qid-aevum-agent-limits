// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {MLDSA} from "./mldsa/MLDSA.sol";
import {Blob} from "./mldsa/Blob.sol";
import {IPQVerifier} from "./interfaces/IPQVerifier.sol";

/// @title MLDSAKeyStore
/// @notice Registers ML-DSA public keys (FIPS 204, ML-DSA-44 or ML-DSA-65) and verifies
///         signatures against them on-chain.
///
///         Verifying from a bare public key needs ExpandA: about 90 (ML-DSA-44) to 170
///         (ML-DSA-65) Keccak permutations, 22M to 37M gas. That work depends only on the key,
///         so it is done once: anyone may call expandRow for each row, the contract computes the
///         row from the registered key itself (no trusted input), and stores it as bytecode.
///         After that, every verification costs a few million gas.
///
///         Nothing here is privileged. A key is identified by keccak256(publicKey).
contract MLDSAKeyStore is IPQVerifier {
    struct Key {
        uint8 set; // 44 or 65; 0 = unknown key
        uint8 rowsDone; // bit r set when row r is stored
        bool ready;
        address pk; // Blob with the public key
        address[] rows; // Blob per row of the expanded key
        bytes tr; // H(pk, 64)
    }

    mapping(bytes32 => Key) internal keys;

    event KeyRegistered(bytes32 indexed keyId, uint8 set);
    event RowExpanded(bytes32 indexed keyId, uint256 row, address blob);
    event KeyReady(bytes32 indexed keyId);

    error UnsupportedKey();
    error UnknownKey();
    error BadRow();
    error KeyNotExpanded();

    function _params(uint8 set) internal pure returns (MLDSA.Params memory) {
        return set == 44 ? MLDSA.params44() : MLDSA.params65();
    }

    /// @notice Registers a public key. Idempotent.
    function registerKey(bytes calldata pk) external returns (bytes32 keyId) {
        keyId = keccak256(pk);
        Key storage k = keys[keyId];
        if (k.set != 0) return keyId;
        uint8 set;
        if (pk.length == 1312) set = 44;
        else if (pk.length == 1952) set = 65;
        else revert UnsupportedKey();
        k.set = set;
        k.pk = Blob.write(pk);
        k.rows = new address[](_params(set).k);
        emit KeyRegistered(keyId, set);
    }

    /// @notice Computes row r of the expanded key from the registered key and stores it.
    ///         Permissionless: the result depends only on the public key.
    function expandRow(bytes32 keyId, uint256 r) external {
        Key storage k = keys[keyId];
        if (k.set == 0) revert UnknownKey();
        MLDSA.Params memory p = _params(k.set);
        if (r >= p.k) revert BadRow();
        if (k.rowsDone & (1 << r) != 0) return;
        address blob = Blob.write(MLDSA.expandRow(p, Blob.read(k.pk), r));
        k.rows[r] = blob;
        k.rowsDone |= uint8(1 << r);
        emit RowExpanded(keyId, r, blob);
        _tryFinish(keyId, k, p);
    }

    function _tryFinish(bytes32 keyId, Key storage k, MLDSA.Params memory p) internal {
        if (k.ready || k.rowsDone != (1 << p.k) - 1) return;
        k.tr = MLDSA.keyHash(Blob.read(k.pk));
        k.ready = true;
        emit KeyReady(keyId);
    }

    /// @notice ML-DSA.Verify(pk, message, signature, ctx) for a registered, expanded key.
    function verify(bytes32 keyId, bytes calldata message, bytes calldata ctx, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return _verify(keyId, message, ctx, signature);
    }

    /// @inheritdoc IPQVerifier
    function verify(bytes32 keyId, bytes calldata message, bytes calldata signature) external view returns (bool) {
        return _verify(keyId, message, "", signature);
    }

    function _verify(bytes32 keyId, bytes memory message, bytes memory ctx, bytes memory signature)
        internal
        view
        returns (bool)
    {
        Key storage k = keys[keyId];
        if (!k.ready) revert KeyNotExpanded();
        if (ctx.length > 255) return false;
        MLDSA.Params memory p = _params(k.set);
        bytes[] memory rows = new bytes[](p.k);
        for (uint256 r; r < p.k; ++r) {
            rows[r] = Blob.read(k.rows[r]);
        }
        bytes memory mPrime = abi.encodePacked(uint8(0), uint8(ctx.length), ctx, message);
        return MLDSA.verifyExpanded(p, rows, k.tr, mPrime, signature);
    }

    /// @notice Key status, for UIs and scripts.
    function keyInfo(bytes32 keyId)
        external
        view
        returns (uint8 set, uint8 rowsDone, uint256 rowCount, bool ready, address pkBlob)
    {
        Key storage k = keys[keyId];
        return (k.set, k.rowsDone, k.rows.length, k.ready, k.pk);
    }

    function publicKey(bytes32 keyId) external view returns (bytes memory) {
        return Blob.read(keys[keyId].pk);
    }
}
