// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @notice What the spending vault needs from a post-quantum verifier: "is this a valid
///         signature by key keyId on message?" Today MLDSAKeyStore answers it in Solidity. When
///         QDay ships its Phase 2 ML-DSA precompile, an adapter that calls the precompile can
///         answer it instead, and vaults switch without changing their keys or grants.
interface IPQVerifier {
    function verify(bytes32 keyId, bytes calldata message, bytes calldata signature) external view returns (bool);
}
