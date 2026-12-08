// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {MLDSA} from "./mldsa/MLDSA.sol";

/// @title MLDSAPrecompileShim
/// @notice Answers calls in the format QDay documents for its planned Phase 2 ML-DSA precompile:
///           input  = abi.encode(bytes publicKey, bytes message, bytes signature)
///           output = abi.encode(bool valid)
///         so contracts written against that format can run on Aevum testnet today, then point
///         at the real precompile address when it is published.
/// @dev Self-contained (expands the key during the call): ~22M gas for ML-DSA-44, which fits a
///      30M-gas block. ML-DSA-65 (~37M gas) does not fit yet; use MLDSAKeyStore for it.
///      Empty context string, i.e. ML-DSA.Verify(pk, M, sigma, ctx = "").
contract MLDSAPrecompileShim {
    fallback(bytes calldata input) external returns (bytes memory) {
        (bytes memory pk, bytes memory message, bytes memory sig) = abi.decode(input, (bytes, bytes, bytes));
        return abi.encode(MLDSA.verify(pk, message, "", sig));
    }
}
