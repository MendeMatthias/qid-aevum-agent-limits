// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {MLDSA} from "./mldsa/MLDSA.sol";

/// @title MLDSAPrecompileShim
/// @notice Answers calls in the format QDay documents for its planned Phase 2 ML-DSA precompile:
///           input  = abi.encode(bytes publicKey, bytes message, bytes signature)
///           output = abi.encode(bool valid)
///         so contracts written against that format can run on Aevum testnet today, then point
///         at the real precompile address when it is published.
/// @dev Self-contained (expands the key during the call): about 17M gas for ML-DSA-44 and 29M gas
///      for ML-DSA-65, both under Aevum's 30M block gas limit. For repeated use of one key,
///      MLDSAKeyStore expands it once and then verifies for about 5M gas.
///      Empty context string, i.e. ML-DSA.Verify(pk, M, sigma, ctx = "").
contract MLDSAPrecompileShim {
    fallback(bytes calldata input) external returns (bytes memory) {
        (bytes memory pk, bytes memory message, bytes memory sig) = abi.decode(input, (bytes, bytes, bytes));
        return abi.encode(MLDSA.verify(pk, message, "", sig));
    }
}
