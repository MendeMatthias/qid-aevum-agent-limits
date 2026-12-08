// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {KeccakF1600} from "./KeccakF1600.sol";

/// @title Shake
/// @notice SHAKE128 / SHAKE256 (FIPS 202) sponge over memory, built for ML-DSA verification.
/// @dev The EVM's KECCAK256 opcode cannot be used: SHAKE uses domain byte 0x1F (not 0x01)
///      and needs output of any length, so the permutation runs in KeccakF1600 instead.
///
///      A sponge is a memory block of 4 header words followed by the state and buffers:
///        [0] rate in bytes (168 for SHAKE128, 136 for SHAKE256)
///        [1] pointer to the 25-lane state
///        [2] pointer to 25 scratch lanes
///        [3] pointer to the output buffer (rate bytes + 32 bytes slack)
library Shake {
    uint256 internal constant RATE128 = 168;
    uint256 internal constant RATE256 = 136;

    function _alloc(uint256 bytes_) private pure returns (uint256 p) {
        assembly ("memory-safe") {
            p := mload(0x40)
            mstore(0x40, add(p, and(add(bytes_, 31), not(31))))
        }
    }

    /// @notice Allocates a fresh sponge with a zero state.
    function init(uint256 rate) internal pure returns (uint256 sp) {
        sp = _alloc(128);
        uint256 s = _alloc(800);
        uint256 b = _alloc(800);
        uint256 buf = _alloc(rate + 32);
        assembly ("memory-safe") {
            // zero the state (fresh memory may hold old data)
            for { let i := 0 } lt(i, 800) { i := add(i, 32) } { mstore(add(s, i), 0) }
            mstore(sp, rate)
            mstore(add(sp, 32), s)
            mstore(add(sp, 64), b)
            mstore(add(sp, 96), buf)
        }
    }

    /// @notice Resets the state of an existing sponge to zero, keeping its buffers.
    function reset(uint256 sp) internal pure {
        assembly ("memory-safe") {
            let s := mload(add(sp, 32))
            for { let i := 0 } lt(i, 800) { i := add(i, 32) } { mstore(add(s, i), 0) }
        }
    }

    /// @dev Reverses the byte order of a 64-bit value.
    function _bswap64(uint256 v) private pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := or(and(shr(8, v), 0x00FF00FF00FF00FF), shl(8, and(v, 0x00FF00FF00FF00FF)))
            r := or(and(shr(16, r), 0x0000FFFF0000FFFF), shl(16, and(r, 0x0000FFFF0000FFFF)))
            r := or(shr(32, r), shl(32, and(r, 0xFFFFFFFF)))
        }
    }

    /// @dev XORs one full block (rate bytes at `ptr`) into the state, then permutes.
    function _absorbBlock(uint256 sp, uint256 ptr) private pure {
        uint256 rate;
        uint256 s;
        uint256 b;
        assembly ("memory-safe") {
            rate := mload(sp)
            s := mload(add(sp, 32))
            b := mload(add(sp, 64))
        }
        uint256 lanes = rate >> 3;
        for (uint256 i; i < lanes; ++i) {
            uint256 v;
            assembly ("memory-safe") {
                v := shr(192, mload(add(ptr, shl(3, i))))
            }
            v = _bswap64(v);
            assembly ("memory-safe") {
                let a := add(s, shl(5, i))
                mstore(a, xor(mload(a), v))
            }
        }
        KeccakF1600.permute(s, b);
    }

    /// @notice Absorbs `len` bytes at memory `ptr` as the whole input, applies SHAKE padding
    ///         and runs the final permutation. The sponge is then ready to squeeze.
    function absorbFinal(uint256 sp, uint256 ptr, uint256 len) internal pure {
        uint256 rate;
        assembly ("memory-safe") {
            rate := mload(sp)
        }
        while (len >= rate) {
            _absorbBlock(sp, ptr);
            ptr += rate;
            len -= rate;
        }
        // last (possibly empty) block, zero padded: data || 0x1F || 0..0 || 0x80
        uint256 tmp = _alloc(rate + 32);
        assembly ("memory-safe") {
            for { let i := 0 } lt(i, add(rate, 32)) { i := add(i, 32) } { mstore(add(tmp, i), 0) }
            for { let i := 0 } lt(i, len) { i := add(i, 1) } {
                mstore8(add(tmp, i), byte(0, mload(add(ptr, i))))
            }
            mstore8(add(tmp, len), 0x1f)
            let last := add(tmp, sub(rate, 1))
            mstore8(last, or(byte(0, mload(last)), 0x80))
        }
        _absorbBlock(sp, tmp);
    }

    /// @notice Convenience: absorbs a whole `bytes` value.
    function absorbFinal(uint256 sp, bytes memory data) internal pure {
        uint256 ptr;
        assembly ("memory-safe") {
            ptr := add(data, 32)
        }
        absorbFinal(sp, ptr, data.length);
    }

    /// @notice Writes the next `rate` output bytes to the sponge buffer and returns its pointer.
    ///         The first call after absorbFinal returns the first block; each call permutes after
    ///         reading, so the next call returns the following block.
    function squeezeBlock(uint256 sp) internal pure returns (uint256 buf) {
        uint256 rate;
        uint256 s;
        uint256 b;
        assembly ("memory-safe") {
            rate := mload(sp)
            s := mload(add(sp, 32))
            b := mload(add(sp, 64))
            buf := mload(add(sp, 96))
        }
        uint256 lanes = rate >> 3;
        for (uint256 i; i < lanes; ++i) {
            uint256 v;
            assembly ("memory-safe") {
                v := mload(add(s, shl(5, i)))
            }
            v = _bswap64(v);
            assembly ("memory-safe") {
                // writes 32 bytes; the 24 trailing bytes are overwritten by the next lane
                // (the buffer has 32 bytes of slack for the last one)
                mstore(add(buf, shl(3, i)), shl(192, v))
            }
        }
        KeccakF1600.permute(s, b);
    }

    /// @notice One-shot SHAKE: returns `outLen` bytes of SHAKE(data).
    function shake(uint256 rate, bytes memory data, uint256 outLen) internal pure returns (bytes memory out) {
        uint256 sp = init(rate);
        absorbFinal(sp, data);
        out = new bytes(outLen);
        uint256 done;
        while (done < outLen) {
            uint256 buf = squeezeBlock(sp);
            uint256 n = outLen - done < rate ? outLen - done : rate;
            assembly ("memory-safe") {
                let dst := add(add(out, 32), done)
                for { let i := 0 } lt(i, n) { i := add(i, 32) } { mstore(add(dst, i), mload(add(buf, i))) }
            }
            done += n;
        }
        // The 32-byte copy may write up to 31 bytes past `out`, above the free memory pointer.
        // Nothing lives there yet and the next allocation does not rely on clean memory.
    }

    function shake128(bytes memory data, uint256 outLen) internal pure returns (bytes memory) {
        return shake(RATE128, data, outLen);
    }

    function shake256(bytes memory data, uint256 outLen) internal pure returns (bytes memory) {
        return shake(RATE256, data, outLen);
    }
}
