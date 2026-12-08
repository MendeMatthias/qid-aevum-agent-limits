// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Shake} from "./Shake.sol";

/// @title MLDSA
/// @notice On-chain verification of ML-DSA signatures (FIPS 204, "pure" mode with a context
///         string) for the ML-DSA-44 and ML-DSA-65 parameter sets, in Solidity.
/// @dev Written from FIPS 204 (August 2024) for this repository. Algorithm numbers in comments
///      refer to that standard. The parameter set is chosen by the public key length:
///        1312 bytes -> ML-DSA-44 (the qID key type), 1952 bytes -> ML-DSA-65 (the parameter
///        set of QDay's planned Phase 2 precompile).
///      Polynomials live in memory as 256 words, one coefficient in [0, q) per 32-byte word.
library MLDSA {
    uint256 internal constant Q = 8380417;
    uint256 internal constant N_INV = 8347681; // 256^-1 mod q

    /// @dev zetas[m] = 1753^BitRev8(m) mod q, 4 bytes each, big-endian (FIPS 204 Appendix B).
    bytes internal constant ZETAS =
        hex"0000000100495e020039756700396569004f062b0053df73004fe033004f066b0076b1ae00360dd50028edb000207fe4003972830070894a00088192006d3dc8004c72940041e0b40028a3d20066528a004a18a700794034000a52ee006b7d81004e9f1d001a2877002571df001649ee007611bd00492bb7002af6970022d8d50036f72a0030911e0029d13f004926730050685f002010a2003887f70011b2c3000603a4000e2bed0010b72c004a5f35001f9d1500428cd4003177f40020e61200341c1d001ad873007366810049553f003952f60062564a0065ad0500439a1c0053aa5f0030b62200087f38003b0e6d002c83da001c496e00330e2b001c5b70002ee3f100137eb90057a930003ac6ef003fd54c004eb2ea00503ee1007bb175002648b4001ef256001d90a20045a6d4002ae59b0052589c006ef1f5003f72880017510200075d59001187ba0052aca900773e9e000296d8002592ec004cff1200404ce8004aa582001e54e6004f16c1001a7e790003978f004e48170031b859005884cc001b4827005b63d0005d787a0035225e00400c7e006c09d1005bd532006bc4d300258ecb002e534c00097a6c003b8820006d285c002ca4f800337caa0014b2a0005585360028f1860055795d004af67000234a860075e8260078de660005528c007adf59000f6e17005bf3da00459b7e00628b34005dbecb001a9e7b000006d9006257c500574b3c0069a8ef002898380064b5fe007ef8f5002a4e7800120a23000154a80009b7ff00435e8700437ff8005cd5b4004dc04e004728af007f735d000c8d0d000f66d5005a6d800061ab9800185d9600437f310046829800662960004bd5790028de0600465d8d0049b0e30009b434007c0db3005a68b000409ba90064d3d50021762a0065859100246e390048c39b007bc759004f585900392db2002309230012eb6700454df20030c31c002854240013232e007faf80002dbfcb00022a0b007e832c0026587a006b337500095b76006be1cc005e061e0078e00d00628c37003da604004ae53c001f1d68006330bb007361b8005ea06c00671ac700201fc6005ba4ff0060d7720008f201006de02400080e6d0056038e00695688001e6d3e002603bd006a9dfa0007c017006dbfd40074d0bd0063e1e300519573007ab60d002867ba002decd40058018c003f4cf5000b700900427e23003cbd370027333300673957001a4b5d00196926001ef2060011c14e004c76c8003cf42f007fb19a006af66c002e1669003352d6000347600008526000741e78002f6316006f0a110007c0f100776d0b000d1ff000345824000223d40068c559005e8885002faa320023fc65005e69420051e0ed0065adb3002ca5e60079e1fe007b40640035e1dd00433aac00464ade001cfe140073f1ce0010170e0074b6d7";

    struct Params {
        uint256 k;
        uint256 l;
        uint256 tau;
        uint256 ctLen; // lambda / 4: bytes of the commitment hash c~
        uint256 gamma1;
        uint256 zBits; // bitlen(gamma1 - 1) + 1
        uint256 gamma2;
        uint256 beta; // tau * eta
        uint256 omega;
        uint256 w1Bits; // bitlen((q - 1) / (2 gamma2) - 1)
        uint256 pkLen;
        uint256 sigLen;
    }

    function params44() internal pure returns (Params memory) {
        return Params(4, 4, 39, 32, 1 << 17, 18, 95232, 78, 80, 6, 1312, 2420);
    }

    function params65() internal pure returns (Params memory) {
        return Params(6, 5, 49, 48, 1 << 19, 20, 261888, 196, 55, 4, 1952, 3309);
    }

    // ------------------------------------------------------------------------------------
    // Public entry points
    // ------------------------------------------------------------------------------------

    /// @notice ML-DSA.Verify(pk, M, sigma, ctx) (Algorithm 3).
    /// @return ok true only for a valid signature; malformed input returns false, never reverts.
    function verify(bytes memory pk, bytes memory message, bytes memory ctx, bytes memory sig)
        internal
        pure
        returns (bool ok)
    {
        if (ctx.length > 255) return false;
        Params memory p;
        if (pk.length == 1312) p = params44();
        else if (pk.length == 1952) p = params65();
        else return false;
        if (sig.length != p.sigLen) return false;
        // M' = IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx || M
        bytes memory mPrime = abi.encodePacked(uint8(0), uint8(ctx.length), ctx, message);
        return verifyInternal(p, pk, mPrime, sig);
    }

    /// @dev Signature parts after decoding (Algorithm 27, sigDecode), with z and c in NTT form.
    struct Decoded {
        uint256[] h; // hint, one 256-bit mask per row
        uint256 zhat; // l polynomials, NTT(z)
        uint256 chat; // NTT(c), c = SampleInBall(c~)
        bytes ctilde;
        uint256 zp; // zeta table
    }

    /// @dev Steps 1 to 3 of Algorithm 8: decode sigma, reject bad hints and ||z|| too large.
    function _decode(Params memory p, bytes memory sig) private pure returns (bool, Decoded memory d) {
        bytes memory zetas = ZETAS;
        uint256 sigp;
        uint256 zp;
        assembly ("memory-safe") {
            zp := add(zetas, 32)
            sigp := add(sig, 32)
        }
        d.zp = zp;
        d.h = new uint256[](p.k);
        if (!_unpackHints(sigp + p.ctLen + p.l * 32 * p.zBits, p.omega, p.k, d.h)) return (false, d);
        d.zhat = _alloc(p.l << 13);
        if (!_unpackZ(p, sigp + p.ctLen, d.zhat)) return (false, d);
        for (uint256 s; s < p.l; ++s) {
            _ntt(d.zhat + (s << 13), zp);
        }
        bytes memory ctilde = new bytes(p.ctLen);
        assembly ("memory-safe") {
            let n := mload(ctilde)
            for { let i := 0 } lt(i, n) { i := add(i, 32) } {
                mstore(add(add(ctilde, 32), i), mload(add(sigp, i)))
            }
        }
        d.ctilde = ctilde;
        d.chat = _sampleInBall(ctilde, p.tau);
        _ntt(d.chat, zp);
        return (true, d);
    }

    /// @notice ML-DSA.Verify_internal(pk, M', sigma) (Algorithm 8), self-contained: expands A
    ///         from rho with SHAKE128 during the call. About 17M gas (ML-DSA-44) or 29M (ML-DSA-65).
    function verifyInternal(Params memory p, bytes memory pk, bytes memory mPrime, bytes memory sig)
        internal
        pure
        returns (bool)
    {
        (bool ok, Decoded memory d) = _decode(p, sig);
        if (!ok) return false;
        // tr = H(pk, 64); mu = H(tr || M', 64)
        bytes memory mu = Shake.shake256(abi.encodePacked(Shake.shake256(pk, 64), mPrime), 64);
        // w'_approx = NTT^-1(A z^ - c^ t1^ 2^d), row by row; UseHint; w1Encode
        bytes memory w1 = new bytes(p.k * 32 * p.w1Bits);
        _computeW1(p, pk, d, w1);
        // c~' = H(mu || w1Encode(w1'), lambda/4)
        return keccak256(Shake.shake256(abi.encodePacked(mu, w1), p.ctLen)) == keccak256(d.ctilde);
    }

    // ------------------------------------------------------------------------------------
    // Expanded keys: the public-key-only part of Algorithm 8, computed once per key
    // ------------------------------------------------------------------------------------

    /// @notice Row r of the expanded key: A^[r][0..l-1] (ExpandA, already in NTT form) followed
    ///         by NTT(t1[r] * 2^d). Each coefficient takes 3 bytes, big-endian, so a row is
    ///         (l + 1) * 768 bytes. Depends only on the public key.
    function expandRow(Params memory p, bytes memory pk, uint256 r) internal pure returns (bytes memory row) {
        row = new bytes((p.l + 1) * 768);
        uint256 rowp;
        uint256 pkp;
        assembly ("memory-safe") {
            rowp := add(row, 32)
            pkp := add(pk, 32)
        }
        uint256 sp = Shake.init(Shake.RATE128);
        bytes memory seed = new bytes(34);
        assembly ("memory-safe") {
            mstore(add(seed, 32), mload(pkp))
            mstore8(add(seed, 65), r)
        }
        for (uint256 s; s < p.l; ++s) {
            assembly ("memory-safe") {
                mstore8(add(seed, 64), s)
            }
            Shake.reset(sp);
            Shake.absorbFinal(sp, seed);
            uint256 dst = rowp + s * 768;
            uint256 n;
            while (n < 256) {
                uint256 buf = Shake.squeezeBlock(sp);
                assembly ("memory-safe") {
                    for { let i := 0 } and(lt(i, 168), lt(n, 256)) { i := add(i, 3) } {
                        let x := shr(232, mload(add(buf, i)))
                        let z := or(or(shr(16, x), and(x, 0xff00)), shl(16, and(x, 0x7f)))
                        if lt(z, 8380417) {
                            let o := add(dst, mul(n, 3))
                            mstore8(o, shr(16, z))
                            mstore8(add(o, 1), and(shr(8, z), 0xff))
                            mstore8(add(o, 2), and(z, 0xff))
                            n := add(n, 1)
                        }
                    }
                }
            }
        }
        bytes memory zetas = ZETAS;
        uint256 zp;
        assembly ("memory-safe") {
            zp := add(zetas, 32)
        }
        uint256 t1 = _alloc(8192);
        _loadT1(pkp, r, t1);
        _ntt(t1, zp);
        uint256 tdst = rowp + p.l * 768;
        assembly ("memory-safe") {
            for { let n := 0 } lt(n, 256) { n := add(n, 1) } {
                let z := mload(add(t1, shl(5, n)))
                let o := add(tdst, mul(n, 3))
                mstore8(o, shr(16, z))
                mstore8(add(o, 1), and(shr(8, z), 0xff))
                mstore8(add(o, 2), and(z, 0xff))
            }
        }
    }

    /// @notice tr = H(pk, 64), the other public-key-only value.
    function keyHash(bytes memory pk) internal pure returns (bytes memory) {
        return Shake.shake256(pk, 64);
    }

    /// @notice Algorithm 8 using an expanded key (rows from expandRow, tr from keyHash).
    ///         Same result as verifyInternal; skips the ~90 to 170 Keccak permutations of ExpandA.
    function verifyExpanded(
        Params memory p,
        bytes[] memory rows,
        bytes memory tr,
        bytes memory mPrime,
        bytes memory sig
    ) internal pure returns (bool) {
        if (sig.length != p.sigLen || rows.length != p.k || tr.length != 64) return false;
        (bool ok, Decoded memory d) = _decode(p, sig);
        if (!ok) return false;
        bytes memory mu = Shake.shake256(abi.encodePacked(tr, mPrime), 64);
        bytes memory w1 = new bytes(p.k * 32 * p.w1Bits);
        uint256 acc = _alloc(8192);
        for (uint256 r; r < p.k; ++r) {
            bytes memory row = rows[r];
            if (row.length != (p.l + 1) * 768) return false;
            uint256 rowp;
            assembly ("memory-safe") {
                rowp := add(row, 32)
            }
            _rowProduct(p.l, rowp, d.zhat, d.chat, acc);
            _invNtt(acc, d.zp);
            _useHintAndPack(acc, d.h[r], p.gamma2, p.w1Bits, w1, r);
        }
        return keccak256(Shake.shake256(abi.encodePacked(mu, w1), p.ctLen)) == keccak256(d.ctilde);
    }

    /// @dev acc = sum_s A^[r][s] o z^[s] - c^ o t1^[r], from one packed expanded-key row.
    function _rowProduct(uint256 l, uint256 rowp, uint256 zhat, uint256 chat, uint256 acc) private pure {
        assembly ("memory-safe") {
            let q := 8380417
            for { let n := 0 } lt(n, 256) { n := add(n, 1) } {
                let off := shl(5, n)
                let src := add(rowp, mul(n, 3))
                let sum := 0
                for { let s := 0 } lt(s, l) { s := add(s, 1) } {
                    let a := shr(232, mload(add(src, mul(s, 768))))
                    sum := addmod(sum, mulmod(a, mload(add(add(zhat, shl(13, s)), off)), q), q)
                }
                let t := shr(232, mload(add(src, mul(l, 768))))
                sum := addmod(sum, sub(q, mulmod(t, mload(add(chat, off)), q)), q)
                mstore(add(acc, off), sum)
            }
        }
    }

    /// @dev t1[r] * 2^d into memory polynomial `t1` (pkDecode, Algorithm 23).
    function _loadT1(uint256 pkp, uint256 r, uint256 t1) private pure {
        uint256 base = pkp + 32 + r * 320;
        for (uint256 n; n < 256; ++n) {
            uint256 t = _bits(base, 10, n);
            assembly ("memory-safe") {
                mstore(add(t1, shl(5, n)), mulmod(t, 8192, 8380417))
            }
        }
    }

    // ------------------------------------------------------------------------------------
    // Building blocks
    // ------------------------------------------------------------------------------------

    function _alloc(uint256 bytes_) private pure returns (uint256 ptr) {
        assembly ("memory-safe") {
            ptr := mload(0x40)
            mstore(0x40, add(ptr, bytes_))
            // zero it: fresh memory above the free pointer may hold old data
            for { let i := 0 } lt(i, bytes_) { i := add(i, 32) } { mstore(add(ptr, i), 0) }
        }
    }

    /// @dev Reads coefficient n of width w bits from a little-endian bit stream at base.
    function _bits(uint256 base, uint256 w, uint256 n) private pure returns (uint256 v) {
        assembly ("memory-safe") {
            let o := mul(n, w)
            let x := shr(224, mload(add(base, shr(3, o))))
            x := or(or(shr(24, x), and(shr(8, x), 0xff00)), or(and(shl(8, x), 0xff0000), and(shl(24, x), 0xff000000)))
            v := and(shr(and(o, 7), x), sub(shl(w, 1), 1))
        }
    }

    /// @dev HintBitUnpack (Algorithm 21). Returns false where the standard returns "bottom".
    function _unpackHints(uint256 y, uint256 omega, uint256 k, uint256[] memory h) private pure returns (bool) {
        uint256 index;
        for (uint256 i; i < k; ++i) {
            uint256 end;
            assembly ("memory-safe") {
                end := byte(0, mload(add(y, add(omega, i))))
            }
            if (end < index || end > omega) return false;
            uint256 first = index;
            uint256 mask;
            while (index < end) {
                uint256 cur;
                uint256 prev;
                assembly ("memory-safe") {
                    cur := byte(0, mload(add(y, index)))
                    if index { prev := byte(0, mload(add(y, sub(index, 1)))) }
                }
                if (index > first && prev >= cur) return false;
                mask |= uint256(1) << cur;
                ++index;
            }
            h[i] = mask;
        }
        for (uint256 i = index; i < omega; ++i) {
            uint256 b;
            assembly ("memory-safe") {
                b := byte(0, mload(add(y, i)))
            }
            if (b != 0) return false;
        }
        return true;
    }

    /// @dev Unpacks z (BitUnpack(gamma1 - 1, gamma1), Algorithm 19) into zhat as values mod q,
    ///      rejecting ||z||_inf >= gamma1 - beta. Stored value v encodes z = gamma1 - v.
    function _unpackZ(Params memory p, uint256 zbase, uint256 zhat) private pure returns (bool) {
        uint256 g1 = p.gamma1;
        uint256 lo = p.beta; // need v > beta
        uint256 hi = 2 * g1 - p.beta; // and v < 2 gamma1 - beta
        uint256 w = p.zBits;
        uint256 polyBytes = 32 * w;
        for (uint256 s; s < p.l; ++s) {
            uint256 base = zbase + s * polyBytes;
            uint256 dst = zhat + (s << 13);
            for (uint256 n; n < 256; ++n) {
                uint256 v = _bits(base, w, n);
                if (v <= lo || v >= hi) return false;
                assembly ("memory-safe") {
                    mstore(add(dst, shl(5, n)), mod(sub(add(g1, 8380417), v), 8380417))
                }
            }
        }
        return true;
    }

    /// @dev NTT (Algorithm 41), in place.
    function _ntt(uint256 w, uint256 zp) private pure {
        assembly ("memory-safe") {
            let q := 8380417
            let m := 0
            for { let len := 128 } gt(len, 0) { len := shr(1, len) } {
                let step := shl(1, len)
                let off := shl(5, len)
                for { let start := 0 } lt(start, 256) { start := add(start, step) } {
                    m := add(m, 1)
                    let z := shr(224, mload(add(zp, shl(2, m))))
                    let end := add(w, shl(5, add(start, len)))
                    for { let pj := add(w, shl(5, start)) } lt(pj, end) { pj := add(pj, 32) } {
                        let pl := add(pj, off)
                        let t := mulmod(z, mload(pl), q)
                        let a := mload(pj)
                        mstore(pl, addmod(a, sub(q, t), q))
                        mstore(pj, addmod(a, t, q))
                    }
                }
            }
        }
    }

    /// @dev Inverse NTT (Algorithm 42), in place.
    function _invNtt(uint256 w, uint256 zp) private pure {
        assembly ("memory-safe") {
            let q := 8380417
            let m := 256
            for { let len := 1 } lt(len, 256) { len := shl(1, len) } {
                let step := shl(1, len)
                let off := shl(5, len)
                for { let start := 0 } lt(start, 256) { start := add(start, step) } {
                    m := sub(m, 1)
                    let z := sub(q, shr(224, mload(add(zp, shl(2, m)))))
                    let end := add(w, shl(5, add(start, len)))
                    for { let pj := add(w, shl(5, start)) } lt(pj, end) { pj := add(pj, 32) } {
                        let pl := add(pj, off)
                        let t := mload(pj)
                        let u := mload(pl)
                        mstore(pj, addmod(t, u, q))
                        mstore(pl, mulmod(z, addmod(t, sub(q, u), q), q))
                    }
                }
            }
            for { let i := 0 } lt(i, 8192) { i := add(i, 32) } {
                let a := add(w, i)
                mstore(a, mulmod(mload(a), 8347681, q))
            }
        }
    }

    /// @dev SampleInBall (Algorithm 29): a polynomial with tau coefficients in {-1, 1}.
    function _sampleInBall(bytes memory rho, uint256 tau) private pure returns (uint256 c) {
        c = _alloc(8192);
        uint256 sp = Shake.init(Shake.RATE256);
        Shake.absorbFinal(sp, rho);
        uint256 buf = Shake.squeezeBlock(sp);
        uint256 signs;
        assembly ("memory-safe") {
            // first 8 bytes, as a little-endian 64-bit integer
            let v := shr(192, mload(buf))
            v := or(and(shr(8, v), 0x00FF00FF00FF00FF), shl(8, and(v, 0x00FF00FF00FF00FF)))
            v := or(and(shr(16, v), 0x0000FFFF0000FFFF), shl(16, and(v, 0x0000FFFF0000FFFF)))
            signs := or(shr(32, v), shl(32, and(v, 0xFFFFFFFF)))
        }
        uint256 pos = 8;
        for (uint256 i = 256 - tau; i < 256; ++i) {
            uint256 j;
            while (true) {
                if (pos == Shake.RATE256) {
                    buf = Shake.squeezeBlock(sp);
                    pos = 0;
                }
                assembly ("memory-safe") {
                    j := byte(0, mload(add(buf, pos)))
                }
                ++pos;
                if (j <= i) break;
            }
            assembly ("memory-safe") {
                let pj := add(c, shl(5, j))
                mstore(add(c, shl(5, i)), mload(pj))
                mstore(pj, sub(1, mul(and(signs, 1), sub(1, 8380416)))) // 1 or q - 1
            }
            signs >>= 1;
        }
    }

    /// @dev Accumulates A[r][s] * zhat_s into acc, generating A[r][s] = RejNTTPoly(rho||s||r)
    ///      (Algorithm 30, ExpandA Algorithm 32) on the fly with SHAKE128, without storing A.
    function _accumulateA(uint256 sp, bytes memory seed, uint256 zhatS, uint256 acc) private pure {
        Shake.reset(sp);
        Shake.absorbFinal(sp, seed);
        uint256 n;
        while (n < 256) {
            uint256 buf = Shake.squeezeBlock(sp);
            assembly ("memory-safe") {
                let q := 8380417
                for { let i := 0 } and(lt(i, 168), lt(n, 256)) { i := add(i, 3) } {
                    let x := shr(232, mload(add(buf, i))) // b0 b1 b2, big-endian
                    // CoeffFromThreeBytes (Algorithm 14): b0 + 256 b1 + 65536 (b2 mod 128)
                    let z := or(or(shr(16, x), and(x, 0xff00)), shl(16, and(x, 0x7f)))
                    if lt(z, q) {
                        let off := shl(5, n)
                        let a := add(acc, off)
                        mstore(a, addmod(mload(a), mulmod(z, mload(add(zhatS, off)), q), q))
                        n := add(n, 1)
                    }
                }
            }
        }
    }

    /// @dev Step 5 of Algorithm 8 for every row r (self-contained mode), writing w1Encode(w1') into w1.
    function _computeW1(Params memory p, bytes memory pk, Decoded memory d, bytes memory w1) private pure {
        uint256 acc = _alloc(8192);
        uint256 t1 = _alloc(8192);
        uint256 sp = Shake.init(Shake.RATE128);
        bytes memory seed = new bytes(34);
        uint256 pkp;
        assembly ("memory-safe") {
            pkp := add(pk, 32)
            // seed = rho || s || r
            mstore(add(seed, 32), mload(pkp))
        }
        for (uint256 r; r < p.k; ++r) {
            assembly ("memory-safe") {
                for { let i := 0 } lt(i, 8192) { i := add(i, 32) } { mstore(add(acc, i), 0) }
                mstore8(add(seed, 65), r)
            }
            for (uint256 s; s < p.l; ++s) {
                assembly ("memory-safe") {
                    mstore8(add(seed, 64), s)
                }
                _accumulateA(sp, seed, d.zhat + (s << 13), acc);
            }
            _loadT1(pkp, r, t1);
            _ntt(t1, d.zp);
            uint256 chat = d.chat;
            assembly ("memory-safe") {
                let q := 8380417
                for { let i := 0 } lt(i, 8192) { i := add(i, 32) } {
                    let a := add(acc, i)
                    mstore(a, addmod(mload(a), sub(q, mulmod(mload(add(chat, i)), mload(add(t1, i)), q)), q))
                }
            }
            _invNtt(acc, d.zp);
            _useHintAndPack(acc, d.h[r], p.gamma2, p.w1Bits, w1, r);
        }
    }

    /// @dev UseHint (Algorithm 40) with Decompose (Algorithm 36), then SimpleBitPack of row r
    ///      into w1Encode (Algorithm 28).
    function _useHintAndPack(uint256 w, uint256 hmask, uint256 g2, uint256 wb, bytes memory out, uint256 r)
        private
        pure
    {
        assembly ("memory-safe") {
            let q := 8380417
            let twoG2 := shl(1, g2)
            let m := div(sub(q, 1), twoG2)
            let dst := add(add(out, 32), mul(r, mul(32, wb)))
            let bitAcc := 0
            let nb := 0
            for { let n := 0 } lt(n, 256) { n := add(n, 1) } {
                let rv := mload(add(w, shl(5, n)))
                // Decompose: r0 = r mod+- 2 gamma2, r1 = (r - r0) / (2 gamma2)
                let rem := mod(rv, twoG2)
                let r0pos := 0 // r0 > 0
                let hiPart := 0
                switch gt(rem, g2)
                case 1 { hiPart := add(rv, sub(twoG2, rem)) } // r0 = rem - 2 gamma2 < 0
                default {
                    hiPart := sub(rv, rem)
                    r0pos := gt(rem, 0)
                }
                let r1 := 0
                switch eq(hiPart, sub(q, 1))
                case 1 {
                    r1 := 0
                    r0pos := 0 // r0 - 1 < 0
                }
                default { r1 := div(hiPart, twoG2) }
                if and(shr(n, hmask), 1) {
                    switch r0pos
                    case 1 { r1 := mod(add(r1, 1), m) }
                    default { r1 := mod(add(r1, sub(m, 1)), m) }
                }
                // SimpleBitPack, little-endian bit order
                bitAcc := or(bitAcc, shl(nb, r1))
                nb := add(nb, wb)
                for {} iszero(lt(nb, 8)) {} {
                    mstore8(dst, and(bitAcc, 0xff))
                    dst := add(dst, 1)
                    bitAcc := shr(8, bitAcc)
                    nb := sub(nb, 8)
                }
            }
        }
    }
}
