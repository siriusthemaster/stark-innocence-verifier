// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IInnocenceVerifier} from "./interfaces/IInnocenceVerifier.sol";

/// @title StarkInnocenceVerifier
/// @notice Hash-based FRI/STARK verifier for the Privacy Pools innocence statement, implementing the
///         proof-system-agnostic IInnocenceVerifier interface used by StealthInnocencePool.
/// @dev Public statement ABI, identical to the BN254 Groth16 verifier:
///        pubSignals = [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash].
///      Verification uses only Keccak-256 and modular arithmetic over the Goldilocks field
///      p = 2^64 - 2^32 + 1. No BN254 pairing, no elliptic curve, and none of the precompiles
///      0x06, 0x07 or 0x08 are used.
///
///      Parameters (prototype): trace length 256, blowup 8, evaluation domain 2048 on the coset 7 * <omega>,
///      32 FRI queries, 9 FRI folding rounds down to a constant (degree bound 512), 54 AIR constraints.
///      The AIR proves the innocence relation over a depth-4 Goldilocks Poseidon tree (alpha = 7):
///      precommitment = Poseidon(nullifier, secret), commitment = Poseidon(precommitment, value),
///      nullifierHash = Poseidon(nullifier), value = withdrawnValue, and commitment membership in both
///      the state tree (stateRoot) and the association tree (aspRoot). contextHash is bound as a
///      committed column equal to the public contextHash and is absorbed by the Fiat-Shamir transcript.
///
///      stateRoot, aspRoot, nullifierHash and withdrawnValue must be canonical Goldilocks elements (< p); otherwise verify returns false. contextHash may be any uint256.
///      Malformed proofs return false and never revert.
/// @notice PROTOTYPE ONLY (64-bit single Goldilocks element digests: ~1.25 * 2^32 birthday collision bound;
///         8 partial Poseidon2 rounds). Not suitable for production value without migrating to 4-element (256-bit) digests.
contract StarkInnocenceVerifier is IInnocenceVerifier {
    uint256 internal constant P = 0xFFFFFFFF00000001;
    uint256 internal constant N = 256;
    uint256 internal constant BLOWUP = 8;
    uint256 internal constant D = 2048;
    uint256 internal constant QUERIES = 32;
    uint256 internal constant FOLDS = 9;
    uint256 internal constant FINAL_LEN = 4;
    uint256 internal constant WIDTH = 21;
    uint256 internal constant PRE_WIDTH = 14;
    uint256 internal constant NCONS = 54;
    uint256 internal constant MAX_BATCH = 4;
    uint256 internal constant SHIFT = 7;
    /// @dev omega_2048 = 7^((p-1)/2048)
    uint256 internal constant OMEGA_D = 455906449640507599;
    /// @dev omega_256 = 7^((p-1)/256)
    uint256 internal constant OMEGA_N = 13797081185216407910;
    bytes32 public constant PREPROCESSED_ROOT = 0x4ee47980f7731e203bfe20be1d074c46ca13c693966a3994d3e35136d817b125;

    uint256 internal constant M00 = 12297829379609722881;
    uint256 internal constant M01 = 13835058052060938241;
    uint256 internal constant M02 = 14757395255531667457;
    uint256 internal constant M11 = 14757395255531667457;
    uint256 internal constant M12 = 15372286724512153601;
    uint256 internal constant M22 = 2635249152773512046;

    error InvalidBatch();

    /// @inheritdoc IInnocenceVerifier
    function verify(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool) {
        uint256[5][] memory s = new uint256[5][](1);
        s[0] = pubSignals;
        return _verify(proof, s);
    }

    /// @notice Alias of verify, for callers that use the verifyProof naming.
    function verifyProof(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool) {
        uint256[5][] memory s = new uint256[5][](1);
        s[0] = pubSignals;
        return _verify(proof, s);
    }

    /// @notice Verifies one batched FRI proof for several statements. Statements are bound in order.
    function verifyBatch(bytes calldata proof, uint256[5][] calldata pubSignals) external view returns (bool) {
        if (pubSignals.length == 0 || pubSignals.length > MAX_BATCH) return false;
        return _verify(proof, pubSignals);
    }

    // ------------------------------------------------------------------ memory reader
    struct Reader {
        uint256 ptr; // absolute memory pointer of proof start
        uint256 off;
        uint256 len;
        bool bad;
    }

    function _u8(Reader memory r) internal pure returns (uint256 v) {
        if (r.off + 1 > r.len) { r.bad = true; return 0; }
        uint256 p = r.ptr + r.off;
        assembly { v := shr(248, mload(p)) }
        r.off += 1;
    }

    function _u16(Reader memory r) internal pure returns (uint256 v) {
        if (r.off + 2 > r.len) { r.bad = true; return 0; }
        uint256 p = r.ptr + r.off;
        assembly { v := shr(240, mload(p)) }
        r.off += 2;
    }

    function _f(Reader memory r) internal pure returns (uint256 v) {
        if (r.off + 8 > r.len) { r.bad = true; return 0; }
        uint256 p = r.ptr + r.off;
        assembly { v := shr(192, mload(p)) }
        r.off += 8;
        if (v >= P) r.bad = true;
    }

    function _b32(Reader memory r) internal pure returns (bytes32 v) {
        if (r.off + 32 > r.len) { r.bad = true; return bytes32(0); }
        uint256 p = r.ptr + r.off;
        assembly { v := mload(p) }
        r.off += 32;
    }

    function _ptr(bytes memory b) internal pure returns (uint256 p) {
        assembly { p := add(b, 32) }
    }

    // ------------------------------------------------------------------ field
    function _add(uint256 a, uint256 b) internal pure returns (uint256 r) {
        r = a + b;
        if (r >= P) r -= P;
    }
    function _sub(uint256 a, uint256 b) internal pure returns (uint256) {
        return a >= b ? a - b : a + P - b;
    }
    function _mul(uint256 a, uint256 b) internal pure returns (uint256) {
        return mulmod(a, b, P);
    }
    function _inv(uint256 a) internal pure returns (uint256) {
        return _pow(a, P - 2);
    }
    function _pow(uint256 a, uint256 e) internal pure returns (uint256 r) {
        r = 1;
        a %= P;
        while (e != 0) {
            if (e & 1 == 1) r = mulmod(r, a, P);
            a = mulmod(a, a, P);
            e >>= 1;
        }
    }

    // ------------------------------------------------------------------ transcript
    struct Transcript { bytes32 state; }

    function _absorb(Transcript memory t, bytes memory data) internal pure {
        t.state = keccak256(abi.encodePacked(t.state, data));
    }
    function _absorb32(Transcript memory t, bytes32 x) internal pure {
        t.state = keccak256(abi.encodePacked(t.state, x));
    }
    function _absorbField(Transcript memory t, uint256 x) internal pure {
        t.state = keccak256(abi.encodePacked(t.state, uint64(x)));
    }
    function _challenge(Transcript memory t) internal pure returns (uint256) {
        t.state = keccak256(abi.encodePacked(t.state, uint8(1)));
        return uint256(t.state) % P;
    }
    function _index(Transcript memory t) internal pure returns (uint256) {
        t.state = keccak256(abi.encodePacked(t.state, uint8(2)));
        return (uint256(t.state) >> 192) % D;
    }

    // ------------------------------------------------------------------ merkle
    function _leaf(uint256[] memory vals) internal pure returns (bytes32 h) {
        bytes memory buf = new bytes(1 + 8 * vals.length);
        buf[0] = 0x00;
        for (uint256 i = 0; i < vals.length; i++) {
            uint64 v = uint64(vals[i]);
            uint256 o = 1 + 8 * i;
            assembly { mstore(add(add(buf, 32), o), shl(192, v)) }
        }
        h = keccak256(buf);
    }

    function _node(bytes32 l, bytes32 r) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(1), l, r));
    }

    function _path(Reader memory r, uint256 depth) internal pure returns (bytes32[] memory p) {
        p = new bytes32[](depth);
        for (uint256 i = 0; i < depth; i++) p[i] = _b32(r);
    }

    function _checkPath(bytes32 root, uint256 index, bytes32 leaf, bytes32[] memory path) internal pure returns (bool) {
        bytes32 node = leaf;
        uint256 i = index;
        for (uint256 k = 0; k < path.length; k++) {
            node = (i & 1) == 0 ? _node(node, path[k]) : _node(path[k], node);
            i >>= 1;
        }
        return i == 0 && node == root;
    }

    // ------------------------------------------------------------------ main
    function _verify(bytes calldata proof, uint256[5][] memory statements) internal view returns (bool) {
        uint256 batch = statements.length;
        for (uint256 b = 0; b < batch; b++) {
            // Roots, nullifier hash and value are Goldilocks elements. contextHash is a full uint256
            // (keccak256 reduced mod the BN254 scalar field) and is bound by Fiat-Shamir and by
            // ctx == contextHash mod p inside the AIR.
            for (uint256 j = 0; j < 4; j++) {
                if (statements[b][j] >= P) return false;
            }
        }
        Reader memory r;
        r.len = proof.length;
        // Copy to memory so the reader can use absolute memory pointers.
        bytes memory pm = proof;
        r.ptr = _ptr(pm);

        if (_u8(r) != 0x53 || _u8(r) != 0x49 || _u8(r) != 0x56 || _u8(r) != 0x31) return false;
        if (_u8(r) != batch) return false;
        bytes32 traceRoot = _b32(r);
        bytes32 compRoot = _b32(r);
        bytes32[] memory friRoots = new bytes32[](FOLDS - 1);
        for (uint256 i = 0; i < FOLDS - 1; i++) friRoots[i] = _b32(r);
        uint256[] memory finalLayer = new uint256[](FINAL_LEN);
        for (uint256 i = 0; i < FINAL_LEN; i++) finalLayer[i] = _f(r);
        if (r.bad) return false;

        Transcript memory t;
        t.state = keccak256("stark-innocence-verifier.fri.v1");
        _absorb(t, abi.encodePacked(uint8(batch)));
        for (uint256 b = 0; b < batch; b++) {
            _absorb(t, abi.encodePacked(uint8(b)));
            for (uint256 j = 0; j < 5; j++) _absorb32(t, bytes32(statements[b][j]));
        }
        _absorb32(t, PREPROCESSED_ROOT);
        _absorb32(t, traceRoot);
        uint256 alpha = _challenge(t);
        _absorb32(t, compRoot);
        uint256[] memory betas = new uint256[](FOLDS);
        for (uint256 f = 0; f < FOLDS; f++) {
            betas[f] = _challenge(t);
            if (f < FOLDS - 1) _absorb32(t, friRoots[f]);
        }
        uint256 c0 = finalLayer[0];
        for (uint256 i = 0; i < FINAL_LEN; i++) {
            if (finalLayer[i] != c0) return false;
            _absorbField(t, finalLayer[i]);
        }

        uint256 cols = WIDTH * batch;
        for (uint256 q = 0; q < QUERIES; q++) {
            if (!_query(r, t, statements, cols, traceRoot, compRoot, friRoots, finalLayer, alpha, betas)) return false;
            if (r.bad) return false;
        }
        if (r.off != r.len) return false;
        return true;
    }

    struct Q {
        uint256 index;
        uint256[] trace;
        uint256[] traceNext;
        uint256[] pre;
        uint256 comp;
    }

    function _query(
        Reader memory r,
        Transcript memory t,
        uint256[5][] memory statements,
        uint256 cols,
        bytes32 traceRoot,
        bytes32 compRoot,
        bytes32[] memory friRoots,
        uint256[] memory finalLayer,
        uint256 alpha,
        uint256[] memory betas
    ) internal pure returns (bool) {
        uint256 index = _u16(r);
        if (index >= D) return false;
        Q memory o;
        o.index = index;
        o.trace = new uint256[](cols);
        for (uint256 i = 0; i < cols; i++) o.trace[i] = _f(r);
        bytes32[] memory tracePath = _path(r, 11);
        o.traceNext = new uint256[](cols);
        for (uint256 i = 0; i < cols; i++) o.traceNext[i] = _f(r);
        bytes32[] memory traceNextPath = _path(r, 11);
        o.pre = new uint256[](PRE_WIDTH);
        for (uint256 i = 0; i < PRE_WIDTH; i++) o.pre[i] = _f(r);
        bytes32[] memory prePath = _path(r, 11);
        o.comp = _f(r);
        bytes32[] memory compPath = _path(r, 11);
        if (r.bad) return false;

        uint256 expectedIndex = _index(t);
        if (index != expectedIndex) return false;
        uint256 ni = (index + BLOWUP) % D;
        if (!_checkPath(traceRoot, index, _leaf(o.trace), tracePath)) return false;
        if (!_checkPath(traceRoot, ni, _leaf(o.traceNext), traceNextPath)) return false;
        if (!_checkPath(PREPROCESSED_ROOT, index, _leaf(o.pre), prePath)) return false;
        uint256[] memory one = new uint256[](1);
        one[0] = o.comp;
        if (!_checkPath(compRoot, index, _leaf(one), compPath)) return false;

        uint256 x = _mul(SHIFT, _pow(OMEGA_D, index));
        uint256 batch = statements.length;
        uint256 acc = 0;
        uint256 apow = 1;
        uint256[] memory alphas = new uint256[](NCONS * batch);
        for (uint256 i = 0; i < alphas.length; i++) {
            alphas[i] = apow;
            apow = _mul(apow, alpha);
        }
        for (uint256 b = 0; b < batch; b++) {
            acc = _add(acc, _composition(o, b * WIDTH, statements[b], x, alphas, b * NCONS));
        }
        if (acc != o.comp) return false;

        return _fri(r, o, compRoot, friRoots, finalLayer, betas);
    }

    struct FriState {
        uint256 idx;
        uint256 sz;
        uint256 shift;
        uint256 expected;
    }

    function _fri(
        Reader memory r,
        Q memory o,
        bytes32 compRoot,
        bytes32[] memory friRoots,
        uint256[] memory finalLayer,
        uint256[] memory betas
    ) internal pure returns (bool) {
        FriState memory st;
        st.idx = o.index;
        st.sz = D;
        st.shift = SHIFT;
        st.expected = o.comp;
        for (uint256 f = 0; f < FOLDS; f++) {
            bytes32 root = f == 0 ? compRoot : friRoots[f - 1];
            if (!_friStep(r, st, root, betas[f])) return false;
        }
        if (st.sz != FINAL_LEN) return false;
        return st.expected == finalLayer[st.idx];
    }

    function _friStep(Reader memory r, FriState memory st, bytes32 root, uint256 beta) internal pure returns (bool) {
        uint256 half = st.sz >> 1;
        uint256 i0 = st.idx % half;
        uint256 a = _f(r);
        uint256 b = _f(r);
        uint256 depth = _log2(st.sz);
        bytes32[] memory pathA = _path(r, depth);
        bytes32[] memory pathB = _path(r, depth);
        if (r.bad) return false;
        uint256[] memory va = new uint256[](1);
        va[0] = a;
        uint256[] memory vb = new uint256[](1);
        vb[0] = b;
        if (!_checkPath(root, i0, _leaf(va), pathA)) return false;
        if (!_checkPath(root, i0 + half, _leaf(vb), pathB)) return false;
        uint256 current = st.idx < half ? a : b;
        if (current != st.expected) return false;
        uint256 omega = _pow(OMEGA_D, D / st.sz);
        uint256 xx = _mul(st.shift, _pow(omega, i0));
        uint256 even = _mul(_add(a, b), (P + 1) / 2);
        uint256 odd = _mul(_sub(a, b), _inv(_mul(2, xx)));
        st.expected = _add(even, _mul(beta, odd));
        st.idx = i0;
        st.sz = half;
        st.shift = _mul(st.shift, st.shift);
        return true;
    }

    function _log2(uint256 x) internal pure returns (uint256 l) {
        while (x > 1) { x >>= 1; l++; }
    }

    struct Env {
        uint256[] c;
        uint256[] n;
        uint256[] pre;
        uint256 off;
        uint256 zhInv;
        uint256 x;
    }

    /// @dev Evaluates the 54 constraint quotients for one statement and returns the alpha combination.
    function _composition(
        Q memory o,
        uint256 off,
        uint256[5] memory stmt,
        uint256 x,
        uint256[] memory alphas,
        uint256 aoff
    ) internal pure returns (uint256) {
        Env memory e;
        e.c = o.trace;
        e.n = o.traceNext;
        e.pre = o.pre;
        e.off = off;
        e.x = x;
        e.zhInv = _inv(_sub(_pow(x, N), 1));
        uint256[] memory terms = new uint256[](NCONS);
        uint256 k = _sboxTerms(e, terms, 0);
        k = _mdsTerms(e, terms, k);
        k = _linkTerms(e, terms, k);
        _boundaryTerms(e, terms, k, stmt);
        uint256 acc = 0;
        for (uint256 i = 0; i < NCONS; i++) acc = _add(acc, _mul(alphas[aoff + i], terms[i]));
        return acc;
    }

    function _tq(Env memory e, uint256 sel, uint256 v) internal pure returns (uint256) {
        return _mul(_mul(sel, v), e.zhInv);
    }

    function _sboxTerms(Env memory e, uint256[] memory terms, uint256 k) internal pure returns (uint256) {
        uint256 full = e.pre[0];
        uint256 part = e.pre[1];
        for (uint256 j = 0; j < 3; j++) {
            uint256 b = e.off + 4 * j;
            uint256 a = _add(e.c[e.off + j], e.pre[11 + j]);
            uint256 p2 = e.c[b + 9];
            uint256 p4 = e.c[b + 10];
            uint256 p6 = e.c[b + 11];
            uint256 p7 = e.c[b + 12];
            uint256 sel = j == 0 ? _add(full, part) : full;
            terms[k++] = _tq(e, sel, _sub(p2, _mul(a, a)));
            terms[k++] = _tq(e, sel, _sub(p4, _mul(p2, p2)));
            terms[k++] = _tq(e, sel, _sub(p6, _mul(p4, p2)));
            terms[k++] = _tq(e, sel, _sub(p7, _mul(p6, a)));
        }
        return k;
    }

    function _mdsTerms(Env memory e, uint256[] memory terms, uint256 k) internal pure returns (uint256) {
        uint256 o = e.off;
        for (uint256 kk = 0; kk < 3; kk++) {
            (uint256 m0, uint256 m1, uint256 m2) = _mdsRow(kk);
            uint256 eFull = _add(_add(_mul(m0, e.c[o + 12]), _mul(m1, e.c[o + 16])), _mul(m2, e.c[o + 20]));
            terms[k++] = _tq(e, e.pre[0], _sub(e.n[o + kk], eFull));
            uint256 ePart =
                _add(_add(_mul(m0, e.c[o + 12]), _mul(m1, _add(e.c[o + 1], e.pre[12]))), _mul(m2, _add(e.c[o + 2], e.pre[13])));
            terms[k++] = _tq(e, e.pre[1], _sub(e.n[o + kk], ePart));
        }
        return k;
    }

    function _linkTerms(Env memory e, uint256[] memory terms, uint256 k) internal pure returns (uint256) {
        uint256 o = e.off;
        uint256[] memory c = e.c;
        uint256[] memory n = e.n;
        uint256[] memory pre = e.pre;
        for (uint256 cc = 3; cc <= 6; cc++) terms[k++] = _tq(e, pre[2], _sub(n[o + cc], c[o + cc]));
        terms[k++] = _tq(e, pre[3], _sub(n[o + 7], c[o + 7]));
        terms[k++] = _tq(e, pre[3], _sub(n[o + 8], c[o + 8]));
        terms[k++] = _tq(e, pre[10], _mul(c[o + 7], _sub(c[o + 7], 1)));
        terms[k++] = _tq(e, pre[4], n[o + 0]);
        terms[k++] = _tq(e, pre[4], _sub(n[o + 1], c[o + 1]));
        terms[k++] = _tq(e, pre[4], _sub(n[o + 2], c[o + 4]));
        terms[k++] = _tq(e, pre[5], n[o + 0]);
        terms[k++] = _tq(e, pre[5], _sub(n[o + 1], c[o + 3]));
        terms[k++] = _tq(e, pre[5], n[o + 2]);
        k = _mux(e, terms, k, pre[6], c[o + 5]);
        k = _mux(e, terms, k, pre[8], c[o + 5]);
        k = _mux(e, terms, k, pre[7], c[o + 1]);
        k = _mux(e, terms, k, pre[9], c[o + 1]);
        return k;
    }

    function _boundaryTerms(Env memory e, uint256[] memory terms, uint256 k, uint256[5] memory stmt) internal pure {
        uint256 o = e.off;
        uint256[] memory c = e.c;
        uint256 x = e.x;
        terms[k++] = _point(c[o + 0], x, 0);
        terms[k++] = _point(_sub(c[o + 1], c[o + 3]), x, 0);
        terms[k++] = _point(_sub(c[o + 4], stmt[3]), x, 0);
        terms[k++] = _point(_sub(c[o + 6], stmt[4] % P), x, 0);
        terms[k++] = _point(_sub(c[o + 5], c[o + 1]), x, 33);
        terms[k++] = _point(c[o + 0], x, 34);
        terms[k++] = _point(_sub(c[o + 1], c[o + 3]), x, 34);
        terms[k++] = _point(c[o + 2], x, 34);
        terms[k++] = _point(_sub(c[o + 1], stmt[2]), x, 50);
        terms[k++] = _point(_sub(c[o + 1], stmt[0]), x, 118);
        terms[k] = _point(_sub(c[o + 1], stmt[1]), x, 186);
    }

    function _mux(Env memory e, uint256[] memory terms, uint256 k, uint256 sel, uint256 src) internal pure returns (uint256) {
        uint256 o = e.off;
        uint256[] memory n = e.n;
        uint256 b = n[o + 7];
        uint256 sb = n[o + 8];
        terms[k++] = _tq(e, sel, n[o + 0]);
        terms[k++] = _tq(e, sel, _sub(n[o + 1], _add(_mul(b, sb), _mul(_sub(1, b), src))));
        terms[k++] = _tq(e, sel, _sub(n[o + 2], _add(_mul(b, src), _mul(_sub(1, b), sb))));
        return k;
    }

    function _point(uint256 v, uint256 x, uint256 row) internal pure returns (uint256) {
        return _mul(v, _inv(_sub(x, _pow(OMEGA_N, row))));
    }

    function _mdsRow(uint256 k) internal pure returns (uint256, uint256, uint256) {
        if (k == 0) return (M00, M01, M02);
        if (k == 1) return (M01, M11, M12);
        return (M02, M12, M22);
    }
}
