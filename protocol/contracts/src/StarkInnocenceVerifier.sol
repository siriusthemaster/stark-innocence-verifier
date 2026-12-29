// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IInnocenceVerifier} from "./interfaces/IInnocenceVerifier.sol";

/// @title StarkInnocenceVerifier
/// @notice Hash-based STARK verifier for the Privacy Pools innocence statement, proof format v2
///         (magic "SIV2", parameter set SIV2-A, see docs/v2-parameters.md). Implements the
///         proof-system-agnostic IInnocenceVerifier interface used by StealthInnocencePool.
/// @dev Public statement ABI, identical to the BN254 Groth16 verifier:
///        pubSignals = [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash].
///      stateRoot, aspRoot and nullifierHash are 4-element Goldilocks digests packed into one word
///      (limb i is bits 64 i to 64 i + 63, each limb below p). withdrawnValue is below 2^128.
///      contextHash is any uint256 and is bound by the Fiat-Shamir transcript.
///
///      Proof system: DEEP-ALI over Goldilocks p = 2^64 - 2^32 + 1 with challenges in F_p[u] / (u^2 - 7).
///      Trace 512 rows, 37 columns per statement, 26 preprocessed columns, 94 constraints per statement,
///      blowup 8 on the coset 7 * <omega_4096>, composition in 3 chunks, FRI arity 2 with 6 folds to a
///      final polynomial of degree < 8, 32 queries, 20-bit grinding, Keccak-256 Merkle trees with caps of
///      16 nodes. The AIR proves the innocence relation over Goldilocks Poseidon2 (width 12, R_F 8, R_P 22)
///      with depth-4 state and association trees.
///
///      Verification uses only Keccak-256 and modular arithmetic. No pairing, no elliptic curve, no
///      precompile is called. Malformed proofs return false and never revert. Any proof whose length is
///      not the exact length for its batch size is rejected before anything else is read.
contract StarkInnocenceVerifier is IInnocenceVerifier {
    // ------------------------------------------------------------------ parameters (SIV2-A)
    uint256 internal constant P = 0xFFFFFFFF00000001;
    uint256 internal constant M64 = 0xFFFFFFFFFFFFFFFF;
    /// @dev Extension non-residue: u^2 = 7.
    uint256 internal constant NR = 7;
    uint256 internal constant MAX_BATCH = 3;
    uint256 internal constant WIDTH = 37;
    uint256 internal constant PRE_WIDTH = 26;
    uint256 internal constant CHUNKS = 3;
    uint256 internal constant NCONS = 94;
    uint256 internal constant NTRANS = 70;
    uint256 internal constant QUERIES = 32;
    uint256 internal constant FRI_LAYERS = 5;
    uint256 internal constant FINAL_DEGREE = 8;
    /// @dev Query indices address pair leaves over the 4096-point LDE domain: 2048 leaves, depth 11.
    uint256 internal constant HALF = 2048;
    uint256 internal constant SHIFT = 7;
    /// @dev Primitive 4096-th root of unity 7^((p - 1) / 4096).
    uint256 internal constant OMEGA_D = 17492915097719143606;
    /// @dev Primitive 512-th root of unity 7^((p - 1) / 512), generator of the trace domain.
    uint256 internal constant G = 1803076106186727246;
    uint256 internal constant INV2 = 9223372034707292161;
    /// @dev Maximum number of repeated query squeezes before the proof is rejected (8 per query).
    uint256 internal constant MAX_QUERY_RETRIES = 256;

    /// @notice Root above the 16-node cap of the preprocessed tree (verifier constant, not sent).
    bytes32 public constant PREPROCESSED_ROOT = 0x53a1eb22739d67bf2e49ee7b5dad94693240418fe08e5fec33c8d0326deb8fe3;
    /// @notice Transcript state after init: keccak("stark-innocence-verifier.v2" || parameter set || PREPROCESSED_ROOT).
    bytes32 public constant INIT_STATE = 0xbfca396bd2fa42dc9b9ce3bbac58a9e65f7dc01a78007efc55b9471afa9d389c;

    // ------------------------------------------------------------------ transcript op tags and labels
    uint256 internal constant OP_BATCH = 0x10;
    uint256 internal constant OP_STATEMENT = 0x11;
    uint256 internal constant OP_CAP = 0x12;
    uint256 internal constant OP_EXT_VALUES = 0x13;
    uint256 internal constant OP_FINAL_POLY = 0x14;
    uint256 internal constant OP_NONCE = 0x15;
    uint256 internal constant OP_SQUEEZE_EXT = 0x80;
    uint256 internal constant OP_SQUEEZE_INDEX = 0x81;
    uint256 internal constant OP_GRIND = 0x82;
    uint256 internal constant LABEL_ALPHA = 0x01;
    uint256 internal constant LABEL_Z = 0x02;
    uint256 internal constant LABEL_GAMMA = 0x03;
    uint256 internal constant LABEL_BETA = 0x10;

    // ------------------------------------------------------------------ proof layout
    /// @dev "SIV2" || parameter set 0x01, followed by the batch byte.
    uint256 internal constant HEADER_PREFIX = 0x5349563201;
    uint256 internal constant OFF_TRACE_CAP = 6;
    uint256 internal constant OFF_QUOT_CAP = 518;
    uint256 internal constant OFF_FRI_CAPS = 1030;
    uint256 internal constant OFF_OOD = 3590;
    uint256 internal constant CAP_BYTES = 512;
    /// @dev Exact proof length = LEN_BASE + LEN_PER_STATEMENT * batch.
    ///      Header 6, 7 caps of 16 nodes, (74 batch + 29) extension values, final polynomial 128, nonce 8,
    ///      then 32 queries of QUERY_BASE + QUERY_PER_STATEMENT * batch bytes.
    uint256 internal constant LEN_BASE = 67678;
    uint256 internal constant LEN_PER_STATEMENT = 20128;
    /// @dev Per query: 3 paths of 7 nodes, preprocessed leaf 416, quotient leaf 96, 5 FRI leaves of 32 and
    ///      paths of 6 + 5 + 4 + 3 + 2 nodes; the trace leaf adds 2 * 37 * 8 bytes per statement.
    uint256 internal constant QUERY_BASE = 1984;
    uint256 internal constant QUERY_PER_STATEMENT = 592;

    /// @inheritdoc IInnocenceVerifier
    function verify(bytes calldata proof, uint256[5] calldata pubSignals) external pure returns (bool) {
        uint256[5][] memory s = new uint256[5][](1);
        s[0] = pubSignals;
        return _verify(proof, s);
    }

    /// @notice Alias of verify, for callers that use the verifyProof naming.
    function verifyProof(bytes calldata proof, uint256[5] calldata pubSignals) external pure returns (bool) {
        uint256[5][] memory s = new uint256[5][](1);
        s[0] = pubSignals;
        return _verify(proof, s);
    }

    /// @notice Verifies one batched proof for 1 to 3 statements. Statements are bound in order.
    function verifyBatch(bytes calldata proof, uint256[5][] calldata pubSignals) external pure returns (bool) {
        if (pubSignals.length == 0 || pubSignals.length > MAX_BATCH) return false;
        return _verify(proof, pubSignals);
    }

    /// @notice Exact proof length for a batch size (1 to 3); 0 for any other batch size.
    function proofLength(uint256 batch) public pure returns (uint256) {
        if (batch == 0 || batch > MAX_BATCH) return 0;
        return LEN_BASE + LEN_PER_STATEMENT * batch;
    }

    /// @notice The 16 cap nodes of the preprocessed tree, the level 4 below PREPROCESSED_ROOT.
    function preprocessedCap() public pure returns (bytes32[16] memory c) {
        c[0] = 0xf93c42ab3d72adf787916b98d20e1b0cd0acbeff405992994c4df277c79f54c5;
        c[1] = 0x2de1402970a063670423c72467499e8df06607449fcacdaf5c30cf2a3f35962e;
        c[2] = 0x2bdfa521cd61f99ca52fdb0d7281b9bc50bdb3f3906ce16649d502d0ff688f20;
        c[3] = 0xdb3b4fccaf0ff036018038060887705d57238d53ee053cd74495c2a032d37663;
        c[4] = 0x7ed1e54442d442dbf160b8412732d8279617d535a8baab852f5800c2d3286f69;
        c[5] = 0x3972c64b2cd05c1859ff3fa9d23431c177e1a4efdc451fd3e705e0aa30ced4e3;
        c[6] = 0x95cb6b282892f75840d59d55d4c51447158dd5083ebefcdf05691dde389dbe73;
        c[7] = 0xf98a64daa4bb69a84cbf88f85d169da50eb27d9416c9777ac78b2ec46cd74736;
        c[8] = 0xd4890fd549ccea2c0947420c78c02298f83f721e71f7da578c478295b154f499;
        c[9] = 0x202e0439cc4fb5b7bb1dda9968308b27ecacaee2f56c29fabb796aad4eb9f469;
        c[10] = 0x2e2af271e2f9e1dfd1bf4f69e3b3f43b556f2eb2648e51513db1d061f0e28695;
        c[11] = 0x060ed90620840312164f4f13340e9906d2ea6d444eb0683e69006d53809cfb89;
        c[12] = 0x957257a89b7d342e9bf34c34c055fe0ff5005c5826da1acfee04f5af905c5a16;
        c[13] = 0xf8a79fd582506551de77ea018b954a1ae55c383fdd0e0354115647fe3d940082;
        c[14] = 0x21de566e692b8fee7cf716d1ef80445307d355498f5935756dab0f6d1b4681a1;
        c[15] = 0x07cf09aa7eaeb624832700bffaf5ff1c3a147e370515cabd851a8a6e0001b71e;
    }

    // ------------------------------------------------------------------ statement and header checks
    /// @dev Digest limbs below p, value below 2^128. contextHash is unrestricted.
    function _statementOk(uint256[5] memory s) internal pure returns (bool) {
        for (uint256 j = 0; j < 3; j++) {
            uint256 word = s[j];
            for (uint256 i = 0; i < 4; i++) {
                if ((word >> (64 * i)) & M64 >= P) return false;
            }
        }
        return s[3] >> 128 == 0;
    }

    /// @dev Exact length, magic, parameter set and batch byte. Reads nothing beyond the 6-byte header.
    function _headerOk(bytes calldata proof, uint256 batch) internal pure returns (bool) {
        if (batch == 0 || batch > MAX_BATCH) return false;
        if (proof.length != LEN_BASE + LEN_PER_STATEMENT * batch) return false;
        uint256 head;
        assembly ("memory-safe") {
            head := shr(208, calldataload(proof.offset))
        }
        return head == (HEADER_PREFIX << 8) | batch;
    }

    // ------------------------------------------------------------------ base field
    function _pow(uint256 a, uint256 e) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            r := 1
            for {} e {} {
                if and(e, 1) { r := mulmod(r, a, P) }
                a := mulmod(a, a, P)
                e := shr(1, e)
            }
        }
    }

    /// @dev a^(p - 2) with an addition chain: p - 2 = (2^32 - 2) * 2^32 + (2^32 - 1). Returns 0 for a = 0.
    function _inv(uint256 a) internal pure returns (uint256 r) {
        assembly ("memory-safe") {
            function sq(x, n) -> y {
                y := x
                for { let i := 0 } lt(i, n) { i := add(i, 1) } { y := mulmod(y, y, P) }
            }
            let t2 := mulmod(mulmod(a, a, P), a, P) // 2^2 - 1
            let t4 := mulmod(sq(t2, 2), t2, P) // 2^4 - 1
            let t8 := mulmod(sq(t4, 4), t4, P) // 2^8 - 1
            let t16 := mulmod(sq(t8, 8), t8, P) // 2^16 - 1
            let t24 := mulmod(sq(t16, 8), t8, P) // 2^24 - 1
            let t28 := mulmod(sq(t24, 4), t4, P) // 2^28 - 1
            let t30 := mulmod(sq(t28, 2), t2, P) // 2^30 - 1
            let t31 := mulmod(mulmod(t30, t30, P), a, P) // 2^31 - 1
            let hi := mulmod(t31, t31, P) // 2^32 - 2
            let t32 := mulmod(hi, a, P) // 2^32 - 1
            r := mulmod(sq(hi, 32), t32, P)
        }
    }

    // ------------------------------------------------------------------ extension field, packed
    // An extension element c0 + c1 u is packed as (c0 << 64) | c1 with both coordinates canonical.

    function _ea(uint256 a, uint256 b) internal pure returns (uint256) {
        return (addmod(a >> 64, b >> 64, P) << 64) | addmod(a & M64, b & M64, P);
    }

    function _es(uint256 a, uint256 b) internal pure returns (uint256) {
        return (addmod(a >> 64, P - (b >> 64), P) << 64) | addmod(a & M64, P - (b & M64), P);
    }

    function _em(uint256 a, uint256 b) internal pure returns (uint256 r) {
        unchecked {
            uint256 a0 = a >> 64;
            uint256 a1 = a & M64;
            uint256 b0 = b >> 64;
            uint256 b1 = b & M64;
            r = (((a0 * b0 + NR * a1 * b1) % P) << 64) | ((a0 * b1 + a1 * b0) % P);
        }
    }

    /// @dev Extension element times base field constant k < p.
    function _ek(uint256 a, uint256 k) internal pure returns (uint256) {
        return (mulmod(a >> 64, k, P) << 64) | mulmod(a & M64, k, P);
    }

    /// @dev (c0 + c1 u)^-1 = (c0 - c1 u) / (c0^2 - 7 c1^2). The norm is non-zero for a non-zero input.
    function _einv(uint256 a) internal pure returns (uint256) {
        uint256 a0 = a >> 64;
        uint256 a1 = a & M64;
        uint256 norm = addmod(mulmod(a0, a0, P), P - mulmod(NR, mulmod(a1, a1, P), P), P);
        uint256 ni = _inv(norm);
        return (mulmod(a0, ni, P) << 64) | mulmod(P - a1, ni, P);
    }

    /// @dev Reads n extension values (16 bytes each, c0 then c1) from calldata; false if any coordinate >= p.
    function _readExt(uint256 cd, uint256[] memory out) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            let n := mload(out)
            let bad := 0
            for { let k := 0 } lt(k, n) { k := add(k, 1) } {
                let w := calldataload(add(cd, shl(4, k)))
                let c0 := shr(192, w)
                let c1 := and(shr(128, w), M64)
                bad := or(bad, or(iszero(lt(c0, P)), iszero(lt(c1, P))))
                mstore(add(add(out, 0x20), shl(5, k)), or(shl(64, c0), c1))
            }
            ok := iszero(bad)
        }
    }

    // ------------------------------------------------------------------ transcript (scratch hashing)
    // Every operation hashes state || op tag || payload in memory above the free memory pointer.

    function _absorbByte(bytes32 s, uint256 op, uint256 v) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            mstore(0x00, s)
            mstore8(0x20, op)
            mstore8(0x21, v)
            h := keccak256(0x00, 0x22)
        }
    }

    /// @dev op 0x11: u8 index and the 5 statement words.
    function _absorbStatement(bytes32 s, uint256 index, uint256[5] memory st) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, s)
            mstore8(add(m, 32), OP_STATEMENT)
            mstore8(add(m, 33), index)
            for { let j := 0 } lt(j, 5) { j := add(j, 1) } {
                mstore(add(add(m, 34), shl(5, j)), mload(add(st, shl(5, j))))
            }
            h := keccak256(m, 194)
        }
    }

    /// @dev op 0x12: u8 tree id and 16 cap nodes copied from calldata.
    function _absorbCap(bytes32 s, uint256 tree, uint256 cd) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, s)
            mstore8(add(m, 32), OP_CAP)
            mstore8(add(m, 33), tree)
            calldatacopy(add(m, 34), cd, CAP_BYTES)
            h := keccak256(m, add(34, CAP_BYTES))
        }
    }

    /// @dev op 0x13: u16 count and count extension values copied from calldata.
    function _absorbExtValues(bytes32 s, uint256 cd, uint256 count) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, s)
            mstore8(add(m, 32), OP_EXT_VALUES)
            mstore8(add(m, 33), shr(8, count))
            mstore8(add(m, 34), and(count, 0xff))
            calldatacopy(add(m, 35), cd, shl(4, count))
            h := keccak256(m, add(35, shl(4, count)))
        }
    }

    /// @dev Absorbs len raw calldata bytes with an op tag (final polynomial, nonce).
    function _absorbRaw(bytes32 s, uint256 op, uint256 cd, uint256 len) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, s)
            mstore8(add(m, 32), op)
            calldatacopy(add(m, 33), cd, len)
            h := keccak256(m, add(33, len))
        }
    }

    /// @dev Extension challenge: the two 128-bit halves of the new state, each reduced mod p.
    function _squeezeExt(bytes32 s, uint256 label) internal pure returns (bytes32 h, uint256 e) {
        h = _absorbByte(s, OP_SQUEEZE_EXT, label);
        uint256 v = uint256(h);
        e = (((v >> 128) % P) << 64) | ((v & type(uint128).max) % P);
    }

    /// @dev Query index in [0, 2048): first 8 bytes of the new state mod 2048.
    function _squeezeIndex(bytes32 s, uint256 q) internal pure returns (bytes32 h, uint256 i) {
        h = _absorbByte(s, OP_SQUEEZE_INDEX, q);
        i = (uint256(h) >> 192) & (HALF - 1);
    }

    /// @dev keccak(state || 0x82 || u64 nonce) must have 20 leading zero bits. Does not change the state.
    function _grindOk(bytes32 s, uint256 nonceCd) internal pure returns (bool ok) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore(m, s)
            mstore8(add(m, 32), OP_GRIND)
            calldatacopy(add(m, 33), nonceCd, 8)
            ok := iszero(shr(236, keccak256(m, 41)))
        }
    }

    /// @dev 32 distinct indices; a repeated index is squeezed again with the same query number.
    function _sampleQueries(bytes32 s, uint256[QUERIES] memory idx) internal pure returns (bytes32, bool) {
        uint256[] memory seen = new uint256[](8);
        uint256 retries = 0;
        for (uint256 q = 0; q < QUERIES; q++) {
            uint256 i;
            (s, i) = _squeezeIndex(s, q);
            while ((seen[i >> 8] >> (i & 255)) & 1 == 1) {
                if (++retries > MAX_QUERY_RETRIES) return (s, false);
                (s, i) = _squeezeIndex(s, q);
            }
            seen[i >> 8] |= 1 << (i & 255);
            idx[q] = i;
        }
        return (s, true);
    }

    // ------------------------------------------------------------------ Merkle (calldata leaves and paths)
    /// @dev keccak(0x00 || n big-endian 8-byte values), hashed straight from calldata.
    function _leafHash(uint256 cd, uint256 n) internal pure returns (bytes32 h) {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore8(m, 0)
            calldatacopy(add(m, 1), cd, shl(3, n))
            h := keccak256(m, add(1, shl(3, n)))
        }
    }

    /// @dev Walks len siblings from calldata (node = keccak(0x01 || left || right)) and compares the result
    ///      with cap node index >> len. capInMemory selects a memory cap (preprocessed) or a calldata cap.
    function _capPath(bytes32 node, uint256 index, uint256 pathCd, uint256 len, uint256 cap, bool capInMemory)
        internal
        pure
        returns (bool ok)
    {
        assembly ("memory-safe") {
            let m := mload(0x40)
            mstore8(m, 1)
            for { let k := 0 } lt(k, len) { k := add(k, 1) } {
                let sib := calldataload(add(pathCd, shl(5, k)))
                switch and(index, 1)
                case 0 {
                    mstore(add(m, 1), node)
                    mstore(add(m, 33), sib)
                }
                default {
                    mstore(add(m, 1), sib)
                    mstore(add(m, 33), node)
                }
                node := keccak256(m, 65)
                index := shr(1, index)
            }
            let c := 0
            switch capInMemory
            case 0 { c := calldataload(add(cap, shl(5, index))) }
            default { c := mload(add(cap, shl(5, and(index, 15)))) }
            ok := and(lt(index, 16), eq(node, c))
        }
    }

    // ------------------------------------------------------------------ AIR check at z
    struct Ali {
        uint256 alpha;
        uint256 ap; // alpha^k for the next constraint
        uint256 k; // constraint number within the current statement
        uint256 accT; // transition numerators, divided by Z_H(z)
        uint256[6] accB; // boundary numerators per boundary row
    }

    function _push(Ali memory a, uint256 num) internal pure {
        uint256 t = _em(a.ap, num);
        uint256 k = a.k;
        if (k < NTRANS) {
            a.accT = _ea(a.accT, t);
        } else {
            uint256 r = (k - NTRANS) >> 2;
            a.accB[r] = _ea(a.accB[r], t);
        }
        a.ap = _em(a.ap, a.alpha);
        a.k = k + 1 == NCONS ? 0 : k + 1;
    }

    /// @dev Poseidon2 external layer M_E = circ(2 M4, M4, M4) on 12 extension values.
    function _externalLayer(uint256[] memory x) internal pure returns (uint256[12] memory y) {
        for (uint256 o = 0; o < 12; o += 4) {
            uint256 a = x[o];
            uint256 b = x[o + 1];
            uint256 c = x[o + 2];
            uint256 d = x[o + 3];
            uint256 abcd = _ea(_ea(a, b), _ea(c, d));
            y[o] = _ea(_ea(abcd, a), _ea(b, b));
            y[o + 1] = _ea(_ea(abcd, b), _ea(c, c));
            y[o + 2] = _ea(_ea(abcd, c), _ea(d, d));
            y[o + 3] = _ea(_ea(abcd, d), _ea(a, a));
        }
        for (uint256 i = 0; i < 4; i++) {
            uint256 s = _ea(_ea(y[i], y[i + 4]), y[i + 8]);
            y[i] = _ea(y[i], s);
            y[i + 4] = _ea(y[i + 4], s);
            y[i + 8] = _ea(y[i + 8], s);
        }
    }

    /// @dev Poseidon2 internal layer M_I = J + diag(mu): (M_I x)_i = sum(x) + mu_i x_i.
    function _internalLayer(uint256[] memory x) internal pure returns (uint256[12] memory y) {
        uint256 s = 0;
        for (uint256 i = 0; i < 12; i++) s = _ea(s, x[i]);
        uint256[12] memory mu = [
            uint256(18446744069414584319),
            1,
            2,
            9223372034707292161,
            3,
            4,
            9223372034707292160,
            18446744069414584318,
            18446744069414584317,
            13835058052060938241,
            4611686017353646080,
            16140901060737761281
        ];
        for (uint256 i = 0; i < 12; i++) y[i] = _ea(s, _ek(x[i], mu[i]));
    }

    /// @dev Pushes the 94 constraint numerators of one statement at z, in SDK constraint order.
    function _aliStatement(Ali memory acc, uint256[] memory ood, uint256 b, uint256 batch, uint256[5] memory st)
        internal
        pure
    {
        uint256 w = WIDTH * batch;
        uint256[] memory cur = new uint256[](WIDTH);
        uint256[] memory nxt = new uint256[](WIDTH);
        uint256[] memory pre = new uint256[](PRE_WIDTH);
        for (uint256 j = 0; j < WIDTH; j++) {
            cur[j] = ood[b * WIDTH + j];
            nxt[j] = ood[w + b * WIDTH + j];
        }
        for (uint256 j = 0; j < PRE_WIDTH; j++) pre[j] = ood[2 * w + j];
        _aliRounds(acc, cur, nxt, pre);
        _aliLinks(acc, cur, nxt, pre);
        _aliBoundary(acc, cur, st);
    }

    /// @dev S-box registers (12), next state (12), capacity init (4).
    function _aliRounds(Ali memory acc, uint256[] memory cur, uint256[] memory nxt, uint256[] memory pre)
        internal
        pure
    {
        uint256 init = pre[0];
        uint256 full = pre[1];
        uint256 partial_ = pre[2];
        uint256[] memory a = new uint256[](12);
        uint256[] memory y = new uint256[](12);
        uint256[] memory c12 = new uint256[](12);
        uint256 sel0 = _ea(full, partial_);
        for (uint256 j = 0; j < 12; j++) {
            uint256 aj = _ea(cur[j], pre[10 + j]);
            a[j] = aj;
            uint256 s = cur[12 + j];
            uint256 cube = _em(_em(aj, aj), aj);
            _push(acc, _em(j == 0 ? sel0 : full, _es(s, cube)));
            y[j] = _em(_em(s, s), aj);
            c12[j] = cur[j];
        }
        uint256[12] memory eFull = _externalLayer(y);
        uint256[12] memory eInit = _externalLayer(c12);
        a[0] = y[0];
        uint256[12] memory ePart = _internalLayer(a);
        for (uint256 k = 0; k < 12; k++) {
            uint256 n = nxt[k];
            uint256 v = _ea(_em(full, _es(n, eFull[k])), _em(partial_, _es(n, ePart[k])));
            _push(acc, _ea(v, _em(init, _es(n, eInit[k]))));
        }
        for (uint256 i = 0; i < 4; i++) _push(acc, _em(init, _es(cur[8 + i], pre[22 + i])));
    }

    /// @dev Constant columns (13), bit boolean (1), copies (12), Merkle mux (16).
    function _aliLinks(Ali memory acc, uint256[] memory cur, uint256[] memory nxt, uint256[] memory pre) internal pure {
        uint256 cst = pre[3];
        uint256 bitc = pre[4];
        for (uint256 i = 0; i < 4; i++) _push(acc, _em(cst, _es(nxt[24 + i], cur[24 + i])));
        for (uint256 i = 0; i < 4; i++) _push(acc, _em(cst, _es(nxt[28 + i], cur[28 + i])));
        _push(acc, _em(bitc, _es(nxt[32], cur[32])));
        for (uint256 i = 0; i < 4; i++) _push(acc, _em(bitc, _es(nxt[33 + i], cur[33 + i])));
        _push(acc, _em(pre[5], _em(cur[32], _es(cur[32], uint256(1) << 64))));
        for (uint256 i = 0; i < 4; i++) _push(acc, _em(pre[6], _es(nxt[i], cur[i])));
        for (uint256 i = 0; i < 4; i++) _push(acc, _em(pre[7], _es(nxt[i], cur[24 + i])));
        for (uint256 i = 0; i < 4; i++) _push(acc, _em(pre[7], nxt[4 + i]));
        uint256[] memory src = new uint256[](4);
        for (uint256 i = 0; i < 4; i++) src[i] = cur[28 + i];
        _mux(acc, nxt, pre[8], src);
        for (uint256 i = 0; i < 4; i++) src[i] = cur[i];
        _mux(acc, nxt, pre[9], src);
    }

    /// @dev left = b ? sibling : source, right = b ? source : sibling (8 numerators).
    function _mux(Ali memory acc, uint256[] memory nxt, uint256 sel, uint256[] memory src) internal pure {
        uint256 b = nxt[32];
        for (uint256 i = 0; i < 4; i++) {
            uint256 sb = nxt[33 + i];
            _push(acc, _em(sel, _es(_es(nxt[i], src[i]), _em(b, _es(sb, src[i])))));
        }
        for (uint256 i = 0; i < 4; i++) {
            uint256 sb = nxt[33 + i];
            _push(acc, _em(sel, _es(_es(nxt[4 + i], sb), _em(b, _es(src[i], sb)))));
        }
    }

    /// @dev Boundaries (24): rows 0, 32, 63, 95, 223, 351.
    function _aliBoundary(Ali memory acc, uint256[] memory cur, uint256[5] memory st) internal pure {
        for (uint256 i = 0; i < 4; i++) _push(acc, _es(cur[i], cur[24 + i]));
        for (uint256 i = 0; i < 4; i++) _push(acc, _es(cur[4 + i], ((st[3] >> (32 * i)) & 0xffffffff) << 64));
        for (uint256 i = 0; i < 4; i++) _push(acc, _es(cur[i], cur[28 + i]));
        for (uint256 i = 0; i < 4; i++) _push(acc, _es(cur[i], ((st[2] >> (64 * i)) & M64) << 64));
        for (uint256 i = 0; i < 4; i++) _push(acc, _es(cur[i], ((st[0] >> (64 * i)) & M64) << 64));
        for (uint256 i = 0; i < 4; i++) _push(acc, _es(cur[i], ((st[1] >> (64 * i)) & M64) << 64));
    }

    /// @dev sum alpha^i C_i(z) / Z_i(z) == H_0(z) + z^N H_1(z) + z^{2N} H_2(z).
    function _aliHolds(uint256 z, uint256 alpha, uint256[] memory ood, uint256[5][] memory st)
        internal
        pure
        returns (bool)
    {
        uint256 batch = st.length;
        Ali memory acc = Ali({alpha: alpha, ap: uint256(1) << 64, k: 0, accT: 0, accB: [uint256(0), 0, 0, 0, 0, 0]});
        for (uint256 b = 0; b < batch; b++) _aliStatement(acc, ood, b, batch, st[b]);
        uint256 zN = z;
        for (uint256 i = 0; i < 9; i++) zN = _em(zN, zN);
        uint256 lhs = _em(acc.accT, _einv(_es(zN, uint256(1) << 64)));
        uint256[6] memory gRow = [
            uint256(1),
            17293822564807737345,
            10949047808060940701,
            12050543972821699434,
            3264989070758626945,
            6396200096592884887
        ];
        for (uint256 r = 0; r < 6; r++) lhs = _ea(lhs, _em(acc.accB[r], _einv(_es(z, gRow[r] << 64))));
        uint256 q = 2 * WIDTH * batch + PRE_WIDTH;
        uint256 rhs = _ea(_ea(ood[q], _em(zN, ood[q + 1])), _em(_em(zN, zN), ood[q + 2]));
        return lhs == rhs;
    }

    // ------------------------------------------------------------------ verification
    /// @dev Values shared by all queries of one verification.
    struct Ctx {
        uint256 cd; // calldata offset of the proof
        uint256 w; // trace columns, 37 * batch
        uint256 qlen; // bytes per query
        uint256 qbase; // calldata offset of query 0
        uint256 gp; // memory pointer to gamma^k, k < number of out-of-domain values
        uint256 sumZ; // sum of gamma^k v_k over the z group
        uint256 sumGZ; // sum over the g z group
        uint256 z0;
        uint256 z1;
        uint256 gz0;
        uint256 gz1;
        uint256 preCap; // memory pointer to the preprocessed cap
        uint256[6] betas;
        uint256[8] fin; // final polynomial coefficients, packed extension values
    }

    function _verify(bytes calldata proof, uint256[5][] memory st) internal pure returns (bool) {
        uint256 batch = st.length;
        // Exact length first: nothing else in the proof is read before this check.
        if (!_headerOk(proof, batch)) return false;
        for (uint256 b = 0; b < batch; b++) {
            if (!_statementOk(st[b])) return false;
        }
        Ctx memory c;
        uint256 cdOff;
        assembly ("memory-safe") {
            cdOff := proof.offset
        }
        c.cd = cdOff;
        c.w = WIDTH * batch;
        uint256 nOod = 2 * c.w + PRE_WIDTH + CHUNKS;

        bytes32 s = _absorbByte(INIT_STATE, OP_BATCH, batch);
        for (uint256 b = 0; b < batch; b++) s = _absorbStatement(s, b, st[b]);
        s = _absorbCap(s, 0, c.cd + OFF_TRACE_CAP);
        uint256 alpha;
        (s, alpha) = _squeezeExt(s, LABEL_ALPHA);
        s = _absorbCap(s, 1, c.cd + OFF_QUOT_CAP);
        uint256 z;
        (s, z) = _squeezeExt(s, LABEL_Z);
        if (z & M64 == 0) {
            (s, z) = _squeezeExt(s, LABEL_Z);
            if (z & M64 == 0) return false;
        }
        uint256[] memory ood = new uint256[](nOod);
        if (!_readExt(c.cd + OFF_OOD, ood)) return false;
        s = _absorbExtValues(s, c.cd + OFF_OOD, nOod);
        if (!_aliHolds(z, alpha, ood, st)) return false;

        uint256 gamma;
        (s, gamma) = _squeezeExt(s, LABEL_GAMMA);
        for (uint256 f = 0; f < 6; f++) {
            (s, c.betas[f]) = _squeezeExt(s, LABEL_BETA + f);
            if (f < FRI_LAYERS) s = _absorbCap(s, 2 + f, c.cd + OFF_FRI_CAPS + CAP_BYTES * f);
        }
        uint256 finCd = c.cd + OFF_OOD + 16 * nOod;
        {
            uint256[] memory fin = new uint256[](FINAL_DEGREE);
            if (!_readExt(finCd, fin)) return false;
            for (uint256 k = 0; k < FINAL_DEGREE; k++) c.fin[k] = fin[k];
        }
        s = _absorbRaw(s, OP_FINAL_POLY, finCd, 16 * FINAL_DEGREE);
        uint256 nonceCd = finCd + 16 * FINAL_DEGREE;
        if (!_grindOk(s, nonceCd)) return false;
        s = _absorbRaw(s, OP_NONCE, nonceCd, 8);
        uint256[QUERIES] memory idx;
        bool ok;
        (s, ok) = _sampleQueries(s, idx);
        if (!ok) return false;

        _deepSetup(c, gamma, z, ood);
        bytes32[16] memory preCap = preprocessedCap();
        uint256 preCapPtr;
        assembly ("memory-safe") {
            preCapPtr := preCap
        }
        c.preCap = preCapPtr;
        c.qbase = nonceCd + 8;
        c.qlen = QUERY_BASE + QUERY_PER_STATEMENT * batch;
        for (uint256 q = 0; q < QUERIES; q++) {
            if (!_query(c, c.qbase + q * c.qlen, idx[q])) return false;
        }
        return true;
    }

    /// @dev gamma powers in out-of-domain order and the two DEEP sums.
    function _deepSetup(Ctx memory c, uint256 gamma, uint256 z, uint256[] memory ood) internal pure {
        uint256 n = ood.length;
        uint256 w = c.w;
        uint256[] memory gp = new uint256[](n);
        uint256 p = uint256(1) << 64;
        uint256 sumZ = 0;
        uint256 sumGZ = 0;
        for (uint256 k = 0; k < n; k++) {
            gp[k] = p;
            uint256 t = _em(p, ood[k]);
            if (k >= w && k < 2 * w) sumGZ = _ea(sumGZ, t);
            else sumZ = _ea(sumZ, t);
            p = _em(p, gamma);
        }
        uint256 gpPtr;
        assembly ("memory-safe") {
            gpPtr := add(gp, 0x20)
        }
        c.gp = gpPtr;
        c.sumZ = sumZ;
        c.sumGZ = sumGZ;
        c.z0 = z >> 64;
        c.z1 = z & M64;
        c.gz0 = mulmod(c.z0, G, P);
        c.gz1 = mulmod(c.z1, G, P);
    }

    /// @dev Lazily reduced DEEP column sums at x (side 0) and -x (side 1). Each product is below 2^131 and
    ///      at most 251 products are summed, so no accumulator overflows. Also checks every opened
    ///      trace, preprocessed and quotient value is canonical.
    ///      Returns aZ(x), aGZ(x), aZ(-x), aGZ(-x) as packed extension values.
    function _deepSums(uint256 tCd, uint256 pCd, uint256 qCd, uint256 w, uint256 gp)
        internal
        pure
        returns (uint256 zx, uint256 gx, uint256 zn, uint256 gn, bool bad)
    {
        assembly ("memory-safe") {
            let zx0 := 0
            let zx1 := 0
            let gx0 := 0
            let gx1 := 0
            let zn0 := 0
            let zn1 := 0
            let gn0 := 0
            let gn1 := 0
            let b := 0
            let nOff := shl(3, w)
            for { let c := 0 } lt(c, w) { c := add(c, 1) } {
                let g := mload(add(gp, shl(5, c)))
                let h := mload(add(gp, shl(5, add(w, c))))
                let vx := shr(192, calldataload(add(tCd, shl(3, c))))
                let vn := shr(192, calldataload(add(add(tCd, nOff), shl(3, c))))
                b := or(b, or(iszero(lt(vx, P)), iszero(lt(vn, P))))
                let g0 := shr(64, g)
                let g1 := and(g, M64)
                let h0 := shr(64, h)
                let h1 := and(h, M64)
                zx0 := add(zx0, mul(g0, vx))
                zx1 := add(zx1, mul(g1, vx))
                zn0 := add(zn0, mul(g0, vn))
                zn1 := add(zn1, mul(g1, vn))
                gx0 := add(gx0, mul(h0, vx))
                gx1 := add(gx1, mul(h1, vx))
                gn0 := add(gn0, mul(h0, vn))
                gn1 := add(gn1, mul(h1, vn))
            }
            let gpPre := add(gp, shl(6, w))
            for { let c := 0 } lt(c, PRE_WIDTH) { c := add(c, 1) } {
                let g := mload(add(gpPre, shl(5, c)))
                let vx := shr(192, calldataload(add(pCd, shl(3, c))))
                let vn := shr(192, calldataload(add(add(pCd, 208), shl(3, c))))
                b := or(b, or(iszero(lt(vx, P)), iszero(lt(vn, P))))
                let g0 := shr(64, g)
                let g1 := and(g, M64)
                zx0 := add(zx0, mul(g0, vx))
                zx1 := add(zx1, mul(g1, vx))
                zn0 := add(zn0, mul(g0, vn))
                zn1 := add(zn1, mul(g1, vn))
            }
            let gpQ := add(gpPre, shl(5, PRE_WIDTH))
            for { let k := 0 } lt(k, CHUNKS) { k := add(k, 1) } {
                let g := mload(add(gpQ, shl(5, k)))
                let g0 := shr(64, g)
                let g1 := and(g, M64)
                let wx := calldataload(add(qCd, shl(4, k)))
                let wn := calldataload(add(add(qCd, 48), shl(4, k)))
                let ax := shr(192, wx)
                let bx := and(shr(128, wx), M64)
                let an := shr(192, wn)
                let bn := and(shr(128, wn), M64)
                b := or(b, or(or(iszero(lt(ax, P)), iszero(lt(bx, P))), or(iszero(lt(an, P)), iszero(lt(bn, P)))))
                zx0 := add(zx0, add(mul(g0, ax), mul(NR, mul(g1, bx))))
                zx1 := add(zx1, add(mul(g0, bx), mul(g1, ax)))
                zn0 := add(zn0, add(mul(g0, an), mul(NR, mul(g1, bn))))
                zn1 := add(zn1, add(mul(g0, bn), mul(g1, an)))
            }
            zx := or(shl(64, mod(zx0, P)), mod(zx1, P))
            gx := or(shl(64, mod(gx0, P)), mod(gx1, P))
            zn := or(shl(64, mod(zn0, P)), mod(zn1, P))
            gn := or(shl(64, mod(gn0, P)), mod(gn1, P))
            bad := b
        }
    }

    /// @dev One arity-2 fold: (a + b) / 2 + beta (a - b) inv2x, with inv2x = 1 / (2 x).
    function _fold(uint256 a, uint256 b, uint256 beta, uint256 inv2x) internal pure returns (uint256) {
        return _ea(_ek(_ea(a, b), INV2), _em(beta, _ek(_es(a, b), inv2x)));
    }

    function _query(Ctx memory c, uint256 qo, uint256 i) internal pure returns (bool) {
        uint256 w = c.w;
        uint256 preCd = qo + 16 * w + 224;
        uint256 quotCd = preCd + 640;
        if (!_capPath(_leafHash(qo, 2 * w), i, qo + 16 * w, 7, c.cd + OFF_TRACE_CAP, false)) return false;
        if (!_capPath(_leafHash(preCd, 2 * PRE_WIDTH), i, preCd + 416, 7, c.preCap, true)) return false;
        if (!_capPath(_leafHash(quotCd, 4 * CHUNKS), i, quotCd + 96, 7, c.cd + OFF_QUOT_CAP, false)) return false;

        uint256 value;
        uint256 x = mulmod(SHIFT, _pow(OMEGA_D, i), P);
        uint256 ix;
        {
            (uint256 zx, uint256 gx, uint256 zn, uint256 gn, bool bad) = _deepSums(qo, preCd, quotCd, w, c.gp);
            if (bad) return false;
            // 1 / (x - z), 1 / (-x - z), 1 / (x - g z), 1 / (-x - g z) and 1 / x with one inversion.
            uint256 xn = P - x;
            uint256 d1 = addmod(x, P - c.z0, P);
            uint256 d2 = addmod(xn, P - c.z0, P);
            uint256 d3 = addmod(x, P - c.gz0, P);
            uint256 d4 = addmod(xn, P - c.gz0, P);
            uint256 zz = mulmod(NR, mulmod(c.z1, c.z1, P), P);
            uint256 gg = mulmod(NR, mulmod(c.gz1, c.gz1, P), P);
            uint256[5] memory nrm = [
                addmod(mulmod(d1, d1, P), P - zz, P),
                addmod(mulmod(d2, d2, P), P - zz, P),
                addmod(mulmod(d3, d3, P), P - gg, P),
                addmod(mulmod(d4, d4, P), P - gg, P),
                x
            ];
            uint256[5] memory inv = _batchInv5(nrm);
            ix = inv[4];
            // (d - z1 u)^-1 = (d + z1 u) / norm
            uint256 qx = _ea(
                _em(_es(zx, c.sumZ), (mulmod(d1, inv[0], P) << 64) | mulmod(c.z1, inv[0], P)),
                _em(_es(gx, c.sumGZ), (mulmod(d3, inv[2], P) << 64) | mulmod(c.gz1, inv[2], P))
            );
            uint256 qn = _ea(
                _em(_es(zn, c.sumZ), (mulmod(d2, inv[1], P) << 64) | mulmod(c.z1, inv[1], P)),
                _em(_es(gn, c.sumGZ), (mulmod(d4, inv[3], P) << 64) | mulmod(c.gz1, inv[3], P))
            );
            value = _fold(qx, qn, c.betas[0], mulmod(INV2, ix, P));
        }
        return _fri(c, quotCd + 96 + 224, i, x, ix, value);
    }

    /// @dev Montgomery batch inversion of 5 non-zero values with one field inversion.
    function _batchInv5(uint256[5] memory a) internal pure returns (uint256[5] memory out) {
        uint256 acc = 1;
        for (uint256 k = 0; k < 5; k++) {
            out[k] = acc;
            acc = mulmod(acc, a[k], P);
        }
        uint256 u = _inv(acc);
        for (uint256 k = 5; k > 0; k--) {
            out[k - 1] = mulmod(u, out[k - 1], P);
            u = mulmod(u, a[k - 1], P);
        }
    }

    /// @dev FRI query phase. Layer f (0..4) has pair leaves at i mod 2^(10 - f); its point is
    ///      +-x^(2^(f + 1)), with the sign set by bit 10 - f of i, so 1 / (2 x_f) follows from 1 / x by squaring.
    function _fri(Ctx memory c, uint256 fo, uint256 i, uint256 x, uint256 ix, uint256 value)
        internal
        pure
        returns (bool)
    {
        for (uint256 f = 0; f < FRI_LAYERS; f++) {
            uint256 depth = 10 - f;
            uint256 leaf = i & ((uint256(1) << depth) - 1);
            uint256 wv;
            uint256 wv2;
            assembly ("memory-safe") {
                wv := calldataload(fo)
                wv2 := calldataload(add(fo, 16))
            }
            uint256 a0 = wv >> 192;
            uint256 a1 = (wv >> 128) & M64;
            uint256 b0 = wv2 >> 192;
            uint256 b1 = (wv2 >> 128) & M64;
            if (a0 >= P || a1 >= P || b0 >= P || b1 >= P) return false;
            uint256 pathLen = depth - 4;
            if (!_capPath(_leafHash(fo, 4), leaf, fo + 32, pathLen, c.cd + OFF_FRI_CAPS + CAP_BYTES * f, false)) {
                return false;
            }
            uint256 a = (a0 << 64) | a1;
            uint256 b = (b0 << 64) | b1;
            bool upper = (i >> depth) & 1 == 1;
            if (value != (upper ? b : a)) return false;
            ix = mulmod(ix, ix, P);
            uint256 inv2x = mulmod(INV2, ix, P);
            if (upper && inv2x != 0) inv2x = P - inv2x;
            value = _fold(a, b, c.betas[f + 1], inv2x);
            fo += 32 + 32 * pathLen;
        }
        // final layer point x^64 on the 64-point coset 7^64 <omega_64>
        uint256 xf = x;
        for (uint256 k = 0; k < 6; k++) xf = mulmod(xf, xf, P);
        uint256 acc = 0;
        for (uint256 k = FINAL_DEGREE; k > 0; k--) acc = _ea(_ek(acc, xf), c.fin[k - 1]);
        return acc == value;
    }
}
