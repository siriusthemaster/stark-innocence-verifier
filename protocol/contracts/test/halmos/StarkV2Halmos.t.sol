// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StarkV2Harness, StarkSweepBenchHarness} from "./StarkV2Harness.sol";

/// @dev Halmos symbolic checks (run from protocol/contracts: halmos). Forge does not run check_ functions.
contract StarkV2HalmosTest {
    uint256 internal constant P = 0xFFFFFFFF00000001;
    uint256 internal constant M64 = 0xFFFFFFFFFFFFFFFF;
    StarkV2Harness internal h;
    StarkSweepBenchHarness internal bench;

    function setUp() public {
        h = new StarkV2Harness();
        bench = new StarkSweepBenchHarness(address(h));
    }

    // ------------------------------------------------------------------ length and header
    function check_proofLengthFormula(uint256 b) public view {
        uint256 len = h.proofLength(b);
        if (b >= 1 && b <= 3) assert(len == 67_678 + 20_128 * b);
        else assert(len == 0);
    }

    /// @dev Any proof whose length is not the exact length for the batch is rejected by the header check,
    ///      whatever its bytes are, and any batch outside 1..3 is rejected.
    function check_headerRejectsWrongLength(bytes calldata proof, uint256 batch) public view {
        bool ok = h.headerOk(proof, batch);
        if (batch == 0 || batch > 3 || proof.length != 67_678 + 20_128 * batch) assert(!ok);
    }

    /// @dev verify and verifyBatch return false for every proof that does not have an exact length.
    function check_verifyRejectsWrongLength(bytes calldata proof, uint256[5] calldata s) public view {
        if (proof.length == 87_806) return;
        assert(!h.verify(proof, s));
        assert(!h.verifyProof(proof, s));
    }

    function check_verifyBatchRejectsWrongLength(bytes calldata proof, uint256[5] calldata s) public view {
        for (uint256 batch = 0; batch < 5; batch++) {
            uint256[5][] memory st = new uint256[5][](batch);
            for (uint256 i = 0; i < batch; i++) st[i] = s;
            if (batch >= 1 && batch <= 3 && proof.length == 67_678 + 20_128 * batch) continue;
            assert(!h.verifyBatch(proof, st));
        }
    }

    // ------------------------------------------------------------------ canonical field rejection
    /// @dev statementOk iff every digest limb is below p and the value is below 2^128.
    function check_statementCanonical(uint256[5] memory s) public view {
        bool spec = s[3] < (uint256(1) << 128);
        for (uint256 j = 0; j < 3; j++) {
            for (uint256 i = 0; i < 4; i++) {
                if ((s[j] >> (64 * i)) & M64 >= P) spec = false;
            }
        }
        assert(h.statementOk(s) == spec);
    }

    /// @dev An extension value read from the proof is accepted iff both 8-byte coordinates are below p,
    ///      and is then packed without change.
    function check_readExtCanonical(uint64 c0, uint64 c1) public view {
        (bool ok, uint256 packed) = h.readExt(abi.encodePacked(c0, c1, bytes16(0)));
        assert(ok == (uint256(c0) < P && uint256(c1) < P));
        assert(packed == (uint256(c0) << 64) | uint256(c1));
    }

    function check_squeezeExtCanonical(bytes32 s, uint8 label) public view {
        uint256 e = h.squeezeExt(s, label);
        assert(e >> 64 < P);
        assert(e & M64 < P);
        assert(e >> 128 == 0);
    }

    function check_squeezeIndexInDomain(bytes32 s, uint8 q) public view {
        assert(h.squeezeIndex(s, q) < 2048);
    }

    function check_extAddSubCanonical(uint64 a0, uint64 a1, uint64 b0, uint64 b1) public view {
        if (a0 >= P || a1 >= P || b0 >= P || b1 >= P) return;
        uint256 a = (uint256(a0) << 64) | a1;
        uint256 b = (uint256(b0) << 64) | b1;
        uint256 s = h.ea(a, b);
        uint256 d = h.es(a, b);
        assert(s >> 64 == addmod(a0, b0, P) && s & M64 == addmod(a1, b1, P));
        assert(d >> 64 == addmod(a0, P - b0, P) && d & M64 == addmod(a1, P - b1, P));
        assert(s >> 128 == 0 && d >> 128 == 0);
    }

    // ------------------------------------------------------------------ sweep harness prechecks
    /// @dev The harness digest precheck is exactly the limb rule: every 64-bit limb below p.
    function check_benchDigestCanonical(uint256 d) public view {
        bool spec = true;
        for (uint256 i = 0; i < 4; i++) {
            if (((d >> (64 * i)) & M64) >= P) spec = false;
        }
        assert(bench.isCanonicalDigest(d) == spec);
    }

    /// @dev The harness prechecks accept a digest and value exactly when the verifier statement check does,
    ///      so the harness never rejects a statement the verifier could accept.
    function check_benchPrecheckMatchesVerifier(uint256 d, uint256 value, uint256 ctx) public view {
        uint256[5] memory s = [d, d, d, value, ctx];
        bool bench_ = bench.isCanonicalDigest(d) && value < bench.MAX_VALUE();
        assert(h.statementOk(s) == bench_);
    }
}
