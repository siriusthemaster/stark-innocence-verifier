// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {V2Fixtures} from "./V2Fixtures.sol";

/// @dev Proof format v2 (SIV2-A): SDK fixtures, tampering, batches, statement encoding and constants.
contract StarkInnocenceVerifierTest is V2Fixtures {
    // single proof layout (batch 1)
    uint256 internal constant OFF_OOD = 3590;
    uint256 internal constant OFF_FINAL = 3590 + 16 * 103;
    uint256 internal constant OFF_NONCE = OFF_FINAL + 128;
    uint256 internal constant OFF_Q0 = OFF_NONCE + 8;
    uint256 internal constant QLEN1 = 2576;

    function setUp() public {
        _loadFixtures();
    }

    // ------------------------------------------------------------------ fixtures
    function test_sdkFixturesVerify() public view {
        assertTrue(v.verify(proof1, st1), "single");
        assertTrue(v.verifyProof(proof1, st1), "single alias");
        assertTrue(v.verifyBatch(proof1, _one(st1)), "single as batch of one");
        assertTrue(v.verifyBatch(proof2, _copy(st2)), "batch2");
        assertTrue(v.verifyBatch(proof3, _copy(st3)), "batch3");
        assertTrue(v.verify(sweepProof, sweepSt), "sweep");
    }

    function test_proofLengthsMatchFixtures() public view {
        assertEq(v.proofLength(1), proof1.length);
        assertEq(v.proofLength(2), proof2.length);
        assertEq(v.proofLength(3), proof3.length);
        assertEq(proof1.length, 87_806);
        assertEq(proof2.length, 107_934);
        assertEq(proof3.length, 128_062);
        assertEq(v.proofLength(0), 0);
        assertEq(v.proofLength(4), 0);
    }

    function test_preprocessedRootIsCapRoot() public view {
        bytes32[16] memory cap = v.preprocessedCap();
        bytes32[] memory level = new bytes32[](16);
        for (uint256 i = 0; i < 16; i++) level[i] = cap[i];
        for (uint256 n = 16; n > 1; n >>= 1) {
            for (uint256 i = 0; i < n / 2; i++) {
                level[i] = keccak256(abi.encodePacked(uint8(1), level[2 * i], level[2 * i + 1]));
            }
        }
        assertEq(level[0], v.PREPROCESSED_ROOT());
        string memory json = vm.readFile(FIXTURES);
        assertEq(vm.parseJsonBytes32(json, ".preprocessedRoot"), v.PREPROCESSED_ROOT());
    }

    function test_initStateEncodesParameterSet() public view {
        bytes32 expected = keccak256(
            abi.encodePacked(
                "stark-innocence-verifier.v2",
                uint8(1), // parameter set SIV2-A
                uint16(512), // N
                uint8(8), // blowup
                uint8(32), // queries
                uint8(20), // grinding bits
                uint8(2), // fold arity
                uint8(8), // final degree
                uint8(4), // cap height
                uint16(37), // trace width
                uint16(26), // preprocessed width
                uint16(94), // constraints
                uint64(7), // extension non-residue
                v.PREPROCESSED_ROOT()
            )
        );
        assertEq(v.INIT_STATE(), expected);
    }

    // ------------------------------------------------------------------ format and length
    function test_v1ProofsRejected() public view {
        string memory json = vm.readFile("test/fixtures/stark_proofs.json");
        bytes memory p = vm.parseJsonBytes(json, ".single.proof");
        assertEq(bytes4(p[0]) | (bytes4(p[1]) >> 8) | (bytes4(p[2]) >> 16) | (bytes4(p[3]) >> 24), bytes4("SIV1"));
        assertFalse(v.verify(p, _row(json, ".single.statement")));
        assertFalse(v.verify(p, st1));
        bytes memory pb = vm.parseJsonBytes(json, ".batch.proof");
        assertFalse(v.verifyBatch(pb, _rows(json, ".batch.statements", 3)));
        // the v2 single proof relabelled as v1
        assertFalse(v.verify(_flip(proof1, 3, 0x32 ^ 0x31), st1));
    }

    function test_headerRejected() public view {
        for (uint256 k = 0; k < 6; k++) assertFalse(v.verify(_flip(proof1, k, 0x01), st1));
        assertFalse(v.verify(_flip(proof1, 4, 0x03), st1), "parameter set 2");
        assertFalse(v.verify(_flip(proof1, 5, 0x03), st1), "batch byte 2");
    }

    function test_exactLengthRequired() public view {
        assertFalse(v.verify(_truncate(proof1, proof1.length - 1), st1));
        assertFalse(v.verify(bytes.concat(proof1, hex"00"), st1));
        assertFalse(v.verify(bytes.concat(proof1, new bytes(32)), st1));
        assertFalse(v.verify(hex"", st1));
        assertFalse(v.verify(_truncate(proof1, 6), st1));
        // a batch2 proof for one statement and a single proof for two
        assertFalse(v.verify(proof2, st1));
        uint256[5][] memory two = _copy(st2);
        assertFalse(v.verifyBatch(proof1, two));
    }

    // ------------------------------------------------------------------ tampering
    function test_tamperedSectionsRejected() public view {
        uint256[7] memory caps = [uint256(6), 518, 1030, 1542, 2054, 2566, 3078];
        for (uint256 t = 0; t < 7; t++) {
            assertFalse(v.verify(_flip(proof1, caps[t], 0x80), st1), "cap first byte");
            assertFalse(v.verify(_flip(proof1, caps[t] + 511, 0x01), st1), "cap last byte");
        }
        for (uint256 k = 0; k < 103; k += 7) {
            assertFalse(v.verify(_flip(proof1, OFF_OOD + 16 * k + 7, 0x01), st1), "ood c0");
            assertFalse(v.verify(_flip(proof1, OFF_OOD + 16 * k + 15, 0x01), st1), "ood c1");
        }
        for (uint256 k = 0; k < 8; k++) {
            assertFalse(v.verify(_flip(proof1, OFF_FINAL + 16 * k + 7, 0x01), st1), "final");
        }
        assertFalse(v.verify(_flip(proof1, OFF_NONCE + 7, 0x01), st1), "nonce");
        // every 8-byte word of query 5, flipped in place on one copy
        bytes memory q = bytes.concat(proof1);
        uint256 b = OFF_Q0 + 5 * QLEN1;
        for (uint256 o = 0; o < QLEN1; o += 8) {
            q[b + o + 7] ^= 0x04;
            assertFalse(v.verify(q, st1), "query 5");
            q[b + o + 7] ^= 0x04;
        }
        assertTrue(v.verify(q, st1), "restored copy");
        assertFalse(v.verify(_flip(proof1, proof1.length - 1, 0x01), st1), "last byte");
    }

    function test_nonCanonicalProofElementsRejected() public view {
        uint256[6] memory offs = [
            OFF_OOD,
            OFF_OOD + 8,
            OFF_FINAL + 16 * 7 + 8,
            OFF_Q0, // trace value
            OFF_Q0 + 16 * 37 + 224, // preprocessed value
            OFF_Q0 + 16 * 37 + 224 + 640 // quotient value
        ];
        for (uint256 k = 0; k < offs.length; k++) {
            assertFalse(v.verify(_setWord(proof1, offs[k], uint64(P)), st1), "p");
            assertFalse(v.verify(_setWord(proof1, offs[k], type(uint64).max), st1), "2^64 - 1");
        }
        // FRI value of layer 1 in query 0
        uint256 fri1 = OFF_Q0 + 16 * 37 + 224 + 640 + 96 + 224;
        assertFalse(v.verify(_setWord(proof1, fri1, uint64(P)), st1));
    }

    function test_statementFieldsBound() public view {
        for (uint256 j = 0; j < 5; j++) {
            uint256[5] memory bad = st1;
            bad[j] ^= 1;
            assertFalse(v.verify(proof1, bad), "field xor 1");
        }
        uint256[5] memory hi = st1;
        hi[4] ^= 1 << 255;
        assertFalse(v.verify(proof1, hi), "contextHash high bit");
        // replay of a proof against another statement
        assertFalse(v.verify(proof1, st2[1]));
        assertFalse(v.verify(proof1, sweepSt));
    }

    function test_nonCanonicalStatementRejected() public view {
        for (uint256 j = 0; j < 3; j++) {
            for (uint256 i = 0; i < 4; i++) {
                uint256[5] memory bad = st1;
                bad[j] = (bad[j] & ~(uint256(type(uint64).max) << (64 * i))) | (P << (64 * i));
                assertFalse(v.verify(proof1, bad), "limb = p");
            }
        }
        uint256[5] memory val = st1;
        val[3] = 1 << 128;
        assertFalse(v.verify(proof1, val), "value 2^128");
        val[3] = st1[3] | (1 << 200);
        assertFalse(v.verify(proof1, val), "value above 2^128");
    }

    // ------------------------------------------------------------------ batches
    function test_batchBindingAndOrder() public view {
        uint256[5][] memory s3 = _copy(st3);
        (s3[0], s3[1]) = (s3[1], s3[0]);
        assertFalse(v.verifyBatch(proof3, s3), "swap 0 1");
        s3 = _copy(st3);
        (s3[1], s3[2]) = (s3[2], s3[1]);
        assertFalse(v.verifyBatch(proof3, s3), "swap 1 2");
        s3 = _copy(st3);
        s3[2][2] ^= 1;
        assertFalse(v.verifyBatch(proof3, s3), "statement 2 mutated");
        s3 = _copy(st3);
        s3[1][4] ^= 1;
        assertFalse(v.verifyBatch(proof3, s3), "statement 1 contextHash");
        // prefix of the batch statements
        uint256[5][] memory two = new uint256[5][](2);
        two[0] = st3[0];
        two[1] = st3[1];
        assertFalse(v.verifyBatch(proof3, two));
        assertFalse(v.verifyBatch(proof2, _one(st2[0])));
        // the batch2 statements are the first two of batch3, but the proofs differ
        assertFalse(v.verifyBatch(proof2, _copy(st3)));
        assertFalse(v.verifyBatch(_flip(proof3, proof3.length - 5, 0x02), _copy(st3)));
        assertFalse(v.verifyBatch(_flip(proof3, OFF_Q0 + 16 * 74 + 8 * 74 + 7, 0x01), _copy(st3)));
    }

    function test_batchSizeLimits() public view {
        assertFalse(v.verifyBatch(proof1, new uint256[5][](0)));
        uint256[5][] memory four = new uint256[5][](4);
        for (uint256 i = 0; i < 3; i++) four[i] = st3[i];
        four[3] = st1;
        assertFalse(v.verifyBatch(proof3, four));
        bytes memory p4 = new bytes(67_678 + 20_128 * 4);
        p4[0] = "S";
        p4[1] = "I";
        p4[2] = "V";
        p4[3] = "2";
        p4[4] = 0x01;
        p4[5] = 0x04;
        assertFalse(v.verifyBatch(p4, four));
    }
}
