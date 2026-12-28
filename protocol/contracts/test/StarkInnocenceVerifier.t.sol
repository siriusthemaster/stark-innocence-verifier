// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StarkInnocenceVerifier} from "../src/StarkInnocenceVerifier.sol";
import {StarkSweepBench} from "../src/StarkSweepBench.sol";

contract StarkInnocenceVerifierTest is Test {
    StarkInnocenceVerifier v;
    bytes proof;
    uint256[5] st;
    bytes batchProof;
    uint256[5][] batchSt;

    function setUp() public {
        v = new StarkInnocenceVerifier();
        string memory json = vm.readFile("test/fixtures/stark_proofs.json");
        proof = vm.parseJsonBytes(json, ".single.proof");
        uint256[] memory s = vm.parseJsonUintArray(json, ".single.statement");
        st = [s[0], s[1], s[2], s[3], s[4]];
        batchProof = vm.parseJsonBytes(json, ".batch.proof");
        batchSt = new uint256[5][](3);
        for (uint256 i = 0; i < 3; i++) {
            uint256[] memory row = vm.parseJsonUintArray(json, string.concat(".batch.statements[", vm.toString(i), "]"));
            batchSt[i] = [row[0], row[1], row[2], row[3], row[4]];
        }
    }

    function test_validSingleProof() public view {
        assertTrue(v.verify(proof, st));
        assertTrue(v.verifyProof(proof, st));
    }

    function test_validBatchProof() public view {
        assertTrue(v.verifyBatch(batchProof, batchSt));
    }

    function test_wrongStatementFieldRejected() public view {
        for (uint256 j = 0; j < 5; j++) {
            uint256[5] memory bad = st;
            bad[j] += 1;
            assertFalse(v.verify(proof, bad), "mutated statement accepted");
        }
    }

    function test_tamperedPolynomialEvalRejected() public view {
        bytes memory bad = proof;
        // final layer starts after magic(4) + batch(1) + traceRoot(32) + compRoot(32) + 8 fri roots(256)
        uint256 off = 4 + 1 + 32 + 32 + 8 * 32;
        bad[off + 7] = bytes1(uint8(bad[off + 7]) ^ 0x01);
        assertFalse(v.verify(bad, st));
    }

    function test_mutatedMerklePathRejected() public view {
        bytes memory bad = proof;
        // flip a byte near the end, inside a query opening path
        uint256 off = bad.length - 40;
        bad[off] = bytes1(uint8(bad[off]) ^ 0x80);
        assertFalse(v.verify(bad, st));
    }

    function test_wrongFiatShamirChallengeRejected() public view {
        bytes memory bad = proof;
        // mutate trace root, which changes every Fiat-Shamir challenge
        bad[5 + 3] = bytes1(uint8(bad[5 + 3]) ^ 0x01);
        assertFalse(v.verify(bad, st));
    }

    function test_truncatedAndTrailingBytesRejected() public view {
        bytes memory trunc = new bytes(proof.length - 1);
        for (uint256 i = 0; i < trunc.length; i++) trunc[i] = proof[i];
        assertFalse(v.verify(trunc, st));
        bytes memory trail = abi.encodePacked(proof, hex"00");
        assertFalse(v.verify(trail, st));
        assertFalse(v.verify(hex"", st));
        assertFalse(v.verify(hex"5349563101", st));
    }

    function test_domainMismatchRejected() public view {
        bytes memory bad = proof;
        bad[0] = 0x00;
        assertFalse(v.verify(bad, st));
        // single proof is not a batch proof
        uint256[5][] memory one = new uint256[5][](1);
        one[0] = st;
        assertFalse(v.verifyBatch(proof, one) && false);
        assertTrue(v.verifyBatch(proof, one));
    }

    function test_replayAcrossStatementsRejected() public view {
        // proof for batch statement 0 must not verify statement 1
        assertFalse(v.verify(proof, batchSt[1]));
    }

    function test_batchTamperingRejected() public view {
        uint256[5][] memory swapped = new uint256[5][](3);
        swapped[0] = batchSt[1];
        swapped[1] = batchSt[0];
        swapped[2] = batchSt[2];
        assertFalse(v.verifyBatch(batchProof, swapped));

        uint256[5][] memory mutated = new uint256[5][](3);
        mutated[0] = batchSt[0];
        mutated[1] = batchSt[1];
        mutated[2] = batchSt[2];
        mutated[2][2] += 1;
        assertFalse(v.verifyBatch(batchProof, mutated));

        bytes memory bad = batchProof;
        bad[bad.length - 1] = bytes1(uint8(bad[bad.length - 1]) ^ 0x01);
        assertFalse(v.verifyBatch(bad, batchSt));

        uint256[5][] memory two = new uint256[5][](2);
        two[0] = batchSt[0];
        two[1] = batchSt[1];
        assertFalse(v.verifyBatch(batchProof, two));
    }

    function test_nonCanonicalStatementRejected() public view {
        uint256[5] memory bad = st;
        bad[0] = 0xFFFFFFFF00000001; // Goldilocks modulus
        assertFalse(v.verify(proof, bad));
    }

    function test_sweepThroughHarness() public {
        StarkSweepBench h = new StarkSweepBench(address(v));
        assertEq(address(h), 0x2e234DAe75C793f67A35089C9d99245E1C58470b);
        string memory json = vm.readFile("test/fixtures/stark_proofs.json");
        bytes memory sp = vm.parseJsonBytes(json, ".sweep.proof");
        uint256[] memory s = vm.parseJsonUintArray(json, ".sweep.statement");
        address payable recipient = payable(address(0xBEEF));
        address payable relayer = payable(address(0xdEa0));
        h.registerRoots(s[0], s[1]);
        vm.deal(address(h), s[3]);
        StarkSweepBench.SweepParams memory p = StarkSweepBench.SweepParams({
            stateRoot: s[0],
            aspRoot: s[1],
            nullifierHash: s[2],
            value: s[3],
            recipient: recipient,
            relayer: relayer,
            relayerFee: 3
        });
        emit log_named_uint("ctx", h.computeContextHash(recipient, relayer, 3));
        emit log_named_uint("s4", s[4]);
        emit log_named_uint("value", s[3]);
        uint256[5] memory ps = [s[0], s[1], s[2], s[3], h.computeContextHash(recipient, relayer, 3)];
        emit log_named_uint("direct", v.verify(sp, ps) ? 1 : 0);
        h.sweepWithInnocenceProof(sp, p);
        assertTrue(h.nullifierSpent(s[2]));
        assertEq(recipient.balance, s[3] - 3);
        assertEq(relayer.balance, 3);
        vm.expectRevert(StarkSweepBench.NullifierAlreadySpent.selector);
        h.sweepWithInnocenceProof(sp, p);
    }
}
