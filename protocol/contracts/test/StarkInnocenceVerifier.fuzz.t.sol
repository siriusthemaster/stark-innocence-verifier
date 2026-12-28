// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StarkInnocenceVerifier} from "../src/StarkInnocenceVerifier.sol";

/// @dev Commit-SHA-seeded fuzz tests. scripts/forge-seeded.sh sets FOUNDRY_FUZZ_SEED from HEAD.
contract StarkInnocenceVerifierFuzzTest is Test {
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

    function testFuzz_flipAnyProofByteRejected(uint256 index, uint8 mask) public view {
        index = bound(index, 0, proof.length - 1);
        if (mask == 0) mask = 1;
        bytes memory bad = proof;
        bad[index] = bytes1(uint8(bad[index]) ^ mask);
        assertFalse(v.verify(bad, st));
    }

    function testFuzz_mutateStatementRejected(uint256 field, uint256 delta) public view {
        field = bound(field, 0, 4);
        delta = bound(delta, 1, type(uint128).max);
        uint256[5] memory bad = st;
        bad[field] += delta;
        assertFalse(v.verify(proof, bad));
    }

    function testFuzz_batchStatementMutationRejected(uint256 which, uint256 field, uint256 delta) public view {
        which = bound(which, 0, 2);
        field = bound(field, 0, 4);
        delta = bound(delta, 1, type(uint128).max);
        uint256[5][] memory bad = new uint256[5][](3);
        for (uint256 i = 0; i < 3; i++) bad[i] = batchSt[i];
        bad[which][field] += delta;
        assertFalse(v.verifyBatch(batchProof, bad));
    }

    function testFuzz_truncationRejected(uint256 cut) public view {
        cut = bound(cut, 1, proof.length);
        bytes memory bad = new bytes(proof.length - cut);
        for (uint256 i = 0; i < bad.length; i++) bad[i] = proof[i];
        assertFalse(v.verify(bad, st));
    }
}
