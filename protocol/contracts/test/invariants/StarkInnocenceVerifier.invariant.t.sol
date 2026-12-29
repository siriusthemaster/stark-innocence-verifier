// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {StarkInnocenceVerifier} from "../../src/StarkInnocenceVerifier.sol";

contract VerifierHandler is Test {
    StarkInnocenceVerifier public immutable V;
    bytes public proof;
    uint256[5] public statement;
    uint256 public acceptedInvalid;
    uint256 public rejectedValid;
    uint256 public calls;

    constructor(StarkInnocenceVerifier v, bytes memory p, uint256[5] memory s) {
        V = v;
        proof = p;
        statement = s;
    }

    function checkValid() external {
        calls++;
        if (!V.verify(proof, statement)) rejectedValid++;
    }

    function mutateProof(uint256 index, uint8 mask) external {
        calls++;
        index = bound(index, 0, proof.length - 1);
        if (mask == 0) mask = 1;
        bytes memory bad = proof;
        bad[index] = bytes1(uint8(bad[index]) ^ mask);
        if (V.verify(bad, statement)) acceptedInvalid++;
    }

    function mutateStatement(uint256 field, uint256 delta) external {
        calls++;
        field = bound(field, 0, 4);
        delta = bound(delta, 1, type(uint128).max);
        uint256[5] memory bad = statement;
        unchecked {
            bad[field] += delta;
        }
        if (V.verify(proof, bad)) acceptedInvalid++;
    }
}

contract StarkInnocenceVerifierInvariantTest is StdInvariant, Test {
    VerifierHandler handler;

    function setUp() public {
        StarkInnocenceVerifier v = new StarkInnocenceVerifier();
        string memory json = vm.readFile("test/fixtures/stark_v2_proofs.json");
        bytes memory proof = vm.parseJsonBytes(json, ".single.proof");
        uint256[] memory s = vm.parseJsonUintArray(json, ".single.statement");
        handler = new VerifierHandler(v, proof, [s[0], s[1], s[2], s[3], s[4]]);
        targetContract(address(handler));
    }

    /// @notice Soundness: no mutated proof or statement is ever accepted.
    function invariant_noInvalidProofAccepted() public view {
        assertEq(handler.acceptedInvalid(), 0);
    }

    /// @notice Completeness: the valid proof stays accepted.
    function invariant_validProofAlwaysAccepted() public view {
        assertEq(handler.rejectedValid(), 0);
    }
}
