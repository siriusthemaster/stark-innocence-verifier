// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {V2Fixtures} from "./V2Fixtures.sol";

/// @dev Solidity and SDK verdicts agree on every vector produced by protocol/sdk/generate-mutations.ts.
contract StarkV2AgreementTest is V2Fixtures {
    string internal constant MUTATIONS = "test/fixtures/stark_v2_mutations.json";
    string internal constant ADVERSARIAL = "test/fixtures/stark_v2_adversarial.json";

    function setUp() public {
        _loadFixtures();
    }

    function _target(uint256 t) internal view returns (bytes memory p, uint256[5][] memory s) {
        if (t == 0) return (proof1, _one(st1));
        if (t == 1) return (proof2, _copy(st2));
        if (t == 2) return (proof3, _copy(st3));
        return (sweepProof, _one(sweepSt));
    }

    function _apply(uint256 op, uint256 a, uint256 b, uint256 c, bytes memory p, uint256[5][] memory s)
        internal
        pure
        returns (bytes memory, uint256[5][] memory)
    {
        if (op == 0) return (_flip(p, a, uint8(b)), s);
        if (op == 1) return (_setWord(p, a, uint64(b)), s);
        if (op == 2) return (_truncate(p, a), s);
        if (op == 3) return (bytes.concat(p, new bytes(a)), s);
        if (op == 4) {
            s[a][b] = c;
        } else if (op == 5) {
            unchecked {
                s[a][b] += c;
            }
        } else if (op == 6) {
            (s[a], s[b]) = (s[b], s[a]);
        } else if (op == 7) {
            uint256[5][] memory r = new uint256[5][](a);
            for (uint256 i = 0; i < a; i++) r[i] = s[i];
            s = r;
        } else {
            revert("op");
        }
        return (p, s);
    }

    function _solidityVerdict(bytes memory p, uint256[5][] memory s) internal view returns (bool) {
        bool viaBatch = v.verifyBatch(p, s);
        if (s.length == 1) assertEq(v.verify(p, s[0]), viaBatch, "verify and verifyBatch differ");
        return viaBatch;
    }

    function runVector(uint256 target, uint256 op, uint256 a, uint256 b, uint256 c) external view returns (bool) {
        (bytes memory p, uint256[5][] memory s) = _target(target);
        (p, s) = _apply(op, a, b, c, p, s);
        return _solidityVerdict(p, s);
    }

    /// @dev Runs vectors [part * n / PARTS, (part + 1) * n / PARTS) and returns how many were accepted.
    function _runPart(uint256 part) internal view returns (uint256 accepted) {
        string memory json = vm.readFile(MUTATIONS);
        uint256 n = vm.parseJsonUint(json, ".count");
        string[] memory names = vm.parseJsonStringArray(json, ".name");
        uint256[] memory target = vm.parseJsonUintArray(json, ".target");
        uint256[] memory op = vm.parseJsonUintArray(json, ".op");
        uint256[] memory a = vm.parseJsonUintArray(json, ".a");
        uint256[] memory b = vm.parseJsonUintArray(json, ".b");
        uint256[] memory c = vm.parseJsonUintArray(json, ".c");
        uint256[] memory expect = vm.parseJsonUintArray(json, ".sdkAccepts");
        assertEq(n, names.length);
        assertEq(n, expect.length);
        for (uint256 i = (part * n) / PARTS; i < ((part + 1) * n) / PARTS; i++) {
            // one external frame per vector, so memory does not accumulate across vectors
            bool ok = this.runVector(target[i], op[i], a[i], b[i], c[i]);
            assertEq(ok, expect[i] == 1, names[i]);
            if (ok) accepted++;
        }
    }

    uint256 internal constant PARTS = 8;

    function test_mutationVectorsAgreeWithSdk_part0() public view {
        // the four unmodified fixtures come first and are the only accepted vectors
        assertEq(_runPart(0), 4);
    }

    function test_mutationVectorsAgreeWithSdk_part1() public view {
        assertEq(_runPart(1), 0);
    }

    function test_mutationVectorsAgreeWithSdk_part2() public view {
        assertEq(_runPart(2), 0);
    }

    function test_mutationVectorsAgreeWithSdk_part3() public view {
        assertEq(_runPart(3), 0);
    }

    function test_mutationVectorsAgreeWithSdk_part4() public view {
        assertEq(_runPart(4), 0);
    }

    function test_mutationVectorsAgreeWithSdk_part5() public view {
        assertEq(_runPart(5), 0);
    }

    function test_mutationVectorsAgreeWithSdk_part6() public view {
        assertEq(_runPart(6), 0);
    }

    function test_mutationVectorsAgreeWithSdk_part7() public view {
        assertEq(_runPart(7), 0);
    }

    function test_mutationVectorCount() public view {
        string memory json = vm.readFile(MUTATIONS);
        assertEq(vm.parseJsonUint(json, ".count"), 164);
        assertEq(vm.parseJsonUintArray(json, ".sdkAccepts").length, 164);
    }

    function test_adversarialProofsAgreeWithSdk() public view {
        string memory json = vm.readFile(ADVERSARIAL);
        uint256 n = vm.parseJsonUint(json, ".count");
        string[] memory names = vm.parseJsonStringArray(json, ".name");
        uint256[] memory expect = vm.parseJsonUintArray(json, ".sdkAccepts");
        uint256[5] memory s = _row(json, ".statement");
        assertEq(keccak256(abi.encode(s)), keccak256(abi.encode(st1)), "same statement as the single fixture");
        assertEq(n, 4);
        for (uint256 i = 0; i < n; i++) {
            bytes memory p = vm.parseJsonBytes(json, string.concat(".proof[", vm.toString(i), "]"));
            assertEq(p.length, proof1.length, names[i]);
            assertEq(v.verify(p, s), expect[i] == 1, names[i]);
            assertFalse(v.verify(p, s), names[i]);
        }
    }
}
