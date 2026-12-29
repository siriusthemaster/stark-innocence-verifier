// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StarkInnocenceVerifier} from "../src/StarkInnocenceVerifier.sol";

/// @dev Loads the v2 SDK fixtures (test/fixtures/stark_v2_proofs.json).
abstract contract V2Fixtures is Test {
    string internal constant FIXTURES = "test/fixtures/stark_v2_proofs.json";
    uint256 internal constant P = 0xFFFFFFFF00000001;

    StarkInnocenceVerifier internal v;
    bytes internal proof1;
    uint256[5] internal st1;
    bytes internal proof2;
    uint256[5][] internal st2;
    bytes internal proof3;
    uint256[5][] internal st3;
    bytes internal sweepProof;
    uint256[5] internal sweepSt;

    function _row(string memory json, string memory key) internal pure returns (uint256[5] memory r) {
        uint256[] memory a = vm.parseJsonUintArray(json, key);
        require(a.length == 5, "statement length");
        r = [a[0], a[1], a[2], a[3], a[4]];
    }

    function _rows(string memory json, string memory key, uint256 n) internal pure returns (uint256[5][] memory r) {
        r = new uint256[5][](n);
        for (uint256 i = 0; i < n; i++) r[i] = _row(json, string.concat(key, "[", vm.toString(i), "]"));
    }

    function _loadFixtures() internal {
        v = new StarkInnocenceVerifier();
        string memory json = vm.readFile(FIXTURES);
        proof1 = vm.parseJsonBytes(json, ".single.proof");
        st1 = _row(json, ".single.statement");
        proof2 = vm.parseJsonBytes(json, ".batch2.proof");
        uint256[5][] memory b2 = _rows(json, ".batch2.statements", 2);
        for (uint256 i = 0; i < 2; i++) st2.push(b2[i]);
        proof3 = vm.parseJsonBytes(json, ".batch3.proof");
        uint256[5][] memory b3 = _rows(json, ".batch3.statements", 3);
        for (uint256 i = 0; i < 3; i++) st3.push(b3[i]);
        sweepProof = vm.parseJsonBytes(json, ".sweep.proof");
        sweepSt = _row(json, ".sweep.statement");
    }

    function _one(uint256[5] memory s) internal pure returns (uint256[5][] memory r) {
        r = new uint256[5][](1);
        r[0] = s;
    }

    function _copy(uint256[5][] storage s) internal view returns (uint256[5][] memory r) {
        r = new uint256[5][](s.length);
        for (uint256 i = 0; i < s.length; i++) r[i] = s[i];
    }

    function _flip(bytes memory p, uint256 off, uint8 mask) internal pure returns (bytes memory q) {
        q = bytes.concat(p);
        q[off] = bytes1(uint8(q[off]) ^ mask);
    }

    function _setWord(bytes memory p, uint256 off, uint64 value) internal pure returns (bytes memory q) {
        q = bytes.concat(p);
        for (uint256 k = 0; k < 8; k++) q[off + k] = bytes1(uint8(value >> (56 - 8 * k)));
    }

    function _truncate(bytes memory p, uint256 len) internal pure returns (bytes memory q) {
        q = new bytes(len);
        for (uint256 i = 0; i < len; i++) q[i] = p[i];
    }
}
