// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {StarkInnocenceVerifier} from "../../src/StarkInnocenceVerifier.sol";
import {StarkSweepBench} from "../../src/StarkSweepBench.sol";

/// @dev Exposes internal verifier helpers for symbolic checks. Test only.
contract StarkV2Harness is StarkInnocenceVerifier {
    function statementOk(uint256[5] memory s) external pure returns (bool) {
        return _statementOk(s);
    }

    function headerOk(bytes calldata proof, uint256 batch) external pure returns (bool) {
        return _headerOk(proof, batch);
    }

    function readExt(bytes calldata data) external pure returns (bool ok, uint256 packed) {
        uint256[] memory out = new uint256[](1);
        uint256 cd;
        assembly ("memory-safe") {
            cd := data.offset
        }
        ok = _readExt(cd, out);
        packed = out[0];
    }

    function squeezeExt(bytes32 s, uint256 label) external pure returns (uint256 e) {
        (, e) = _squeezeExt(s, label);
    }

    function squeezeIndex(bytes32 s, uint256 q) external pure returns (uint256 i) {
        (, i) = _squeezeIndex(s, q);
    }

    function ea(uint256 a, uint256 b) external pure returns (uint256) {
        return _ea(a, b);
    }

    function es(uint256 a, uint256 b) external pure returns (uint256) {
        return _es(a, b);
    }
}

/// @dev Test-side subclass so the halmos suite can create the sweep harness with a plain CREATE.
contract StarkSweepBenchHarness is StarkSweepBench {
    constructor(address verifier) StarkSweepBench(verifier) {}
}
