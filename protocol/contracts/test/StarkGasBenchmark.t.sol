// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {StarkInnocenceVerifier} from "../src/StarkInnocenceVerifier.sol";
import {StarkSweepBench} from "../src/StarkSweepBench.sol";

contract StarkGasBenchmarkTest is Test {
    function test_gas_benchmarks() public {
        StarkInnocenceVerifier v = new StarkInnocenceVerifier();
        string memory json = vm.readFile("test/fixtures/stark_proofs.json");
        bytes memory proof = vm.parseJsonBytes(json, ".single.proof");
        uint256[] memory s = vm.parseJsonUintArray(json, ".single.statement");
        uint256[5] memory st = [s[0], s[1], s[2], s[3], s[4]];

        uint256 g = gasleft();
        bool ok = v.verify(proof, st);
        uint256 single = g - gasleft();
        assertTrue(ok);

        bytes memory bp = vm.parseJsonBytes(json, ".batch.proof");
        uint256[5][] memory bs = new uint256[5][](3);
        for (uint256 i = 0; i < 3; i++) {
            uint256[] memory row = vm.parseJsonUintArray(json, string.concat(".batch.statements[", vm.toString(i), "]"));
            bs[i] = [row[0], row[1], row[2], row[3], row[4]];
        }
        g = gasleft();
        ok = v.verifyBatch(bp, bs);
        uint256 batch = g - gasleft();
        assertTrue(ok);

        StarkSweepBench h = new StarkSweepBench(address(v));
        bytes memory sp = vm.parseJsonBytes(json, ".sweep.proof");
        uint256[] memory ss = vm.parseJsonUintArray(json, ".sweep.statement");
        h.registerRoots(ss[0], ss[1]);
        vm.deal(address(h), ss[3]);
        StarkSweepBench.SweepParams memory p = StarkSweepBench.SweepParams({
            stateRoot: ss[0],
            aspRoot: ss[1],
            nullifierHash: ss[2],
            value: ss[3],
            recipient: payable(address(0xBEEF)),
            relayer: payable(address(0xdEa0)),
            relayerFee: 3
        });
        g = gasleft();
        h.sweepWithInnocenceProof(sp, p);
        uint256 sweep = g - gasleft();

        emit log_named_uint("single verifyProof gas", single);
        emit log_named_uint("batch verifyBatch gas (3 statements)", batch);
        emit log_named_uint("batch amortized per statement gas", batch / 3);
        emit log_named_uint("pool sweep via StarkInnocenceVerifier gas", sweep);
        emit log_named_uint("Groth16 reference sweep gas", 407983);
        emit log_named_uint("single proof bytes", proof.length);
        emit log_named_uint("batch proof bytes", bp.length);
    }
}
