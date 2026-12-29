// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Vm.sol";
import {V2Fixtures} from "./V2Fixtures.sol";
import {StarkSweepBench} from "../src/StarkSweepBench.sol";
import {IInnocenceVerifier} from "../src/interfaces/IInnocenceVerifier.sol";

/// @dev Gas of the v2 verifier on the SDK fixtures, against the EIP-7825 transaction gas cap.
///      For a call from the test contract, forge reports in vm.lastFrameGas().gasTotalUsed the transaction
///      gas 21,000 + call data (4 per zero byte, 16 per non-zero byte) + execution, without the EIP-7623
///      floor; it equals the receipt gasUsed of the same call sent to a local anvil node. Transaction gas
///      here is the larger of that and the EIP-7623 floor 21,000 + 10 per zero byte + 40 per non-zero byte.
///      The conservative figure prices every call data byte as non-zero.
contract StarkGasBenchmarkTest is V2Fixtures {
    uint256 internal constant TX_GAS_CAP = 16_777_216;
    uint256 internal constant TX_BASE = 21_000;

    struct Tx {
        uint256 exec;
        uint256 callBytes;
        uint256 txGas;
        uint256 txGasAllNonZero;
    }

    function setUp() public {
        _loadFixtures();
    }

    function _txGas(bytes memory data, uint256 used) internal pure returns (Tx memory t) {
        uint256 zeros = 0;
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] == 0) zeros++;
        }
        uint256 nonZero = data.length - zeros;
        uint256 exec = used - TX_BASE - 4 * zeros - 16 * nonZero;
        uint256 standard = 4 * zeros + 16 * nonZero + exec;
        uint256 floor = 10 * (zeros + 4 * nonZero);
        t.exec = exec;
        t.callBytes = data.length;
        t.txGas = TX_BASE + (standard > floor ? standard : floor);
        uint256 worst = 16 * data.length + exec;
        uint256 worstFloor = 40 * data.length;
        t.txGasAllNonZero = TX_BASE + (worst > worstFloor ? worst : worstFloor);
    }

    function _call(address to, bytes memory data) internal returns (Tx memory) {
        (bool ok, bytes memory ret) = to.call(data);
        Vm.Gas memory g = vm.lastFrameGas();
        assertTrue(ok, "call reverted");
        if (ret.length == 32) assertEq(abi.decode(ret, (uint256)), 1, "verifier returned false");
        return _txGas(data, g.gasTotalUsed);
    }

    function _log(string memory name, Tx memory t) internal {
        emit log_named_uint(string.concat(name, " execution gas"), t.exec);
        emit log_named_uint(string.concat(name, " call data bytes"), t.callBytes);
        emit log_named_uint(string.concat(name, " transaction gas"), t.txGas);
        emit log_named_uint(string.concat(name, " transaction gas, all bytes non-zero"), t.txGasAllNonZero);
        emit log_named_uint(string.concat(name, " headroom under the cap"), TX_GAS_CAP - t.txGasAllNonZero);
        assertLt(t.txGas, TX_GAS_CAP, name);
        assertLt(t.txGasAllNonZero, TX_GAS_CAP, name);
    }

    function test_gas_singleVerify() public {
        Tx memory t = _call(address(v), abi.encodeCall(IInnocenceVerifier.verify, (proof1, st1)));
        _log("single verify", t);
    }

    function test_gas_batch2() public {
        Tx memory t = _call(address(v), abi.encodeCall(v.verifyBatch, (proof2, _copy(st2))));
        _log("verifyBatch 2", t);
        emit log_named_uint("verifyBatch 2 transaction gas per statement", t.txGas / 2);
    }

    function test_gas_batch3() public {
        Tx memory t = _call(address(v), abi.encodeCall(v.verifyBatch, (proof3, _copy(st3))));
        _log("verifyBatch 3", t);
        emit log_named_uint("verifyBatch 3 transaction gas per statement", t.txGas / 3);
    }

    function test_gas_sweep() public {
        string memory json = vm.readFile(FIXTURES);
        address where = vm.parseJsonAddress(json, ".sweep.harness");
        deployCodeTo("StarkSweepBench.sol:StarkSweepBench", abi.encode(address(v)), where);
        StarkSweepBench h = StarkSweepBench(payable(where));
        h.registerRoots(sweepSt[0], sweepSt[1]);
        vm.deal(where, sweepSt[3]);
        StarkSweepBench.SweepParams memory p = StarkSweepBench.SweepParams({
            stateRoot: sweepSt[0],
            aspRoot: sweepSt[1],
            nullifierHash: sweepSt[2],
            value: sweepSt[3],
            recipient: payable(address(0xBEEF)),
            relayer: payable(address(0xdEa0)),
            relayerFee: 3
        });
        Tx memory t = _call(where, abi.encodeCall(h.sweepWithInnocenceProof, (sweepProof, p)));
        assertTrue(h.nullifierSpent(sweepSt[2]));
        _log("pool sweep", t);
    }
}
