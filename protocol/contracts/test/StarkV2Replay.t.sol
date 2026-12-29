// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {V2Fixtures} from "./V2Fixtures.sol";
import {StarkSweepBench} from "../src/StarkSweepBench.sol";

/// @dev Replay protection through contextHash = keccak(chainid, pool, recipient, relayer, fee) mod r.
///      The sweep fixture is proved for chain 31337 and the harness address recorded in the fixture.
contract StarkV2ReplayTest is V2Fixtures {
    address payable internal constant RECIPIENT = payable(address(0xBEEF));
    address payable internal constant RELAYER = payable(address(0xdEa0));
    uint256 internal constant FEE = 3;

    address internal harnessAddr;
    StarkSweepBench internal bench;

    function setUp() public {
        _loadFixtures();
        string memory json = vm.readFile(FIXTURES);
        harnessAddr = vm.parseJsonAddress(json, ".sweep.harness");
        assertEq(vm.parseJsonUint(json, ".sweep.contextHash"), sweepSt[4]);
        assertEq(block.chainid, 31337);
        bench = _deployBenchAt(harnessAddr);
    }

    function _deployBenchAt(address where) internal returns (StarkSweepBench b) {
        deployCodeTo("StarkSweepBench.sol:StarkSweepBench", abi.encode(address(v)), where);
        b = StarkSweepBench(payable(where));
        b.registerRoots(sweepSt[0], sweepSt[1]);
        vm.deal(where, 10 * sweepSt[3]);
    }

    function _params(address payable recipient, address payable relayer, uint256 fee)
        internal
        view
        returns (StarkSweepBench.SweepParams memory)
    {
        return StarkSweepBench.SweepParams({
            stateRoot: sweepSt[0],
            aspRoot: sweepSt[1],
            nullifierHash: sweepSt[2],
            value: sweepSt[3],
            recipient: recipient,
            relayer: relayer,
            relayerFee: fee
        });
    }

    function test_sweepAtFixtureDeploymentSucceedsOnce() public {
        assertEq(bench.computeContextHash(RECIPIENT, RELAYER, FEE), sweepSt[4]);
        bench.sweepWithInnocenceProof(sweepProof, _params(RECIPIENT, RELAYER, FEE));
        assertTrue(bench.nullifierSpent(sweepSt[2]));
        assertEq(RECIPIENT.balance, sweepSt[3] - FEE);
        assertEq(RELAYER.balance, FEE);
        vm.expectRevert(StarkSweepBench.NullifierAlreadySpent.selector);
        bench.sweepWithInnocenceProof(sweepProof, _params(RECIPIENT, RELAYER, FEE));
    }

    function test_replayOnAnotherDeploymentRejected() public {
        StarkSweepBench other = _deployBenchAt(address(0xC0FFEE));
        uint256 ctx = other.computeContextHash(RECIPIENT, RELAYER, FEE);
        assertTrue(ctx != sweepSt[4]);
        vm.expectRevert(StarkSweepBench.InvalidProof.selector);
        other.sweepWithInnocenceProof(sweepProof, _params(RECIPIENT, RELAYER, FEE));
        // a fresh bench from the test contract (CREATE address) is rejected as well
        StarkSweepBench created = new StarkSweepBench(address(v));
        created.registerRoots(sweepSt[0], sweepSt[1]);
        vm.deal(address(created), sweepSt[3]);
        vm.expectRevert(StarkSweepBench.InvalidProof.selector);
        created.sweepWithInnocenceProof(sweepProof, _params(RECIPIENT, RELAYER, FEE));
        // the original deployment still accepts the proof
        bench.sweepWithInnocenceProof(sweepProof, _params(RECIPIENT, RELAYER, FEE));
    }

    function test_replayOnAnotherChainRejected() public {
        uint256[3] memory chains = [uint256(1), 11155111, 31338];
        for (uint256 k = 0; k < chains.length; k++) {
            vm.chainId(chains[k]);
            uint256 ctx = bench.computeContextHash(RECIPIENT, RELAYER, FEE);
            assertTrue(ctx != sweepSt[4]);
            uint256[5] memory s = sweepSt;
            s[4] = ctx;
            assertFalse(v.verify(sweepProof, s));
            vm.expectRevert(StarkSweepBench.InvalidProof.selector);
            bench.sweepWithInnocenceProof(sweepProof, _params(RECIPIENT, RELAYER, FEE));
        }
        vm.chainId(31337);
        bench.sweepWithInnocenceProof(sweepProof, _params(RECIPIENT, RELAYER, FEE));
    }

    function test_changedRecipientRelayerOrFeeRejected() public {
        vm.expectRevert(StarkSweepBench.InvalidProof.selector);
        bench.sweepWithInnocenceProof(sweepProof, _params(payable(address(0xBAD)), RELAYER, FEE));
        vm.expectRevert(StarkSweepBench.InvalidProof.selector);
        bench.sweepWithInnocenceProof(sweepProof, _params(RECIPIENT, payable(address(0xBAD)), FEE));
        vm.expectRevert(StarkSweepBench.InvalidProof.selector);
        bench.sweepWithInnocenceProof(sweepProof, _params(RECIPIENT, RELAYER, FEE + 1));
        assertFalse(bench.nullifierSpent(sweepSt[2]));
    }

    function test_contextHashIsBoundByTranscript() public view {
        assertTrue(v.verify(sweepProof, sweepSt));
        uint256[5] memory s = sweepSt;
        for (uint256 bit = 0; bit < 256; bit += 17) {
            s[4] = sweepSt[4] ^ (uint256(1) << bit);
            assertFalse(v.verify(sweepProof, s));
        }
        // the single fixture is proved for another contextHash
        s = st1;
        s[4] = sweepSt[4];
        assertFalse(v.verify(proof1, s));
    }
}
