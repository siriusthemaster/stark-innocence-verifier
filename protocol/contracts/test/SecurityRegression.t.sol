// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {StarkInnocenceVerifier} from "../src/StarkInnocenceVerifier.sol";
import {StarkSweepBench} from "../src/StarkSweepBench.sol";

contract SecurityRegressionTest is Test {
    StarkSweepBench internal bench;
    address internal attacker = address(0xBAD);

    function setUp() public {
        StarkInnocenceVerifier verifier = new StarkInnocenceVerifier();
        bench = new StarkSweepBench(address(verifier));
    }

    /// Only the bench owner may register state/ASP roots.
    function test_nonOwnerCannotRegisterRoots() public {
        vm.prank(attacker);
        vm.expectRevert(StarkSweepBench.NotOwner.selector);
        bench.registerRoots(12345, 67890);
        assertFalse(bench.knownStateRoot(12345));
        assertFalse(bench.knownAspRoot(67890));
    }
}
