// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {V2Fixtures} from "./V2Fixtures.sol";
import {StarkInnocenceVerifier} from "../src/StarkInnocenceVerifier.sol";
import {StarkSweepBench} from "../src/StarkSweepBench.sol";

/// @dev Sweep harness behaviour with the v2 statement encoding: canonical digest and value prechecks, and a
///      plain CREATE deployment (verifier at nonce 0, harness at nonce 1 of the default local anvil deployer)
///      that lands on the harness address the sweep fixture is proved for.
contract StarkSweepBenchTest is V2Fixtures {
    address internal constant ANVIL_DEPLOYER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
    address payable internal constant RECIPIENT = payable(address(0xBEEF));
    address payable internal constant RELAYER = payable(address(0xdEa0));
    uint256 internal constant FEE = 3;

    address internal harnessAddr;

    function setUp() public {
        _loadFixtures();
        harnessAddr = vm.parseJsonAddress(vm.readFile(FIXTURES), ".sweep.harness");
    }

    function _params(uint256 nullifierHash, uint256 value) internal view returns (StarkSweepBench.SweepParams memory) {
        return StarkSweepBench.SweepParams({
            stateRoot: sweepSt[0],
            aspRoot: sweepSt[1],
            nullifierHash: nullifierHash,
            value: value,
            recipient: RECIPIENT,
            relayer: RELAYER,
            relayerFee: FEE
        });
    }

    /// Deploys verifier then harness from the default anvil deployer at nonces 0 and 1.
    function _plainDeploy() internal returns (StarkSweepBench b) {
        vm.setNonce(ANVIL_DEPLOYER, 0);
        vm.startPrank(ANVIL_DEPLOYER);
        StarkInnocenceVerifier verifier = new StarkInnocenceVerifier();
        b = new StarkSweepBench(address(verifier));
        b.registerRoots(sweepSt[0], sweepSt[1]);
        vm.stopPrank();
        vm.deal(address(b), sweepSt[3]);
    }

    function test_fixtureHarnessIsPlainCreateAddress() public view {
        assertTrue(harnessAddr != address(0));
        assertEq(harnessAddr, vm.computeCreateAddress(ANVIL_DEPLOYER, 1));
    }

    function test_sweepOnPlainDeployment() public {
        StarkSweepBench b = _plainDeploy();
        assertEq(address(b), harnessAddr);
        assertEq(b.computeContextHash(RECIPIENT, RELAYER, FEE), sweepSt[4]);
        b.sweepWithInnocenceProof(sweepProof, _params(sweepSt[2], sweepSt[3]));
        assertTrue(b.nullifierSpent(sweepSt[2]));
        assertEq(RECIPIENT.balance, sweepSt[3] - FEE);
        assertEq(RELAYER.balance, FEE);
    }

    function test_fixtureStatementIsCanonical() public {
        StarkSweepBench b = _plainDeploy();
        assertTrue(b.isCanonicalDigest(sweepSt[0]));
        assertTrue(b.isCanonicalDigest(sweepSt[1]));
        assertTrue(b.isCanonicalDigest(sweepSt[2]));
        assertLt(sweepSt[3], b.MAX_VALUE());
    }

    function test_registerRootsRejectsNonCanonicalDigest() public {
        StarkSweepBench b = new StarkSweepBench(address(v));
        for (uint256 limb = 0; limb < 4; ++limb) {
            uint256 mask = uint256(0xFFFFFFFFFFFFFFFF) << (64 * limb);
            uint256 bad = (sweepSt[0] & ~mask) | (P << (64 * limb));
            assertFalse(b.isCanonicalDigest(bad));
            vm.expectRevert(StarkSweepBench.BadParams.selector);
            b.registerRoots(bad, sweepSt[1]);
            vm.expectRevert(StarkSweepBench.BadParams.selector);
            b.registerRoots(sweepSt[0], bad);
            // p - 1 in the same limb is canonical
            assertTrue(b.isCanonicalDigest((sweepSt[0] & ~mask) | ((P - 1) << (64 * limb))));
        }
        assertFalse(b.knownStateRoot(sweepSt[0]));
        assertFalse(b.knownAspRoot(sweepSt[1]));
    }

    function test_sweepRejectsValueOutOfRange() public {
        StarkSweepBench b = _plainDeploy();
        vm.expectRevert(StarkSweepBench.BadParams.selector);
        b.sweepWithInnocenceProof(sweepProof, _params(sweepSt[2], uint256(1) << 128));
        vm.expectRevert(StarkSweepBench.BadParams.selector);
        b.sweepWithInnocenceProof(sweepProof, _params(sweepSt[2], type(uint256).max));
        assertFalse(b.nullifierSpent(sweepSt[2]));
    }

    function test_sweepRejectsNonCanonicalNullifier() public {
        StarkSweepBench b = _plainDeploy();
        uint256 bad = (sweepSt[2] & ~uint256(0xFFFFFFFFFFFFFFFF)) | P;
        vm.expectRevert(StarkSweepBench.BadParams.selector);
        b.sweepWithInnocenceProof(sweepProof, _params(bad, sweepSt[3]));
        assertFalse(b.nullifierSpent(bad));
        // the honest sweep still goes through afterwards
        b.sweepWithInnocenceProof(sweepProof, _params(sweepSt[2], sweepSt[3]));
        assertTrue(b.nullifierSpent(sweepSt[2]));
    }

    function testFuzz_canonicalDigestMatchesLimbs(uint256 d) public {
        StarkSweepBench b = new StarkSweepBench(address(v));
        bool expected = true;
        for (uint256 i = 0; i < 4; ++i) {
            if (((d >> (64 * i)) & 0xFFFFFFFFFFFFFFFF) >= P) expected = false;
        }
        assertEq(b.isCanonicalDigest(d), expected);
    }
}
