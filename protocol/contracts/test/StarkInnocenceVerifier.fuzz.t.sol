// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {V2Fixtures} from "./V2Fixtures.sol";

/// @dev Commit-SHA-seeded fuzz tests on the v2 fixtures. scripts/forge-seeded.sh sets FOUNDRY_FUZZ_SEED from HEAD.
contract StarkInnocenceVerifierFuzzTest is V2Fixtures {
    function setUp() public {
        _loadFixtures();
    }

    function testFuzz_flipAnyProofByteRejected(uint256 index, uint8 mask) public view {
        index = bound(index, 0, proof1.length - 1);
        if (mask == 0) mask = 1;
        assertFalse(v.verify(_flip(proof1, index, mask), st1));
    }

    function testFuzz_flipAnyBatchProofByteRejected(uint256 index, uint8 mask) public view {
        index = bound(index, 0, proof3.length - 1);
        if (mask == 0) mask = 1;
        assertFalse(v.verifyBatch(_flip(proof3, index, mask), _copy(st3)));
    }

    function testFuzz_mutateStatementRejected(uint256 field, uint256 delta) public view {
        field = bound(field, 0, 4);
        delta = bound(delta, 1, type(uint256).max);
        uint256[5] memory bad = st1;
        unchecked {
            bad[field] += delta;
        }
        assertFalse(v.verify(proof1, bad));
    }

    function testFuzz_batchStatementMutationRejected(uint256 which, uint256 field, uint256 delta) public view {
        which = bound(which, 0, 2);
        field = bound(field, 0, 4);
        delta = bound(delta, 1, type(uint256).max);
        uint256[5][] memory bad = _copy(st3);
        unchecked {
            bad[which][field] += delta;
        }
        assertFalse(v.verifyBatch(proof3, bad));
    }

    function testFuzz_truncationRejected(uint256 cut) public view {
        cut = bound(cut, 1, proof1.length);
        assertFalse(v.verify(_truncate(proof1, proof1.length - cut), st1));
    }

    function testFuzz_wrongLengthRejected(uint256 len) public view {
        len = bound(len, 0, 140_000);
        if (len == 87_806 || len == 107_934 || len == 128_062) return;
        bytes memory p = new bytes(len);
        uint256 n = len < proof1.length ? len : proof1.length;
        for (uint256 i = 0; i < n; i++) p[i] = proof1[i];
        assertFalse(v.verify(p, st1));
    }

    function testFuzz_nonCanonicalWordRejected(uint256 word, uint64 high) public view {
        // any 8-byte aligned field element slot after the caps, set to a value >= p
        uint256 first = 3590;
        uint256 slots = (proof1.length - first) / 8;
        uint256 off = first + 8 * bound(word, 0, slots - 1);
        if (off >= 5366 && off < 5374) return; // grinding nonce: any u64
        uint64 val = uint64(bound(high, 0xFFFFFFFF00000001, type(uint64).max));
        bytes memory p = _setWord(proof1, off, val);
        assertFalse(v.verify(p, st1));
    }
}
