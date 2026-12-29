# Migrating Ethereum Privacy Pools off BN254 Without Migrating Pool State

Note: this draft describes the earlier v1 prototype (single 64-bit digests, about 19.8M gas). The current proof format v2 and its measured size and gas are in the repository README and `docs/v2-parameters.md`.

## Summary

Privacy Pools innocence proofs today are BN254 Groth16 proofs. The pool stores an immutable verifier, so changing the proof system means deploying a new pool. The pool already calls the verifier through a proof-system-agnostic interface:

```solidity
interface IInnocenceVerifier {
    function verify(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool);
}
```

with `pubSignals = [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]`.

This note describes a hash-based FRI/STARK verifier behind that same interface, and states clearly what still separates the prototype from a migration that preserves existing pool state.

## Why leave BN254

Pairing-based proofs depend on the discrete-log hardness of BN254. A hash-based proof depends on collision resistance of a hash function, which is the conservative choice if pairing security is weakened.

## Interface stability

A new pool can bind `StarkInnocenceVerifier` at deployment. The sweep path is unchanged: the pool builds the 5-field statement, staticcalls `verify`, and treats `false` or a revert as failure. Existing pools cannot swap verifiers, by design.

## Prototype construction

- Goldilocks field, trace length 256, blowup 8, 32 queries.
- Keccak-256 Merkle commitments of trace, preprocessed selector and composition evaluations.
- Fiat-Shamir transcript absorbs all five public statement words before challenges are drawn.
- FRI folding from the composition polynomial down to a constant, with query decommitments.
- Batched proofs share commitments and queries across up to four statements.

## What does not carry over

The deployed pool commits deposits with BN254 Poseidon. The prototype AIR uses Goldilocks Poseidon and depth-4 trees. Proving membership in the existing BN254 trees inside a small Goldilocks trace requires non-native arithmetic, which is exactly what forces large traces. So this prototype shows that the verifier interface can be satisfied by a real FRI/STARK, not that current pool state can already be reused.

The prototype is also not zero knowledge: query openings reveal witness columns.

## Cost

Measured verification is about 19.8M gas for one proof and about 11.9M gas per statement in a batch of three, versus 407,983 gas for the Groth16 sweep. Calldata of roughly 194 KB dominates. Reducing query count, using a Merkle cap, or verifying proofs off chain are the practical directions.

## Open work

1. Non-native BN254 Poseidon membership, or a new pool whose trees use a STARK-friendly hash.
2. Zero-knowledge masking.
3. Extension-field challenges for soundness beyond the 64-bit base field.
4. On-chain gas reduction.
