# stark-innocence-verifier

Compact hash-based FRI/STARK verifier for the Privacy Pools innocence statement, implementing the proof-system-agnostic `IInnocenceVerifier` interface:

```solidity
function verify(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool);
// pubSignals = [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]
```

Verification uses only Keccak-256 and Goldilocks modular arithmetic. It does not use BN254 pairings or precompiles `0x06`, `0x07`, `0x08`.

## What is proved

The AIR proves knowledge of `(nullifier, secret, value, state path, association path)` such that, over Goldilocks Poseidon (width 3, alpha 7):

1. `precommitment = Poseidon(nullifier, secret)`
2. `commitment = Poseidon(precommitment, value)`
3. `nullifierHash = Poseidon(nullifier)`
4. `value = withdrawnValue`
5. `commitment` is in the depth-4 state tree with root `stateRoot`
6. `commitment` is in the depth-4 association tree with root `aspRoot`
7. `contextHash` is bound by the Fiat-Shamir transcript and by a committed column equal to `contextHash mod p`

`verifyBatch` checks one batched proof for up to 4 statements that share the trace commitment, composition commitment and FRI queries.

## Format status

The TypeScript SDK in `protocol/sdk` implements proof format v2 (`SIV2`, parameter set SIV2-A, see `docs/v2-parameters.md`): Poseidon2 width 12 with 4-element digests, challenges in the Goldilocks quadratic extension, DEEP-ALI so that every committed column is bound to low degree, and a 20-bit grinding nonce. The SDK rejects v1 (`SIV1`) proofs. `protocol/contracts/src/StarkInnocenceVerifier.sol` verifies v2 proofs, accepts exactly the SDK fixtures in `protocol/contracts/test/fixtures/stark_v2_proofs.json` and rejects v1 proofs; measured v2 gas is in `docs/v2-parameters.md`. The parameter and gas tables below still describe v1 until the integration step replaces them.

## Parameters

| Parameter | Value |
| --- | --- |
| Field | Goldilocks `p = 2^64 - 2^32 + 1` |
| Trace length | 256 rows, 21 columns per statement |
| Blowup | 8 |
| Evaluation domain | 2048, coset `7 * <omega>` |
| FRI queries | 32 |
| FRI folds | 9 (degree bound 512 down to 1, final layer length 4) |
| AIR constraints | 54 |
| Merkle tree depth (statement) | 4 |
| Proof size, single | 193,701 bytes |
| Proof size, batch of 3 | 215,205 bytes |

Measured proof generation on this machine is well under 2 seconds (about 0.5 s single, about 0.8 s for a batch of 3).

## Measured gas

| Call | Gas |
| --- | --- |
| `verify` single proof | 19,802,748 |
| `verifyBatch` 3 statements | 35,735,996 (11,911,998 amortized per statement) |
| Harness sweep through `StarkInnocenceVerifier` | 23,130,873 |
| BN254 Groth16 reference sweep | 407,983 |

The STARK verifier is much more expensive on chain than Groth16 at these prototype parameters, mostly because of proof calldata (about 194 KB) and per-query Merkle openings.

## What proofs and tests do not cover

- **Not zero knowledge.** FRI query openings reveal trace evaluations, including witness columns (nullifier, secret, Merkle siblings). A production system needs masking / randomized low-degree extension.
- **Not the deployed pool hash.** The AIR uses Goldilocks Poseidon with prototype round constants derived from Keccak-256. `StealthInnocencePool` uses BN254 Poseidon trees of depth 16. This verifier therefore cannot check proofs against existing pool state without a non-native BN254 Poseidon AIR, which does not fit a 64-256 row trace.
- **Shallow trees.** Statement Merkle depth is 4 (16 leaves), not 16.
- **Soundness is prototype grade.** Field size is about 64 bits. With 32 queries and blowup 8, and a composition degree bound of 512 on a domain of 2048, the conjectured query soundness is on the order of 32 * log2(2048/512) = 64 bits before accounting for the 64-bit field and known FRI proximity-gap caveats. There is no grinding. Production parameters need a larger field or extension field, more queries, and grinding.
- **Poseidon constants are not an audited parameter set.**
- **Sweep harness is not the production pool.** `StarkSweepBench` mirrors the pool's staticcall verification and context hash formula, but roots are registered directly for the benchmark.
- Tests cover tampered evaluations, mutated Merkle paths, changed Fiat-Shamir inputs, wrong statement fields, truncation, trailing bytes, domain mismatch, replay across statements and batch reordering. They are not a formal soundness proof.
- No audit.

## #build quickstart

```bash
# 1. protocol contracts
cd protocol/contracts && forge test

# 2. commit-SHA-seeded fuzz
cd protocol && ./scripts/forge-seeded.sh

# 3. TypeScript prover and verifier
cd protocol/sdk && npm test && npm run fixtures:check

# 4. static analysis
cd protocol/contracts && slither . --fail-high
```

## Layout

- `protocol/sdk` TypeScript FRI/STARK prover and verifier
- `protocol/contracts` `StarkInnocenceVerifier.sol` and `StarkSweepBench.sol`
- `protocol/docs/ethresearch-draft.md` research note

## Prototype Security Bounds and What Proofs and Tests Do Not Cover

- **64-bit Goldilocks digest birthday bound (design limitation):** This prototype AIR represents Poseidon2 hash outputs (commitments, Merkle nodes, and nullifier hashes) as a **single 64-bit Goldilocks field element**. By the birthday bound, finding a collision over nullifiers or commitments requires approximately `1.25 * 2^32` hash evaluations, which is far below production 128-bit collision resistance and would allow two openings of one commitment (double withdraw). In addition, the prototype Poseidon2 permutation uses 8 partial rounds (algebraic degree ~2^45, below production recommendations). **Do not deploy this 64-bit single-element AIR to mainnet with real value**; production deployment requires upgrading the AIR, prover, and verifier to multi-element (4 x 64-bit = 256-bit) digests and full round counts.
- **FRI low-degree scope:** FRI checks the composed constraint polynomial; trace columns 7..20 are not independently batched into FRI (DEEP-ALI or explicit trace-column batching is required for production soundness).
- **Soundness:** Query count alone does not capture Goldilocks field-size terms (~2^-53 per FRI fold round and batching error) or grinding resistance.
