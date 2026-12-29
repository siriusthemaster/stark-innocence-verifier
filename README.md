# stark-innocence-verifier

Compact hash-based FRI/STARK verifier for the Privacy Pools innocence statement, implementing the proof-system-agnostic `IInnocenceVerifier` interface:

```solidity
function verify(bytes calldata proof, uint256[5] calldata pubSignals) external view returns (bool);
// pubSignals = [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]
```

Verification uses only Keccak-256 and Goldilocks modular arithmetic. It does not use BN254 pairings or any precompile.

This is a research prototype. It is not zero knowledge, does not check proofs against the deployed pool trees, and must not be used with real value. See "What proofs and tests do not cover".

## What is proved

Proof format v2 (`SIV2`, parameter set SIV2-A, full specification in `docs/v2-parameters.md`). The AIR proves knowledge of `(nullifier, secret, value, state path, association path)` such that, over Goldilocks Poseidon2 (width 12, x^7, 8 full and 22 partial rounds, 4-element digests):

1. `precommitment = Poseidon2(nullifier, secret)` with a 4-element nullifier and a 4-element secret
2. `commitment = Poseidon2(precommitment, value)` with value split into four 32-bit limbs
3. `nullifierHash = Poseidon2(nullifier, 0)`
4. `value = withdrawnValue`
5. `commitment` is in the depth-4 state tree with root `stateRoot`
6. `commitment` is in the depth-4 association tree with root `aspRoot`
7. `contextHash` (the full 256-bit word) is bound by the Fiat-Shamir transcript

Each hash has its own domain tag. `stateRoot`, `aspRoot` and `nullifierHash` are 4-element digests packed into one word (limb i is bits 64 i to 64 i + 63, each limb below p). `withdrawnValue` must be below 2^128. The verifier returns false for any other encoding.

`verifyBatch` checks one batched proof for 1 to 3 statements that share the trace commitment, composition commitment and FRI queries. Statements are bound in order. v1 (`SIV1`) proofs are rejected by the SDK and by the Solidity verifier.

## Parameters

| Parameter | Value |
| --- | --- |
| Base field | Goldilocks `p = 2^64 - 2^32 + 1` |
| Challenge field | quadratic extension `F_p[u] / (u^2 - 7)`, about 128 bits |
| Hash in the AIR | Poseidon2, width 12, rate 8, capacity 4, 4-element (256-bit) digests |
| Trace | 512 rows, 37 columns per statement, 26 preprocessed columns |
| AIR constraints | 94 per statement, max degree 4 |
| Low-degree test | DEEP-ALI: FRI on a DEEP quotient of every trace, preprocessed and composition column |
| Blowup | 8 |
| Evaluation domain | 4096, coset `7 * <omega>` |
| FRI | arity 2, 6 folds, final polynomial of degree below 8 |
| FRI queries | 32 |
| Grinding | 20 bits, before query sampling |
| Merkle commitments | Keccak-256, caps of 16 nodes |
| Statement tree depth | 4 |
| Max batch | 3 |
| Proof size, single | 87,806 bytes |
| Proof size, batch of 2 | 107,934 bytes |
| Proof size, batch of 3 | 128,062 bytes |

Proof sizes are exact: the verifier rejects any proof whose length is not `67,678 + 20,128 * batch` bytes before it reads anything else.

Measured proof generation (SDK, node 22, pure TypeScript BigInt arithmetic, one run each with `npm run fixtures`): single 2.5 s, batch of 2 2.7 s, batch of 3 3.1 s, of which about 2 s is grinding. Grinding time varies with the nonce (expected 2^20 Keccak calls); the sweep fixture took 6.1 s, 5.7 s of it grinding.

## Measured gas

Measured locally with forge 1.10.1, solc 0.8.28, via_ir, optimizer 10000 runs, cancun, on the SDK fixtures in `protocol/contracts/test/fixtures/stark_v2_proofs.json` (`forge test --match-contract StarkGasBenchmark -vv`). Transaction gas = 21,000 + call data (4 per zero byte, 16 per non-zero byte) + execution; the EIP-7623 floor is lower for every row. Headroom is the cap minus transaction gas. The same four calls sent as transactions to a local anvil node (`--hardfork prague` and `--hardfork osaka`, verifier and `StarkSweepBench` deployed with plain CREATE) gave the same receipt gas.

| Call | Proof bytes | Execution gas | Transaction gas | Headroom under the EIP-7825 cap of 16,777,216 |
| --- | --- | --- | --- | --- |
| `verify` single proof | 87,806 | 2,518,301 | 3,929,421 | 12,847,795 |
| `verifyBatch` 2 statements | 107,934 | 3,376,245 | 5,111,221 (2,555,610 per statement) | 11,665,995 |
| `verifyBatch` 3 statements | 128,062 | 4,231,114 | 6,288,958 (2,096,319 per statement) | 10,488,258 |
| Sweep through `StarkSweepBench` | 87,806 | 2,649,280 | 4,061,328 | 12,715,888 |

Every call is below the EIP-7825 transaction gas cap, so no fallback from `docs/v2-parameters.md` is needed. Calldata (about 88 KB for one proof) is roughly a third of the transaction gas. For comparison, the v1 README listed 407,983 gas for a BN254 Groth16 reference sweep; that figure is not re-measured in this repository.

## What proofs and tests do not cover

- **Not zero knowledge.** FRI query openings reveal trace evaluations, including witness columns (nullifier, secret, Merkle siblings). A production system needs masking and a randomized low-degree extension.
- **Not the deployed pool hash.** The AIR uses Goldilocks Poseidon2. `StealthInnocencePool` uses BN254 Poseidon trees of depth 16. This verifier therefore cannot check proofs against existing pool state without a non-native BN254 Poseidon AIR or a pool whose trees use a STARK-friendly hash.
- **Shallow trees.** Statement Merkle depth is 4 (16 leaves), not 16. A depth 16 projection is in `docs/v2-parameters.md` (MODEL only, not built).
- **Soundness is a paper bound, not a proof.** Under the ethSTARK conjecture the smallest term of SIV2-A is about 107 bits (PAPER, `docs/v2-parameters.md`). Proven security in the Johnson regime is about 61 bits, set by the query phase. Reaching 100 proven bits needs a cubic extension and about 64 queries, which models over the gas cap. Extension challenges are taken from two 128-bit halves reduced mod p (bias about 2^-64 per coordinate, PAPER).
- **Hash parameters.** Poseidon2 round numbers are the 128-bit numbers of the Poseidon2 paper, and round constants are the Plonky3 reference constants, checked by a known-answer vector. Digests are 256 bits, so generic collision resistance is 2^128 (PAPER). The round numbers still need to be rechecked against the latest published cryptanalysis before the format is frozen. The parameter set has had no independent security review.
- **Unconstrained committed cells.** S-box registers of lanes 1 to 11 in partial rounds, and every column on the padding rows, are not constrained by the AIR. They are committed and bound to low degree by the DEEP quotient, and the SDK tests reject proofs where such a column is not low degree.
- **Sweep harness is not the production pool.** `StarkSweepBench` mirrors the pool's staticcall verification and context hash formula and checks the v2 statement encoding (canonical digests, value below 2^128) before calling the verifier, but roots are registered directly by the harness owner for the benchmark. The sweep fixture is proved for chain id 31337 and the harness address of a plain local deployment.
- **Gas cap enforcement.** "Below the cap" rests on measured gas. The local anvil builds used here do not enforce the EIP-7825 cap themselves.
- **Test coverage.** Tests cover tampering of every proof section, non-canonical field elements, wrong lengths, the v1 format, statement binding and canonicality, batch order and size, contextHash replay across deployments, chains, recipients, relayers and fees, 164 mutation vectors on which the Solidity verdict must equal the SDK verdict, and 4 adversarial proofs from the SDK prover (trace columns that are not low degree, weak grinding). The FRI fold mismatch branch has no dedicated negative vector, because a changed FRI value fails its Merkle check first. Halmos checks the length rule for a fixed set of symbolic lengths (each exact length, its neighbours and a few short inputs); the fuzz suite covers lengths 0 to 140,000. None of this is a formal soundness proof.

## Build quickstart

```bash
# 1. protocol contracts
cd protocol/contracts && forge test

# 2. commit-SHA-seeded fuzz
cd protocol && ./scripts/forge-seeded.sh

# 3. TypeScript prover and verifier, fixtures and mutation vectors
cd protocol/sdk && npm test && npm run fixtures:check && npm run vectors:check

# 4. symbolic checks
cd protocol/contracts && halmos

# 5. static analysis
cd protocol/contracts && slither . --fail-high

# 6. size, gas and security estimator
node --test protocol/scripts/v2-estimate.test.mjs
```

## Layout

- `docs/v2-parameters.md` proof format v2 specification, PAPER bounds, MODEL and measured size and gas
- `protocol/sdk` TypeScript FRI/STARK prover and verifier
- `protocol/contracts` `StarkInnocenceVerifier.sol` and `StarkSweepBench.sol`
- `protocol/scripts` seeded fuzz runner and the v2 estimator
- `protocol/docs/ethresearch-draft.md` research note (describes the earlier v1 prototype)
