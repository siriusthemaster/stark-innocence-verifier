# stark-innocence-verifier v2 parameters (draft)

Status: the SDK prover and verifier for SIV2-A exist in `protocol/sdk` (see "SDK implementation" below), the Solidity verifier `protocol/contracts/src/StarkInnocenceVerifier.sol` verifies SIV2-A (see "Solidity verifier" below), and the sweep harness and README use the v2 statement encoding and measured numbers (see "Integration" below). The size and gas section keeps the MODEL figures for comparison; the measured figures are in the Solidity section.

Labels used below:

- PAPER: arithmetic on published bounds, not a measured attack.
- MODEL: computed by `protocol/scripts/v2-estimate.mjs` from the exact draft byte layout and from EVM unit costs measured on the v1 verifier primitives (local Foundry, forge 1.10.1, solc 0.8.28, via_ir, optimizer 10000 runs, cancun). The model reproduces the v1 proof sizes exactly (193,701 and 215,205 bytes). Gas is a model and is replaced by measured numbers once a v2 Solidity verifier exists.
- MEASURED: measured locally on v1 code.

## Goals

v2 removes the prototype limits listed in the README:

1. Hash outputs are 4 Goldilocks elements (256 bits) for commitments, Merkle nodes and nullifier hashes, inside the AIR.
2. Poseidon2 uses the full round counts of the published security analysis.
3. Every Fiat-Shamir challenge is sampled in the Goldilocks quadratic extension, and the query phase has a grinding nonce.
4. Every trace column, not only the composition polynomial, is bound into FRI through a DEEP quotient.
5. The transcript uses a distinct op tag for every absorb and squeeze type, and absorbs the whole parameter set.
6. The proof carries a new format tag; v1 proofs are rejected.
7. Single verify and the pool sweep stay below the EIP-7825 transaction gas cap of 16,777,216.

## Hash: Poseidon2 over Goldilocks

| Parameter | v1 | v2 |
| --- | --- | --- |
| Permutation | Poseidon style, width 3 | Poseidon2, width t = 12 |
| S-box | x^7 | x^7 |
| Full rounds R_F | 8 | 8 (4 + 4) |
| Partial rounds R_P | 8 | 22 |
| Linear layers | Cauchy MDS | Poseidon2 external M_E = circ(2 M4, M4, M4) with M4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]], internal M_I = diag(mu) + J with mu = (-2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/4, -1/4, 1/8) |
| Round constants | Keccak derived | Plonky3 reference constants for Goldilocks t = 12 (p3-goldilocks 0.8.0, Grain LFSR), checked by the reference known-answer vector |
| Sponge | 1 lane digest | rate 8, capacity 4, digest = first 4 rate lanes |
| Digest | 1 element, 64 bits | 4 elements, 256 bits |

R_F = 8 and R_P = 22 are the 128-bit round numbers for Goldilocks, d = 7, t = 12 in the Poseidon2 paper (Grassi, Khovratovich, Schofnegger, ePrint 2023/323), which already include the paper's security margin. Generic collision and preimage resistance of the sponge is 2^128, set by the 256-bit capacity (PAPER). Round numbers are rechecked against the latest published Poseidon2 cryptanalysis before the format is frozen; a block holds R_F + R_P + 2 rows, so 11 blocks still fit in N = 512 rows for any R_P up to 36.

Every hash in the statement is one permutation call. Capacity lane 8 holds a domain tag and lane 9 the input length:

| Hash | Inputs (rate lanes 0..7) | Tag |
| --- | --- | --- |
| precommitment | nullifier[4], secret[4] | 1 |
| commitment | precommitment[4], value limbs[4] | 2 |
| nullifier hash | nullifier[4], zero[4] | 3 |
| Merkle node | left[4], right[4] | 4 |

Nullifier and secret are 4 elements each (256 bits of witness entropy), so neither can be found by brute force from public values. The value is a uint128 split into four 32-bit limbs.

## Statement encoding

The ABI stays `uint256[5] = [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]`.

- `stateRoot`, `aspRoot`, `nullifierHash`: one 256-bit word per digest, limb i is bits 64i to 64i + 63. The verifier returns false if any limb is not below p.
- `withdrawnValue`: must be below 2^128 (v1 required below p, about 1.8 x 10^19 base units).
- `contextHash`: the full 256-bit word is absorbed by the transcript. v2 does not repeat it as a committed column; the binding comes from Fiat-Shamir, as for every other public input.

## AIR

One Poseidon2 permutation per 32-row block: row 0 is the input, the transition 0 to 1 applies M_E, rows 1 to 30 each apply one round (rounds 1 to 4 and 27 to 30 full, 5 to 26 partial), row 31 is the output, and the transition from row 31 to the next block's row 0 is the link (copy or Merkle mux).

Blocks: precommitment, commitment, nullifier hash, 4 state tree levels, 4 association tree levels. 11 blocks, 352 used rows, N = 512 rows.

| Item | v1 | v2 |
| --- | --- | --- |
| Rows N | 256 | 512 |
| Trace columns per statement | 21 | 37 |
| Preprocessed columns | 14 | 26 |
| Constraints per statement | 54 | 94 |
| Max constraint degree (with selector) | 3 | 4 |
| Composition | 1 base element | 3 chunks of degree < N, extension valued |
| Tree depth | 4 | 4 (unchanged) |

Trace columns (37): state[12], S-box register[12] (holds (state + rc)^3; partial rounds use lane 0 only), nullifier[4] constant, commitment[4] constant, path bit[1], sibling[4].

Preprocessed columns (26): selectors init, full, partial, constant, bit constant, boolean, copy precommitment to commitment, copy nullifier, leaf mux, inner mux (10), round constants (12), capacity init values (4).

Constraints per statement (94):

| Group | Count |
| --- | --- |
| S-box registers, s = (x + rc)^3 | 12 |
| next state = M_E(y) or M_I(y), y = s^2 (x + rc) on S-box lanes, and next = M_E(cur) on the init row | 12 |
| capacity init on every block input row | 4 |
| nullifier and commitment constant columns | 8 |
| bit and sibling constant within a block | 5 |
| bit boolean | 1 |
| precommitment digest copied into the commitment input | 4 |
| nullifier copied into the nullifier hash input, zero padding | 8 |
| Merkle mux, leaf level (source = commitment) | 8 |
| Merkle mux, inner levels (source = previous digest) | 8 |
| boundaries: nullifier at row 0, value limbs at row 32, commitment at row 63, nullifier hash at row 95, state root at row 223, association root at row 351 (4 limbs each) | 24 |

Padding rows 352 to 511 carry no constraints (all selectors are zero there, including the wrap from row 511 to row 0). Their values are still committed and bound to low degree by the DEEP quotient.

A tree depth of 16 needs 35 blocks, 1,120 rows, N = 2048, with the same columns and constraints (see projection below).

## Proof system

| Parameter | v1 | v2 (SIV2-A) |
| --- | --- | --- |
| Challenge field | Goldilocks, 64 bits | Goldilocks quadratic extension F_p[u] / (u^2 - 7), about 128 bits |
| Low-degree test | FRI on the composition only | DEEP-ALI: FRI on a DEEP quotient of all trace, preprocessed and composition columns |
| Blowup | 8 | 8 |
| LDE domain | 2048 | 4096, coset 7 * <omega> |
| Queries | 32 | 32 |
| Grinding | none | 20 bits, before query sampling |
| FRI folding | arity 2, two Merkle openings per fold | arity 2, one leaf holds both points of a fold pair |
| FRI layers | 9 folds to a constant layer of 4 | 6 folds, final polynomial of degree < 8 sent as 8 coefficients |
| Merkle commitments | Keccak-256, full paths | Keccak-256, caps of 16 nodes, paths shortened by 4 |
| Max batch | 4 | 3 (see gas) |

Verifier flow:

1. Exact length check from (parameter set, batch), before reading anything else.
2. Transcript init absorbs the parameter set; absorb batch, statements, trace cap.
3. Squeeze alpha (extension), absorb composition cap.
4. Squeeze z (extension, resampled if it lies in the base field). Read trace values at z and g z, preprocessed values at z and composition chunks at z; absorb them.
5. Check the AIR once at z: sum of alpha^i C_i(z) / Z_i(z) equals the recombined composition chunks. All constraint arithmetic happens here, once per proof, not per query.
6. Squeeze gamma (extension) for the DEEP combination. FRI commit phase: for each layer squeeze beta_f (extension) then absorb the layer cap. Absorb the final polynomial.
7. Grinding: keccak(state, tag, nonce) must have 20 leading zero bits; absorb the nonce.
8. Squeeze 32 query indices. Per query: open trace, preprocessed and composition leaves at the pair (x, -x), compute the DEEP quotient at both points, fold through every FRI layer, compare with the final polynomial.

Leaves are 0x00 prefixed and nodes 0x01 prefixed as in v1. The preprocessed cap is a verifier constant and is not sent.

## Transcript

Keccak-256 sponge as in v1, with a one-byte op tag on every operation so no absorb can share an encoding with a squeeze:

| Op | Tag | Payload |
| --- | --- | --- |
| init | | keccak("stark-innocence-verifier.v2" , parameter set id, N, blowup, queries, grinding bits, fold arity, final degree, cap height, trace width, preprocessed width, constraint count, extension non-residue, preprocessed cap root) |
| absorb batch size | 0x10 | u8 |
| absorb statement | 0x11 | u8 index, 5 x 32 bytes |
| absorb cap | 0x12 | u8 tree id, 16 x 32 bytes |
| absorb extension values | 0x13 | u16 count, count x 16 bytes |
| absorb final polynomial | 0x14 | 8 x 16 bytes |
| absorb grinding nonce | 0x15 | 8 bytes |
| squeeze extension challenge | 0x80 | u8 label (alpha, z, gamma, beta_f) |
| squeeze query index | 0x81 | u8 query number |
| grinding check | 0x82 | 8-byte nonce |

An extension challenge takes two 128-bit halves of the squeezed word, each reduced mod p (bias about 2^-64 per coordinate, PAPER).

Exact encodings used by the SDK:

- init: `state = keccak("stark-innocence-verifier.v2" || u8 parameter set id || u16 N || u8 blowup || u8 queries || u8 grinding bits || u8 fold arity || u8 final degree || u8 cap height || u16 trace width || u16 preprocessed width || u16 constraint count || u64 non-residue || preprocessed tree root)`. The preprocessed tree root is the root above the 16-node preprocessed cap.
- absorb: `state = keccak(state || op tag || payload)`. Squeeze: `state = keccak(state || op tag || label)`, the challenge is read from the new state. Labels: alpha 0x01, z 0x02, gamma 0x03, beta_f 0x10 + f.
- z: squeezed again (same label) if it lies in the base field; a second base-field value rejects (probability about 2^-128).
- query q: `state = keccak(state || 0x81 || u8 q)`, index = first 8 bytes mod 2048 (a pair leaf). A repeated index is squeezed again with the same label, so the 32 indices are distinct.
- grinding: `keccak(state || 0x82 || u64 nonce)` must start with 20 zero bits; it does not change the state. The nonce is then absorbed with 0x15.
- Absorb order: batch, statements, trace cap (tree id 0), alpha, quotient cap (tree id 1), z, out-of-domain values (trace at z, trace at g z, preprocessed at z, chunks at z), gamma, then for each fold f: beta_f and, for f < 5, the cap of FRI layer f + 1 (tree id 2 + f), then the final polynomial, grinding, nonce, query indices.

## Proof format

Magic `SIV2` (0x53 0x49 0x56 0x32), one byte parameter set id (0x01 = SIV2-A), one byte batch. The v2 verifier returns false for `SIV1` and for any unknown parameter set id. The SDK drops the v1 encoder and decoder from the default export; v1 fixtures are kept only as rejection vectors.

Layout after the 6-byte header: trace cap, composition cap, 5 FRI layer caps (16 x 32 bytes each), out-of-domain values (2 x 37 x batch + 26 + 3 extension elements of 16 bytes), final polynomial (8 x 16 bytes), grinding nonce (8 bytes), then 32 queries. Query indices are not sent; they are derived from the transcript. Per query: trace pair leaf (2 x 37 x batch elements: all columns at x, then all columns at -x) and its 7-node path, preprocessed pair leaf (2 x 26) and path, quotient pair leaf (2 x 3 extension elements) and path, then for each of the 5 FRI layers a pair leaf of 2 extension elements and its path (6, 5, 4, 3, 2 nodes). Every element is 8 bytes big endian and must be below p; an extension element is c0 then c1.

## Security bounds (PAPER, per prover attempt, batch 4)

| Term | v1 | SIV2-A |
| --- | --- | --- |
| Constraint batching (ALI) | 2^-45.3 | 2^-107.4 |
| DEEP out-of-domain point | n/a | 2^-116.4 conjectured, 2^-111.8 in the Johnson regime |
| DEEP column batching | n/a | 2^-107.5 |
| FRI fold challenge | 2^-53 per fold | 2^-116 per fold (conjectured) |
| FRI commit phase, proven (proximity gaps, Johnson regime) | not stated | 2^-85.3 |
| Query phase, conjectured (q log2(1/rho) + grinding) | 64 bits | 116 bits |
| Query phase, proven (Johnson regime) | not stated | 60.9 bits |
| Hash collision (digest) | about 2^32 | 2^128 |

Summary: SIV2-A targets at least 100 bits under the standard ethSTARK conjecture (minimum term 107 bits). Proven security in the Johnson regime is about 61 bits, set by the query phase. Getting 100 proven bits needs a cubic extension and about 64 queries, which is over the gas cap (profile SIV2-P below). Formulas are in `protocol/scripts/v2-estimate.mjs`. The sources are the ethSTARK documentation (ePrint 2021/582) and Ben-Sasson, Carmon, Ishai, Kopparty and Saraf, "Proximity gaps for Reed-Solomon codes" (2020).

## Size and gas (MODEL)

Transaction gas = 21,000 + max(16 x calldata bytes + execution, 40 x calldata bytes), with every proof byte counted as non-zero.

| Call | Proof bytes | Execution gas | Transaction gas | Under 16,777,216 |
| --- | --- | --- | --- | --- |
| v1 verify single, optimized v1 verifier (MEASURED) | 193,701 | 7,267,180 | 10,371,088 | yes |
| SIV2-A verify single | 87,806 | 7,059,182 | 8,488,758 | yes |
| SIV2-A verifyBatch 2 | 107,934 | 9,442,808 | 11,198,016 | yes |
| SIV2-A verifyBatch 3 | 128,062 | 11,826,434 | 13,906,250 | yes |
| SIV2-A verifyBatch 4 | 148,190 | 14,210,060 | 16,614,484 | yes, within 1 percent, not relied on |
| SIV2-A sweep (pool logic modelled) | 87,806 | 7,202,052 | 8,632,140 | yes |
| SIV2-A sweep (adds the full v1 measured sweep minus verify delta) | 87,806 | | 11,817,509 | yes |

Per query: 2,576 bytes, 41 Merkle nodes, 158 field elements (single). The model keeps the whole unexplained v1 per-query overhead and prices extension constraint evaluation at 5x the v1 base field cost, so it leans high. With an assembly leaf reader and inversion through the modexp precompile the same layout models at 4,975,354 (single) and 10,663,519 (batch 4) transaction gas.

## Decision

Go with SIV2-A for single verify and sweep: both model at or below about 12M transaction gas, with more than 4.9M of headroom under the cap. verifyBatch is limited to 3 statements in v2 because batch 4 models within 1 percent of the cap. Batch 4 comes back only if a measured v2 verifier shows it below 15.5M.

## Fallbacks if measured gas is over the cap

Apply in this order and re-measure after each step:

1. Implementation: assembly leaf reader (one calldatacopy per leaf, no per-element bounds check after the exact length check), modexp precompile inversion, one batched inversion per query. Modelled saving about 3.5M on a single verify.
2. SIV2-F1, fewer queries with more grinding: blowup 16, 25 queries, 24-bit grinding. MODEL: 76,174 bytes, 7,042,029 single, 13,868,354 batch 4, 10,370,780 sweep (conservative). PAPER: conjectured 106 bits, query phase 124 conjectured and 68 proven. Cost: prover LDE doubles and grinding is 2^24 hashes.
3. Lower the batch limit to 2, or to 1.
4. Split verification across calls: call 1 runs the transcript, the AIR check at z and the grinding check, and stores a hash of (proof hash, statement hash, derived challenges); calls 2 to k each verify a contiguous range of queries against that record; the last call marks the proof verified. This makes verification stateful and not a view call, so it is the last resort.

Fold arity 4 was evaluated and rejected: larger leaves cost more than the saved Merkle nodes (MODEL: 11,448,204 single).

Other profiles:

- SIV2-P (cubic extension, 64 queries): about 102 proven bits, MODEL 18,981,171 single transaction gas, over the cap. Not used.
- Tree depth 16 projection (N = 2048, same columns): MODEL 112,382 bytes, 9,346,578 single, 12,675,329 sweep (conservative). Fits, but depth stays 4 in v2.

## SDK implementation (MEASURED)

`protocol/sdk` implements SIV2-A as specified above (`npm test`, `npm run fixtures:check`). Measured locally with node 22.23.2, pure TypeScript BigInt arithmetic, the pure TypeScript Keccak-256 fallback (this node build has no native keccak-256), one run per row from `npm run fixtures`:

| Proof | Bytes | Prove time | of which grinding |
| --- | --- | --- | --- |
| single | 87,806 | 2.5 s | 2.0 s |
| batch 2 | 107,934 | 2.8 s | 2.1 s |
| batch 3 | 128,062 | 3.3 s | 2.2 s |

The byte counts equal the estimator (`v2ProofBytes`) for batch 1 to 3. Prove times vary with the grinding nonce (expected 2^20 Keccak calls). SDK verification takes tens of milliseconds. Deterministic fixtures: `protocol/contracts/test/fixtures/stark_v2_proofs.json`.

Implementation notes:

- The composition is evaluated on the full 4096-point coset and interpolated; the prover checks that its degree is below 3N and that the last FRI layer has degree below 8.
- S-box registers of lanes 1 to 11 in partial rounds, and every column on the padding rows, are not constrained by the AIR, but they are committed and bound to degree below N by the DEEP quotient. The SDK tests reject proofs whose committed trace column is not low degree (random values, the honest column plus a Z_H multiple that agrees on all 512 rows, and a single changed LDE point) while every algebraic check is kept consistent.

## Solidity verifier (MEASURED)

`StarkInnocenceVerifier` implements the verifier flow above for batch 1 to 3. It checks the exact proof length for the batch before reading anything else, reads every value straight from calldata, hashes transcript inputs, leaves and Merkle nodes in scratch memory, evaluates the AIR once at z in the extension field, sums the DEEP columns per query with lazy reduction, and needs one field inversion per query (1 / (x - z), 1 / (-x - z), 1 / (x - g z), 1 / (-x - g z) and 1 / x in one batch; every FRI layer point follows from 1 / x by squaring). It calls no precompile.

Agreement with the SDK: the verifier accepts the four SDK fixtures, and returns the SDK verdict on 164 deterministic mutation vectors (every proof section, non-canonical elements, lengths, statements, batch order) and on 4 adversarial proofs from the SDK prover test hooks (trace columns that are not low degree, weak grinding). The vectors come from `protocol/sdk/generate-mutations.ts` (`npm run vectors`, `npm run vectors:check`).

Gas, measured locally (forge 1.10.1, solc 0.8.28, via_ir, optimizer 10000 runs, cancun) on the SDK fixtures. Transaction gas = 21,000 + call data (4 per zero byte, 16 per non-zero byte) + execution, or the EIP-7623 floor if higher (it is not higher for any row). The same four calls sent as transactions to a local anvil node (`--hardfork prague` and `--hardfork osaka`, verifier and `StarkSweepBench` deployed with plain CREATE from the default anvil deployer at nonces 0 and 1) gave the same receipt gas. The sweep fixture is proved for that harness address. "All non-zero" prices every call data byte at 16.

| Call | Proof bytes | Call data bytes | Execution gas | Transaction gas | All non-zero | Headroom under 16,777,216 |
| --- | --- | --- | --- | --- | --- | --- |
| verify single | 87,806 | 88,036 | 2,518,301 | 3,929,421 | 3,947,877 | 12,829,339 |
| verifyBatch 2 | 107,934 | 108,388 | 3,376,245 | 5,111,221 | 5,131,453 | 11,645,763 |
| verifyBatch 3 | 128,062 | 128,676 | 4,231,114 | 6,288,958 | 6,310,930 | 10,466,286 |
| sweep through StarkSweepBench | 87,806 | 88,100 | 2,649,280 | 4,061,328 | 4,079,880 | 12,697,336 |

All four are below the EIP-7825 cap of 16,777,216 with more than 10M of headroom, and below the MODEL figures above. Batch 4 is not accepted (MAX_BATCH = 3), as decided above.

Halmos checks (`halmos` in `protocol/contracts`, 11 checks): exact length formula, header and verify rejection for every symbolic proof of a wrong length (lengths 0, 6, 65, 1024 and each exact length and its neighbours), statement canonicality (digest limbs below p, value below 2^128), extension value reads accepted only when both coordinates are below p, squeezed challenges canonical, query indices in range, extension add and sub canonical, and the sweep harness prechecks (digest limb rule, and harness prechecks accept a statement exactly when the verifier statement check does).

## Integration (MEASURED)

`StarkSweepBench` checks the v2 statement encoding before it calls the verifier: registered roots and the nullifier hash must be canonical packed digests and the value must be below 2^128 (`BadParams` otherwise). It keeps the pool's staticcall verification and contextHash formula. The README parameter, size and gas tables now describe SIV2-A with the measured figures above, and the README limits section states the v2 bounds and the limits that remain (listed below).

## Out of scope for v2

- Zero knowledge. Query openings still reveal trace evaluations, including witness columns. Masking and randomized low-degree extension remain future work.
- The deployed pool hash. The AIR still uses Goldilocks Poseidon2, not the BN254 Poseidon of the deployed pool, so v2 cannot check proofs against existing pool state.
- Tree depth. Statement trees stay at depth 4 (16 leaves).
- Proven 100-bit soundness (needs a cubic extension, see above).
- A production pool. `StarkSweepBench` remains a harness.

## Plan

1. SDK prover and verifier for SIV2-A, with known-answer vectors for Poseidon2, negative tests (tampered values, a trace column that is not low degree, grinding below target, v1 proof rejected) and deterministic fixtures.
2. Solidity verifier for SIV2-A, accepting exactly the SDK fixtures, with the exact length precheck, calldata reads, scratch hashing and batched inversions; Foundry gas tests against the cap; Halmos checks for length and canonical field rejection.
3. Integration: sweep harness, README tables replaced by measured numbers, full local gates. Done (see "Integration").
