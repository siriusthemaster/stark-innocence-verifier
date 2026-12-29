// Deterministic size, gas and security estimator for the v2 proof format draft (docs/v2-parameters.md).
//
// Nothing here is a measurement of a v2 verifier: no v2 verifier exists yet. Proof sizes are exact byte
// counts of the draft layout. Gas figures are a model built from unit costs that were measured with a
// local Foundry micro-benchmark of the v1 verifier primitives (forge 1.10.1, solc 0.8.28, via_ir,
// optimizer 10000 runs, cancun). Security figures are arithmetic on published bounds (PAPER).
//
// Usage: node scripts/v2-estimate.mjs          (prints the tables used in docs/v2-parameters.md)
//        node --test scripts/v2-estimate.test.mjs

export const EIP7825_TX_GAS_CAP = 16_777_216; // 2^24

// ------------------------------------------------------------------ measured unit costs (gas)
// Local Foundry micro-benchmark, same code style as the current verifier (calldata Reader, scratch keccak).
export const UNIT = {
  node: 434, // one Merkle node: read 32-byte sibling from calldata, keccak of 65 bytes, branch on index bit
  path: 159, // fixed loop overhead per Merkle path
  elem: 365, // read one 8-byte field element from calldata with bounds and canonical check, plus leaf hashing share
  extMul: 190, // one Goldilocks quadratic extension multiplication (u^2 = 7)
  mac: 343, // base times extension multiply-accumulate plus advancing an extension power
  invLoop: 8_323, // base field inversion by square and multiply in Solidity
  invModexp: 1_030, // base field inversion through the modexp precompile
};

// v1 gas measured with the optimized v1 verifier (local Foundry StarkGasBenchmark).
export const V1_MEASURED = { single: 7_283_426, batch3: 12_434_701, sweep: 10_611_665 };

// ------------------------------------------------------------------ v1 layout (oracle for the byte model)
export const V1 = { N: 256, blowup: 8, queries: 32, folds: 9, finalLen: 4, width: 21, pre: 14, constraints: 54 };

export function v1ProofBytes(batch) {
  const logD = Math.log2(V1.N * V1.blowup);
  const header = 4 + 1 + 32 + 32 + 32 * (V1.folds - 1) + 8 * V1.finalLen;
  let perQuery = 2; // index
  perQuery += 2 * (8 * V1.width * batch + 32 * logD); // trace at x and at omega x
  perQuery += 8 * V1.pre + 32 * logD; // preprocessed
  perQuery += 8 + 32 * logD; // composition
  for (let f = 0; f < V1.folds; f++) perQuery += 16 + 2 * 32 * (logD - f); // two openings per fold
  return header + V1.queries * perQuery;
}

/** Splits measured v1 gas into per-query terms. Returns the calibrated per-statement and residual costs. */
export function v1Calibration() {
  const logD = Math.log2(V1.N * V1.blowup);
  let nodes = 4 * logD;
  for (let f = 0; f < V1.folds; f++) nodes += 2 * (logD - f);
  const paths = 4 + 2 * V1.folds;
  const elemsFixed = V1.pre + 1 + 2 * V1.folds;
  const perStatementPerQuery = (V1_MEASURED.batch3 - V1_MEASURED.single) / (2 * V1.queries);
  const modelFixedPerQuery = nodes * UNIT.node + paths * UNIT.path + elemsFixed * UNIT.elem + UNIT.invLoop;
  const residualPerQuery = V1_MEASURED.single / V1.queries - perStatementPerQuery - modelFixedPerQuery;
  const constraintEvalPerStatementPerQuery = perStatementPerQuery - 2 * V1.width * UNIT.elem;
  return {
    nodesPerQuery: nodes,
    perStatementPerQuery,
    constraintEvalPerStatementPerQuery,
    gasPerBaseConstraint: constraintEvalPerStatementPerQuery / V1.constraints,
    residualPerQuery,
  };
}

// ------------------------------------------------------------------ v2 draft parameter sets
export const V2_BASE = {
  name: "SIV2-A",
  N: 512, // trace rows (11 Poseidon2 blocks of 32 rows = 352 used rows)
  blowup: 8,
  queries: 32,
  grindingBits: 20,
  width: 37, // trace columns per statement
  pre: 26, // preprocessed columns
  constraints: 94, // per statement
  maxDegree: 4, // including the selector factor
  quotientChunks: 3, // composition split into chunks of degree < N, extension valued
  foldArity: 2,
  finalDegree: 8, // final polynomial sent as 8 extension coefficients
  capHeight: 4, // Merkle caps of 16 nodes
  extDegree: 2,
};

export function withOverrides(o) {
  return { ...V2_BASE, ...o };
}

function logDomain(p) {
  return Math.log2(p.N * p.blowup);
}

/** FRI layer domain sizes that are committed (after each fold, excluding the last fold that meets the final polynomial). */
export function friLayers(p) {
  const out = [];
  let size = p.N * p.blowup;
  let degree = p.N;
  const step = Math.log2(p.foldArity);
  while (degree > p.finalDegree) {
    size >>= step;
    degree >>= step;
    if (degree > p.finalDegree) out.push(size);
  }
  return { committed: out, folds: out.length + 1 };
}

function treeDepthPairs(domain, arity) {
  return Math.log2(domain / arity); // one leaf holds the arity points of a fold coset
}

export function v2Trees(p) {
  const logD = logDomain(p);
  const depth0 = logD - Math.log2(p.foldArity);
  const { committed } = friLayers(p);
  const trees = [
    { name: "trace", depth: depth0, leafElems: (b) => p.foldArity * p.width * b, inProof: true },
    { name: "preprocessed", depth: depth0, leafElems: () => p.foldArity * p.pre, inProof: false },
    { name: "quotient", depth: depth0, leafElems: () => p.foldArity * p.quotientChunks * p.extDegree, inProof: true },
  ];
  committed.forEach((size, i) =>
    trees.push({ name: `fri${i + 1}`, depth: treeDepthPairs(size, p.foldArity), leafElems: () => p.foldArity * p.extDegree, inProof: true }),
  );
  return trees;
}

export function v2ProofBytes(p, batch) {
  const E = 8 * p.extDegree; // bytes per extension element
  const cap = 32 * (1 << p.capHeight);
  const trees = v2Trees(p);
  let header = 4 + 1 + 1; // magic, parameter set id, batch
  header += cap * trees.filter((t) => t.inProof).length;
  header += E * (2 * p.width * batch + p.pre + p.quotientChunks); // out of domain values at z and g z
  header += E * p.finalDegree; // final polynomial coefficients
  header += 8; // grinding nonce
  let perQuery = 0;
  for (const t of trees) perQuery += 8 * t.leafElems(batch) + 32 * Math.max(0, t.depth - p.capHeight);
  return { header, perQuery, total: header + p.queries * perQuery };
}

export function v2Gas(p, batch, opts = {}) {
  const u = { ...UNIT, ...(opts.unit || {}) };
  const cal = v1Calibration();
  const trees = v2Trees(p);
  const { folds } = friLayers(p);
  const nodes = trees.reduce((a, t) => a + Math.max(0, t.depth - p.capHeight), 0);
  const elems = trees.reduce((a, t) => a + t.leafElems(batch), 0);
  const columnsPerPoint = p.width * batch + p.pre;
  const deep = p.foldArity * (columnsPerPoint * u.mac + p.quotientChunks * u.extMul + 6 * u.extMul);
  const inversion = u.invLoop + 16 * u.extMul; // one batched inversion per query covers all denominators
  const fri = folds * 4 * u.extMul + p.finalDegree * u.mac;
  const domainPoint = 2 * logDomain(p) * 60;
  // Conservative: keep the whole unexplained v1 per-query residual (loops, fold bookkeeping, index checks).
  const residual = opts.dropResidual ? 0 : cal.residualPerQuery;
  const perQuery = nodes * u.node + trees.length * u.path + elems * u.elem + deep + inversion + fri + domainPoint + residual;
  // Once per proof: constraints at the out of domain point in the extension field. A base field
  // constraint costs gasPerBaseConstraint per evaluation in v1; extension arithmetic is taken as 5x.
  const constraintsAtZ = p.constraints * batch * cal.gasPerBaseConstraint * 5;
  const oodReads = 2 * p.extDegree * (2 * p.width * batch + p.pre + p.quotientChunks) * u.elem;
  const powers = (p.constraints * batch + 2 * columnsPerPoint) * u.extMul;
  const caps = trees.length * ((1 << p.capHeight) - 1) * u.node;
  const transcript = 400 * 100;
  const fixed = constraintsAtZ + oodReads + powers + caps + transcript + 4 * u.invLoop;
  return { perQuery, fixed, exec: Math.round(fixed + p.queries * perQuery), nodesPerQuery: nodes, elemsPerQuery: elems };
}

/** Transaction gas: EIP-2028 calldata pricing with the EIP-7623 floor, all proof bytes taken as non-zero. */
export function txGas(execGas, calldataBytes) {
  const standard = 16 * calldataBytes + execGas;
  const floor = 40 * calldataBytes;
  return 21_000 + Math.max(standard, floor);
}

function abiBytes(proofBytes, statements) {
  return 4 + 32 + 32 * statements * 5 + 32 + 32 * Math.ceil(proofBytes / 32) + (statements > 1 ? 64 : 0);
}

/** Pool sweep overhead on top of verify: re-encode the proof for the staticcall, storage and two transfers. */
export function sweepOverhead(proofBytes) {
  const w = Math.ceil((proofBytes + 6 * 32) / 32);
  const memory = 3 * w + Math.floor((w * w) / 512) + 3 * w; // expansion plus copy
  const storageAndTransfers = 3 * 2_100 + 22_100 + 2 * (2_600 + 9_000 + 25_000) + 10_000;
  return memory + storageAndTransfers;
}

export function v2Summary(p, opts = {}) {
  const rows = [];
  for (const b of [1, 2, 3, 4]) {
    const size = v2ProofBytes(p, b).total;
    const g = v2Gas(p, b, opts);
    const tx = txGas(g.exec, abiBytes(size, b));
    rows.push({ batch: b, proofBytes: size, exec: g.exec, tx, underCap: tx <= EIP7825_TX_GAS_CAP });
  }
  const single = rows[0];
  const sweepExec = single.exec + sweepOverhead(single.proofBytes);
  const sweepTx = txGas(sweepExec, 4 + 32 * 8 + 32 * Math.ceil(single.proofBytes / 32));
  const v1SweepDelta = V1_MEASURED.sweep - V1_MEASURED.single;
  const sweepTxConservative = txGas(single.exec + v1SweepDelta, 4 + 32 * 8 + 32 * Math.ceil(single.proofBytes / 32));
  return { name: p.name, rows, sweepExec, sweepTx, sweepTxConservative, sweepUnderCap: sweepTxConservative <= EIP7825_TX_GAS_CAP };
}

// ------------------------------------------------------------------ security (PAPER)
const LOG2_P = Math.log2(2 ** 64 - 2 ** 32 + 1);

/** Per-attempt error terms in bits (negative log2). Field |F| = p^extDegree. */
export function v2Security(p, batch = 4) {
  const logF = p.extDegree * LOG2_P;
  const logD = logDomain(p);
  const rho = 1 / p.blowup;
  const m = 3; // Johnson regime proximity parameter, eta = sqrt(rho) / (2 m)
  const cols = p.width * batch + p.pre + p.quotientChunks * p.extDegree;
  const { folds } = friLayers(p);
  const bits = {
    // ALI: random linear combination of all constraints with powers of alpha, union over the LDE domain.
    ali: logF - Math.log2((p.constraints * batch - 1) * 2 ** logD),
    // DEEP: out of domain point z, unique decoding list size 1 (conjectured) and m / rho (Johnson).
    deepConjectured: logF - Math.log2(p.maxDegree * p.N + 2 * p.N),
    deepJohnson: logF - Math.log2((m / rho) * (p.maxDegree * p.N + 2 * p.N)),
    // DEEP column batching with powers of gamma, two opening points.
    columnBatching: logF - Math.log2(2 * cols * 2 ** logD),
    // FRI commit phase, conjectured: one fold challenge, |D_f| / |F| per fold.
    friFoldConjectured: logF - logD,
    // FRI commit phase, proven (proximity gaps, Johnson regime): (m + 1/2)^7 |D|^2 / (2 rho^1.5 |F|).
    friCommitJohnson: logF - Math.log2((m + 0.5) ** 7 * 2 ** (2 * logD) / (2 * rho ** 1.5)) - Math.log2(folds),
    // Query phase: q log2(1/rho) conjectured, q log2(1 / (sqrt(rho) (1 + 1 / (2 m)))) Johnson, plus grinding.
    queryConjectured: p.queries * Math.log2(1 / rho) + p.grindingBits,
    queryJohnson: p.queries * -Math.log2(Math.sqrt(rho) * (1 + 1 / (2 * m))) + p.grindingBits,
  };
  const conjectured = Math.min(bits.ali, bits.deepConjectured, bits.columnBatching, bits.friFoldConjectured, bits.queryConjectured);
  const proven = Math.min(bits.ali, bits.deepJohnson, bits.columnBatching, bits.friCommitJohnson, bits.queryJohnson);
  return { bits, conjectured, proven };
}

/** v1 per-attempt terms for comparison (base field challenges, no grinding). */
export function v1Security(batch = 1) {
  const logD = Math.log2(V1.N * V1.blowup);
  return {
    ali: LOG2_P - Math.log2((V1.constraints * batch - 1) * 2 ** logD),
    friFold: LOG2_P - logD,
    queryConjectured: V1.queries * Math.log2(V1.blowup / 2), // composition degree 2N on a domain of 8N
  };
}

// ------------------------------------------------------------------ CLI
const isMain = import.meta.url === `file://${process.argv[1]}`;
if (isMain) {
  const fmt = (x) => Math.round(x).toLocaleString("en-US");
  console.log("v1 byte model:", v1ProofBytes(1), v1ProofBytes(3));
  console.log("v1 calibration:", v1Calibration());
  const sets = [
    V2_BASE,
    withOverrides({ name: "SIV2-F1 (blowup 16, 25 queries, 24 bit grinding)", blowup: 16, queries: 25, grindingBits: 24 }),
    withOverrides({ name: "SIV2-F2 (fold arity 4)", foldArity: 4 }),
  ];
  for (const p of sets) {
    const s = v2Summary(p);
    console.log(`\n${s.name}`);
    for (const r of s.rows) console.log(`  batch ${r.batch}: proof ${fmt(r.proofBytes)} B, exec ${fmt(r.exec)}, tx ${fmt(r.tx)}, under cap ${r.underCap}`);
    console.log(`  sweep: exec ${fmt(s.sweepExec)}, tx ${fmt(s.sweepTx)}, tx with v1 measured harness delta ${fmt(s.sweepTxConservative)}, under cap ${s.sweepUnderCap}`);
    const sec = v2Security(p);
    console.log("  security bits (batch 4):", Object.fromEntries(Object.entries(sec.bits).map(([k, v]) => [k, v.toFixed(1)])), "conjectured", sec.conjectured.toFixed(1), "proven", sec.proven.toFixed(1));
    console.log("  per query:", v2ProofBytes(p, 1).perQuery, "B; nodes", v2Gas(p, 1).nodesPerQuery, "elems", v2Gas(p, 1).elemsPerQuery, "; FRI", friLayers(p));
  }
  const proven = withOverrides({ name: "SIV2-P (cubic extension, 64 queries)", extDegree: 3, queries: 64 });
  const ps = v2Summary(proven, { unit: { extMul: 2.25 * UNIT.extMul, mac: 1.5 * UNIT.mac } });
  const psec = v2Security(proven);
  console.log(`\n${ps.name}: single tx ${fmt(ps.rows[0].tx)}, batch 4 tx ${fmt(ps.rows[3].tx)}, sweep tx ${fmt(ps.sweepTxConservative)}, proof ${fmt(ps.rows[0].proofBytes)} B, conjectured ${psec.conjectured.toFixed(1)}, proven ${psec.proven.toFixed(1)}`);
  const deep16 = withOverrides({ name: "projection, tree depth 16 (35 blocks, N = 2048)", N: 2048 });
  const d16 = v2Summary(deep16);
  console.log(`${d16.name}: single tx ${fmt(d16.rows[0].tx)}, sweep tx ${fmt(d16.sweepTxConservative)}, proof ${fmt(d16.rows[0].proofBytes)} B`);
  console.log("\nv1 security bits:", v1Security(1), v1Security(4));
  const opt = v2Summary(V2_BASE, { unit: { elem: 60, invLoop: UNIT.invModexp }, dropResidual: true });
  console.log("\nSIV2-A with an assembly leaf reader and modexp inversion:", opt.rows.map((r) => [r.batch, fmt(r.exec), fmt(r.tx)]), "sweep", fmt(opt.sweepTx));
}
