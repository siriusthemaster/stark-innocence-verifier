// STARK prover and verifier for proof format v2, parameter set SIV2-A (docs/v2-parameters.md).
//
// DEEP-ALI over Goldilocks with challenges in F_p[u] / (u^2 - 7):
//   1. commit the trace LDE (blowup 8, coset 7 <omega>, 4096 points) as pair leaves (x, -x)
//   2. alpha batches the 94 constraints per statement into a composition polynomial of degree < 3N,
//      committed as 3 extension-valued chunks of degree < N
//   3. z (outside the base field): trace values at z and g z, preprocessed and chunk values at z;
//      the verifier checks the AIR once at z
//   4. gamma batches every trace, preprocessed and chunk column into one DEEP quotient, which FRI
//      (arity 2, 6 folds, final polynomial of degree < 8) proves low degree. Every committed column is
//      therefore bound to a polynomial of degree < N, not only the composition.
//   5. a 20-bit grinding nonce precedes the 32 query indices.
// Keccak-256 Merkle trees with caps of 16 nodes; every transcript operation carries a one-byte op tag.
import { P, add, sub, mul, inv, pow, keccak256, u64be, u16be, u256be, concat, bytesToBig, rootOfUnity } from "./field.ts";
import {
  type Ext, EZERO, EONE, eadd, esub, emul, escale, epow, einv, eeq, isBase, extBytes, batchInv, batchEInv, W,
} from "./ext.ts";
import { interpolate, evaluateCoset, cosetInterpolate } from "./ntt.ts";
import {
  TRACE_LEN as N, WIDTH, PRE_WIDTH, NUM_CONSTRAINTS, NUM_TRANSITION, BOUNDARY_ROWS, type Alg, BASE_ALG,
  type Statement, type Witness, type PublicLimbs, statementArray, publicLimbs, buildTrace, preprocessedRows,
  constraintNumerators,
} from "./air.ts";

// ---------------------------------------------------------------- parameters (SIV2-A)
export const PROTOCOL_TAG = "stark-innocence-verifier.v2";
export const PARAM_ID = 0x01;
export const BLOWUP = 8;
export const D = N * BLOWUP; // 4096
export const HALF = D / 2; // pair leaves per tree over the LDE domain
export const COSET_SHIFT = 7n;
export const NUM_QUERIES = 32;
export const GRINDING_BITS = 20;
export const FOLD_ARITY = 2;
export const FRI_FOLDS = 6; // degree bound 512 -> 8
export const FRI_LAYERS = FRI_FOLDS - 1; // committed layers after the DEEP quotient
export const FINAL_DEGREE = 8;
export const CAP_HEIGHT = 4;
export const CAP_SIZE = 1 << CAP_HEIGHT;
export const CHUNKS = 3;
export const MAX_BATCH = 3;
const LOG_HALF = Math.log2(HALF); // 11

export const MAGIC_V2 = Uint8Array.of(0x53, 0x49, 0x56, 0x32); // "SIV2"
export const MAGIC_V1 = Uint8Array.of(0x53, 0x49, 0x56, 0x31); // "SIV1", rejected

export const OP = {
  BATCH: 0x10, STATEMENT: 0x11, CAP: 0x12, EXT_VALUES: 0x13, FINAL_POLY: 0x14, NONCE: 0x15,
  SQUEEZE_EXT: 0x80, SQUEEZE_INDEX: 0x81, GRIND: 0x82,
} as const;
export const LABEL = { ALPHA: 0x01, Z: 0x02, GAMMA: 0x03, BETA: 0x10 } as const;
export const TREE = { TRACE: 0, QUOTIENT: 1, FRI: 2 } as const;

const G = rootOfUnity(N); // trace domain generator
const OMEGA_D = rootOfUnity(D);

/** Number of out-of-domain extension values: trace at z and g z, preprocessed at z, chunks at z. */
export function oodCount(batch: number): number {
  return 2 * WIDTH * batch + PRE_WIDTH + CHUNKS;
}

// ---------------------------------------------------------------- Merkle trees with caps
const LEAF = Uint8Array.of(0x00);
const NODE = Uint8Array.of(0x01);

export function hashLeaf(vals: bigint[]): Uint8Array {
  return keccak256(concat([LEAF, ...vals.map(u64be)]));
}
export function hashNode(l: Uint8Array, r: Uint8Array): Uint8Array {
  return keccak256(concat([NODE, l, r]));
}
function bytesEq(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export class MerkleTree {
  readonly leaves: number;
  readonly nodes: Uint8Array[]; // heap: index 1 root, cap at [CAP_SIZE, 2 CAP_SIZE), leaves at [leaves, 2 leaves)
  constructor(rows: bigint[][]) {
    const n = rows.length;
    if (n < CAP_SIZE || (n & (n - 1)) !== 0) throw new Error("leaf count must be a power of two >= cap");
    this.leaves = n;
    this.nodes = new Array(2 * n);
    for (let i = 0; i < n; i++) this.nodes[n + i] = hashLeaf(rows[i]);
    for (let i = n - 1; i >= 1; i--) this.nodes[i] = hashNode(this.nodes[2 * i], this.nodes[2 * i + 1]);
  }
  get root(): Uint8Array {
    return this.nodes[1];
  }
  get cap(): Uint8Array[] {
    return this.nodes.slice(CAP_SIZE, 2 * CAP_SIZE);
  }
  path(index: number): Uint8Array[] {
    const out: Uint8Array[] = [];
    let i = this.leaves + index;
    while (i >= 2 * CAP_SIZE) {
      out.push(this.nodes[i ^ 1]);
      i >>= 1;
    }
    return out;
  }
}

/** Checks a path of length depth - CAP_HEIGHT from a leaf up to its cap node. */
export function verifyCapPath(cap: Uint8Array[], index: number, leaf: Uint8Array, path: Uint8Array[], depth: number): boolean {
  if (cap.length !== CAP_SIZE || path.length !== depth - CAP_HEIGHT) return false;
  if (index < 0 || index >= 1 << depth) return false;
  let node = leaf;
  let i = index;
  for (const sib of path) {
    node = (i & 1) === 0 ? hashNode(node, sib) : hashNode(sib, node);
    i >>= 1;
  }
  return i < CAP_SIZE && bytesEq(node, cap[i]);
}

/** Root above a cap (the cap is the level CAP_HEIGHT below the root). */
export function capRoot(cap: Uint8Array[]): Uint8Array {
  let level = cap.slice();
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(hashNode(level[i], level[i + 1]));
    level = next;
  }
  return level[0];
}

// ---------------------------------------------------------------- transcript
function u8(x: number): Uint8Array {
  return Uint8Array.of(x & 0xff);
}

/** Parameter set encoding absorbed by the transcript init. */
export function parameterBytes(): Uint8Array {
  return concat([
    u8(PARAM_ID), u16be(N), u8(BLOWUP), u8(NUM_QUERIES), u8(GRINDING_BITS), u8(FOLD_ARITY), u8(FINAL_DEGREE),
    u8(CAP_HEIGHT), u16be(WIDTH), u16be(PRE_WIDTH), u16be(NUM_CONSTRAINTS), u64be(W),
  ]);
}

export class Transcript {
  state: Uint8Array;
  constructor(preprocessedRoot: Uint8Array) {
    this.state = keccak256(concat([new TextEncoder().encode(PROTOCOL_TAG), parameterBytes(), preprocessedRoot]));
  }
  absorb(op: number, payload: Uint8Array): void {
    this.state = keccak256(concat([this.state, u8(op), payload]));
  }
  absorbBatch(batch: number): void {
    this.absorb(OP.BATCH, u8(batch));
  }
  absorbStatement(index: number, s: Statement): void {
    this.absorb(OP.STATEMENT, concat([u8(index), ...statementArray(s).map(u256be)]));
  }
  absorbCap(tree: number, cap: Uint8Array[]): void {
    this.absorb(OP.CAP, concat([u8(tree), ...cap]));
  }
  absorbExtValues(vals: Ext[]): void {
    this.absorb(OP.EXT_VALUES, concat([u16be(vals.length), ...vals.map(extBytes)]));
  }
  absorbFinalPoly(coeffs: Ext[]): void {
    this.absorb(OP.FINAL_POLY, concat(coeffs.map(extBytes)));
  }
  absorbNonce(nonce: bigint): void {
    this.absorb(OP.NONCE, u64be(nonce));
  }
  /** Extension challenge: the two 128-bit halves of the squeezed word, each reduced mod p. */
  squeezeExt(label: number): Ext {
    this.state = keccak256(concat([this.state, u8(OP.SQUEEZE_EXT), u8(label)]));
    return [bytesToBig(this.state.subarray(0, 16)) % P, bytesToBig(this.state.subarray(16, 32)) % P];
  }
  /** Query index in [0, HALF): low 11 bits of the first 8 bytes. */
  squeezeIndex(query: number): number {
    this.state = keccak256(concat([this.state, u8(OP.SQUEEZE_INDEX), u8(query)]));
    return Number(bytesToBig(this.state.subarray(0, 8)) % BigInt(HALF));
  }
  /** Grinding hash for a candidate nonce. Does not change the state. */
  grindHash(nonce: bigint): Uint8Array {
    return keccak256(concat([this.state, u8(OP.GRIND), u64be(nonce)]));
  }
}

export function leadingZeroBits(h: Uint8Array): number {
  let n = 0;
  for (const byte of h) {
    if (byte === 0) {
      n += 8;
      continue;
    }
    return n + Math.clz32(byte) - 24;
  }
  return n;
}

/** z outside the base field: squeezed at most twice. */
function squeezeZ(t: Transcript): Ext | null {
  let z = t.squeezeExt(LABEL.Z);
  if (isBase(z)) z = t.squeezeExt(LABEL.Z);
  return isBase(z) ? null : z;
}

/** 32 distinct query indices; a repeated index is squeezed again (deterministic). */
function squeezeQueries(t: Transcript): number[] | null {
  const out: number[] = [];
  const seen = new Set<number>();
  let tries = 0;
  for (let q = 0; q < NUM_QUERIES; q++) {
    let idx = t.squeezeIndex(q);
    while (seen.has(idx)) {
      if (++tries > 8 * NUM_QUERIES) return null;
      idx = t.squeezeIndex(q);
    }
    seen.add(idx);
    out.push(idx);
  }
  return out;
}

function powers(x: Ext, n: number): Ext[] {
  const out: Ext[] = [];
  let p: Ext = EONE;
  for (let i = 0; i < n; i++) {
    out.push(p);
    p = emul(p, x);
  }
  return out;
}

// ---------------------------------------------------------------- domain and preprocessed data
let XS: bigint[] | null = null;
/** LDE points x_j = 7 omega^j, j < D. x_{j + HALF} = -x_j. */
export function ldePoints(): bigint[] {
  if (XS) return XS;
  const xs = new Array<bigint>(D);
  let x = COSET_SHIFT;
  for (let j = 0; j < D; j++) {
    xs[j] = x;
    x = mul(x, OMEGA_D);
  }
  XS = xs;
  return xs;
}

interface Preprocessed {
  coeffs: bigint[][];
  lde: bigint[][];
  tree: MerkleTree;
}
let PRE_CACHE: Preprocessed | null = null;
export function preprocessed(): Preprocessed {
  if (PRE_CACHE) return PRE_CACHE;
  const rows = preprocessedRows();
  const coeffs: bigint[][] = [];
  const lde: bigint[][] = [];
  for (let c = 0; c < PRE_WIDTH; c++) {
    const k = interpolate(rows.map((r) => r[c]));
    coeffs.push(k);
    lde.push(evaluateCoset(k, BLOWUP, COSET_SHIFT));
  }
  const tree = new MerkleTree(pairLeaves(lde, 1));
  PRE_CACHE = { coeffs, lde, tree };
  return PRE_CACHE;
}

/** Root of the preprocessed tree. Verifier constant, absorbed by the transcript init. */
export function preprocessedRoot(): Uint8Array {
  return preprocessed().tree.root;
}

/** Pair leaves over the LDE: leaf i = [columns at x_i, columns at x_{i + HALF}], each value `width` limbs. */
function pairLeaves(cols: bigint[][], _width: number): bigint[][] {
  const out: bigint[][] = new Array(HALF);
  for (let i = 0; i < HALF; i++) {
    const row: bigint[] = [];
    for (const c of cols) row.push(c[i]);
    for (const c of cols) row.push(c[i + HALF]);
    out[i] = row;
  }
  return out;
}

// ---------------------------------------------------------------- shared algebra
export const EXT_ALG: Alg<Ext> = {
  add: eadd, sub: esub, mul: emul, scale: escale, zero: EZERO, c: (k) => [k % P, 0n],
};

function hornerBase(coeffs: bigint[], z: Ext): Ext {
  let acc: Ext = EZERO;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    acc = emul(acc, z);
    acc = [add(acc[0], coeffs[i]), acc[1]];
  }
  return acc;
}
/** Polynomial with extension coefficients given as two base coordinate vectors. */
function hornerExt(c0: bigint[], c1: bigint[], z: Ext): Ext {
  const a = hornerBase(c0, z);
  const b = hornerBase(c1, z);
  return eadd(a, emul([0n, 1n], b));
}
function evalExtPoly(coeffs: Ext[], x: Ext): Ext {
  let acc: Ext = EZERO;
  for (let i = coeffs.length - 1; i >= 0; i--) acc = eadd(emul(acc, x), coeffs[i]);
  return acc;
}

interface Ood {
  traceZ: Ext[]; // WIDTH * batch
  traceGZ: Ext[];
  preZ: Ext[]; // PRE_WIDTH
  quotZ: Ext[]; // CHUNKS
}
function splitOod(vals: Ext[], batch: number): Ood {
  const w = WIDTH * batch;
  return {
    traceZ: vals.slice(0, w),
    traceGZ: vals.slice(w, 2 * w),
    preZ: vals.slice(2 * w, 2 * w + PRE_WIDTH),
    quotZ: vals.slice(2 * w + PRE_WIDTH, 2 * w + PRE_WIDTH + CHUNKS),
  };
}

/** AIR check at z: sum alpha^i C_i(z) / Z_i(z) == H_0(z) + z^N H_1(z) + z^{2N} H_2(z). */
function aliHolds(z: Ext, ood: Ood, pubs: PublicLimbs[], alphaPows: Ext[]): boolean {
  const zN = epow(z, BigInt(N));
  const invZh = einv(esub(zN, EONE));
  const invB = BOUNDARY_ROWS.map((row) => einv(esub(z, [pow(G, BigInt(row)), 0n])));
  let accT: Ext = EZERO;
  const accB: Ext[] = BOUNDARY_ROWS.map(() => EZERO);
  for (let b = 0; b < pubs.length; b++) {
    const cur = ood.traceZ.slice(b * WIDTH, (b + 1) * WIDTH);
    const nxt = ood.traceGZ.slice(b * WIDTH, (b + 1) * WIDTH);
    const nums = constraintNumerators(EXT_ALG, cur, nxt, ood.preZ, pubs[b]);
    const o = b * NUM_CONSTRAINTS;
    for (let i = 0; i < NUM_TRANSITION; i++) accT = eadd(accT, emul(alphaPows[o + i], nums[i]));
    for (let r = 0; r < BOUNDARY_ROWS.length; r++) {
      for (let c = 0; c < 4; c++) {
        const i = NUM_TRANSITION + 4 * r + c;
        accB[r] = eadd(accB[r], emul(alphaPows[o + i], nums[i]));
      }
    }
  }
  let lhs = emul(accT, invZh);
  for (let r = 0; r < BOUNDARY_ROWS.length; r++) lhs = eadd(lhs, emul(accB[r], invB[r]));
  const rhs = eadd(eadd(ood.quotZ[0], emul(zN, ood.quotZ[1])), emul(emul(zN, zN), ood.quotZ[2]));
  return eeq(lhs, rhs);
}

/**
 * DEEP quotient helper. gamma powers index the columns in out-of-domain order:
 * trace at z (WIDTH * batch), trace at g z (WIDTH * batch), preprocessed (PRE_WIDTH), chunks (CHUNKS).
 */
interface Deep {
  gp: Ext[];
  sumZ: Ext; // sum of gamma^k v_k over the z group
  sumGZ: Ext; // over the g z group
  z: Ext;
  gz: Ext;
  w: number; // WIDTH * batch
}
function deepSetup(gamma: Ext, oodVals: Ext[], batch: number, z: Ext): Deep {
  const w = WIDTH * batch;
  const gp = powers(gamma, oodCount(batch));
  let sumZ: Ext = EZERO;
  let sumGZ: Ext = EZERO;
  for (let k = 0; k < gp.length; k++) {
    const t = emul(gp[k], oodVals[k]);
    if (k >= w && k < 2 * w) sumGZ = eadd(sumGZ, t);
    else sumZ = eadd(sumZ, t);
  }
  return { gp, sumZ, sumGZ, z, gz: escale(z, G), w };
}
/** Q(x) given column values at x, 1 / (x - z) and 1 / (x - g z). */
function deepAt(d: Deep, trace: bigint[], pre: bigint[], quot: Ext[], invXZ: Ext, invXGZ: Ext): Ext {
  let aZ: Ext = EZERO;
  let aGZ: Ext = EZERO;
  for (let c = 0; c < d.w; c++) {
    aZ = eadd(aZ, escale(d.gp[c], trace[c]));
    aGZ = eadd(aGZ, escale(d.gp[d.w + c], trace[c]));
  }
  for (let c = 0; c < PRE_WIDTH; c++) aZ = eadd(aZ, escale(d.gp[2 * d.w + c], pre[c]));
  for (let k = 0; k < CHUNKS; k++) aZ = eadd(aZ, emul(d.gp[2 * d.w + PRE_WIDTH + k], quot[k]));
  return eadd(emul(esub(aZ, d.sumZ), invXZ), emul(esub(aGZ, d.sumGZ), invXGZ));
}

/** One arity-2 fold: (a + b) / 2 + beta (a - b) / (2 x) for the pair (x, -x). */
function foldPair(a: Ext, b: Ext, beta: Ext, inv2x: bigint): Ext {
  const even = escale(eadd(a, b), INV2);
  const odd = escale(esub(a, b), inv2x);
  return eadd(even, emul(beta, odd));
}
const INV2 = inv(2n);

// ---------------------------------------------------------------- proof structure
export interface FriOpening {
  vals: bigint[]; // [a.c0, a.c1, b.c0, b.c1]
  path: Uint8Array[];
}
export interface QueryOpening {
  trace: bigint[]; // 2 * WIDTH * batch
  tracePath: Uint8Array[];
  pre: bigint[]; // 2 * PRE_WIDTH
  prePath: Uint8Array[];
  quot: bigint[]; // 2 * CHUNKS * 2
  quotPath: Uint8Array[];
  fri: FriOpening[]; // FRI_LAYERS
}
export interface Proof {
  batch: number;
  traceCap: Uint8Array[];
  quotCap: Uint8Array[];
  friCaps: Uint8Array[][];
  ood: Ext[];
  finalPoly: Ext[];
  nonce: bigint;
  queries: QueryOpening[];
}

/** Test-only prover hooks used by the negative tests. Never set them when producing real proofs. */
export interface ProverTestOptions {
  /** Mutates the committed trace LDE columns; composition and out-of-domain values stay honest. */
  tamperTraceLde?: (lde: bigint[][]) => void;
  /** Emit a proof even when an internal consistency check fails (truncates the final polynomial). */
  allowInvalid?: boolean;
  /** Use a grinding nonce with at least this many but fewer than GRINDING_BITS leading zero bits. */
  weakGrindingBits?: number;
}

export interface ProveStats {
  traceMs: number;
  grindMs: number;
  totalMs: number;
  grindTries: number;
}
export let lastProveStats: ProveStats | null = null;

// ---------------------------------------------------------------- prover
export function proveBatch(statements: Statement[], witnesses: Witness[], opts: ProverTestOptions = {}): Proof {
  const t0 = performance.now();
  const batch = statements.length;
  if (batch < 1 || batch > MAX_BATCH) throw new Error("batch size must be 1.." + MAX_BATCH);
  if (witnesses.length !== batch) throw new Error("witness count mismatch");
  const pubs = statements.map((s) => {
    const p = publicLimbs(s);
    if (!p) throw new Error("statement is not a valid v2 statement");
    return p;
  });
  const pre = preprocessed();
  const xs = ldePoints();

  // 1. trace LDE and commitment
  const traces = statements.map((s, i) => buildTrace(s, witnesses[i]));
  const colCoeffs: bigint[][] = [];
  const colLde: bigint[][] = [];
  for (let b = 0; b < batch; b++) {
    for (let c = 0; c < WIDTH; c++) {
      const k = interpolate(traces[b].map((r) => r[c]));
      colCoeffs.push(k);
      colLde.push(evaluateCoset(k, BLOWUP, COSET_SHIFT));
    }
  }
  // committed copy; differs from colLde only under the test-only tamper hook, in which case the composition
  // and the out-of-domain values still come from the honest polynomials (the strongest cheating strategy)
  let commitLde = colLde;
  if (opts.tamperTraceLde) {
    commitLde = colLde.map((c) => c.slice());
    opts.tamperTraceLde(commitLde);
  }
  const traceTree = new MerkleTree(pairLeaves(commitLde, 1));
  const traceMs = performance.now() - t0;

  const t = new Transcript(pre.tree.root);
  t.absorbBatch(batch);
  statements.forEach((s, i) => t.absorbStatement(i, s));
  t.absorbCap(TREE.TRACE, traceTree.cap);

  // 2. composition polynomial
  const alphaPows = powers(t.squeezeExt(LABEL.ALPHA), NUM_CONSTRAINTS * batch);
  const shiftN = pow(COSET_SHIFT, BigInt(N));
  const wN = pow(OMEGA_D, BigInt(N)); // order BLOWUP
  const zhInvBy = batchInv(Array.from({ length: BLOWUP }, (_, k) => sub(mul(shiftN, pow(wN, BigInt(k))), 1n)));
  const bndInv = BOUNDARY_ROWS.map((row) => batchInv(xs.map((x) => sub(x, pow(G, BigInt(row))))));
  const comp0 = new Array<bigint>(D);
  const comp1 = new Array<bigint>(D);
  const cur = new Array<bigint>(WIDTH);
  const nxt = new Array<bigint>(WIDTH);
  const preAt = new Array<bigint>(PRE_WIDTH);
  for (let j = 0; j < D; j++) {
    const nj = (j + BLOWUP) % D;
    for (let c = 0; c < PRE_WIDTH; c++) preAt[c] = pre.lde[c][j];
    let accT: Ext = EZERO;
    const accB: Ext[] = BOUNDARY_ROWS.map(() => EZERO);
    for (let b = 0; b < batch; b++) {
      for (let c = 0; c < WIDTH; c++) {
        cur[c] = colLde[b * WIDTH + c][j];
        nxt[c] = colLde[b * WIDTH + c][nj];
      }
      const nums = constraintNumerators(BASE_ALG, cur, nxt, preAt, pubs[b]);
      const o = b * NUM_CONSTRAINTS;
      for (let i = 0; i < NUM_TRANSITION; i++) if (nums[i] !== 0n) accT = eadd(accT, escale(alphaPows[o + i], nums[i]));
      for (let r = 0; r < BOUNDARY_ROWS.length; r++) {
        for (let c = 0; c < 4; c++) {
          const i = NUM_TRANSITION + 4 * r + c;
          if (nums[i] !== 0n) accB[r] = eadd(accB[r], escale(alphaPows[o + i], nums[i]));
        }
      }
    }
    let h = escale(accT, zhInvBy[j % BLOWUP]);
    for (let r = 0; r < BOUNDARY_ROWS.length; r++) h = eadd(h, escale(accB[r], bndInv[r][j]));
    comp0[j] = h[0];
    comp1[j] = h[1];
  }
  const hc0 = cosetInterpolate(comp0, COSET_SHIFT);
  const hc1 = cosetInterpolate(comp1, COSET_SHIFT);
  for (let i = CHUNKS * N; i < D; i++) {
    if ((hc0[i] !== 0n || hc1[i] !== 0n) && !opts.allowInvalid) throw new Error("composition degree too high");
  }
  const chunkC0: bigint[][] = [];
  const chunkC1: bigint[][] = [];
  const quotLde: bigint[][] = []; // [H0.c0, H0.c1, H1.c0, H1.c1, H2.c0, H2.c1]
  for (let k = 0; k < CHUNKS; k++) {
    chunkC0.push(hc0.slice(k * N, (k + 1) * N));
    chunkC1.push(hc1.slice(k * N, (k + 1) * N));
    quotLde.push(evaluateCoset(chunkC0[k], BLOWUP, COSET_SHIFT));
    quotLde.push(evaluateCoset(chunkC1[k], BLOWUP, COSET_SHIFT));
  }
  const quotTree = new MerkleTree(pairLeaves(quotLde, 2));
  t.absorbCap(TREE.QUOTIENT, quotTree.cap);

  // 3. out-of-domain values from the committed (honest) polynomials
  const z = squeezeZ(t);
  if (!z) throw new Error("z in base field twice");
  const gz = escale(z, G);
  const ood: Ext[] = [
    ...colCoeffs.map((k) => hornerBase(k, z)),
    ...colCoeffs.map((k) => hornerBase(k, gz)),
    ...pre.coeffs.map((k) => hornerBase(k, z)),
    ...chunkC0.map((k, i) => hornerExt(k, chunkC1[i], z)),
  ];
  t.absorbExtValues(ood);
  if (!aliHolds(z, splitOod(ood, batch), pubs, alphaPows) && !opts.allowInvalid) throw new Error("AIR check at z failed");

  // 4. DEEP quotient over the LDE domain
  const deep = deepSetup(t.squeezeExt(LABEL.GAMMA), ood, batch, z);
  const invXZ = batchEInv(xs.map((x) => esub([x, 0n], z)));
  const invXGZ = batchEInv(xs.map((x) => esub([x, 0n], gz)));
  let layer: Ext[] = new Array(D);
  const traceAt = new Array<bigint>(WIDTH * batch);
  const quotAt: Ext[] = new Array(CHUNKS);
  for (let j = 0; j < D; j++) {
    for (let c = 0; c < WIDTH * batch; c++) traceAt[c] = commitLde[c][j];
    for (let c = 0; c < PRE_WIDTH; c++) preAt[c] = pre.lde[c][j];
    for (let k = 0; k < CHUNKS; k++) quotAt[k] = [quotLde[2 * k][j], quotLde[2 * k + 1][j]];
    layer[j] = deepAt(deep, traceAt, preAt, quotAt, invXZ[j], invXGZ[j]);
  }

  // 5. FRI commit phase
  const layers: Ext[][] = [layer];
  const friTrees: MerkleTree[] = [];
  const friCaps: Uint8Array[][] = [];
  let size = D;
  let shift = COSET_SHIFT;
  for (let f = 0; f < FRI_FOLDS; f++) {
    const beta = t.squeezeExt(LABEL.BETA + f);
    const half = size >> 1;
    const w = rootOfUnity(size);
    const inv2x = batchInv(Array.from({ length: half }, (_, i) => mul(2n, mul(shift, pow(w, BigInt(i))))));
    const next: Ext[] = new Array(half);
    for (let i = 0; i < half; i++) next[i] = foldPair(layer[i], layer[i + half], beta, inv2x[i]);
    layer = next;
    layers.push(layer);
    size = half;
    shift = mul(shift, shift);
    if (f < FRI_FOLDS - 1) {
      const h = size >> 1;
      const leaves = Array.from({ length: h }, (_, i) => [layer[i][0], layer[i][1], layer[i + h][0], layer[i + h][1]]);
      const tree = new MerkleTree(leaves);
      friTrees.push(tree);
      friCaps.push(tree.cap);
      t.absorbCap(TREE.FRI + f, tree.cap);
    }
  }
  const f0 = cosetInterpolate(layer.map((v) => v[0]), shift);
  const f1 = cosetInterpolate(layer.map((v) => v[1]), shift);
  for (let i = FINAL_DEGREE; i < size; i++) {
    if ((f0[i] !== 0n || f1[i] !== 0n) && !opts.allowInvalid) throw new Error("final layer degree too high");
  }
  const finalPoly: Ext[] = Array.from({ length: FINAL_DEGREE }, (_, i) => [f0[i], f1[i]] as Ext);
  t.absorbFinalPoly(finalPoly);

  // 6. grinding
  const tg = performance.now();
  // same bytes as Transcript.grindHash, with one reused buffer: state || OP.GRIND || u64be(nonce)
  const buf = new Uint8Array(41);
  buf.set(t.state, 0);
  buf[32] = OP.GRIND;
  let n = 0;
  let tries = 0;
  for (;; n++) {
    tries++;
    let v = n;
    for (let k = 40; k >= 33; k--) {
      buf[k] = v % 256;
      v = Math.floor(v / 256);
    }
    const lz = leadingZeroBits(keccak256(buf));
    if (opts.weakGrindingBits !== undefined ? lz >= opts.weakGrindingBits && lz < GRINDING_BITS : lz >= GRINDING_BITS) break;
  }
  const nonce = BigInt(n);
  if (leadingZeroBits(t.grindHash(nonce)) !== leadingZeroBits(keccak256(buf))) throw new Error("grinding encoding");
  const grindMs = performance.now() - tg;
  t.absorbNonce(nonce);

  // 7. queries
  const indices = squeezeQueries(t);
  if (!indices) throw new Error("query sampling failed");
  const queries: QueryOpening[] = indices.map((i) => {
    const fri: FriOpening[] = [];
    let pos = i; // position in layer 1 (size HALF)
    for (let f = 0; f < FRI_LAYERS; f++) {
      const lsize = D >> (f + 1);
      const h = lsize >> 1;
      const leaf = pos % h;
      const l = layers[f + 1];
      fri.push({ vals: [l[leaf][0], l[leaf][1], l[leaf + h][0], l[leaf + h][1]], path: friTrees[f].path(leaf) });
      pos = leaf;
    }
    return {
      trace: [...commitLde.map((c) => c[i]), ...commitLde.map((c) => c[i + HALF])],
      tracePath: traceTree.path(i),
      pre: [...pre.lde.map((c) => c[i]), ...pre.lde.map((c) => c[i + HALF])],
      prePath: pre.tree.path(i),
      quot: [...quotLde.map((c) => c[i]), ...quotLde.map((c) => c[i + HALF])],
      quotPath: quotTree.path(i),
      fri,
    };
  });
  lastProveStats = { traceMs, grindMs, totalMs: performance.now() - t0, grindTries: tries };
  return { batch, traceCap: traceTree.cap, quotCap: quotTree.cap, friCaps, ood, finalPoly, nonce, queries };
}

export function prove(statement: Statement, witness: Witness, opts: ProverTestOptions = {}): Proof {
  return proveBatch([statement], [witness], opts);
}

// ---------------------------------------------------------------- encoding
/** FRI layer f (0-based, committed after fold f) has D >> (f + 1) points and that many / 2 pair leaves. */
function friDepth(f: number): number {
  return LOG_HALF - 1 - f;
}

/** Exact encoded size for a batch; the verifier checks it before parsing anything else. */
export function proofLength(batch: number): number {
  let header = 4 + 1 + 1;
  header += 32 * CAP_SIZE * (2 + FRI_LAYERS);
  header += 16 * oodCount(batch);
  header += 16 * FINAL_DEGREE;
  header += 8;
  const path = (depth: number) => 32 * (depth - CAP_HEIGHT);
  let perQuery = 8 * 2 * WIDTH * batch + path(LOG_HALF);
  perQuery += 8 * 2 * PRE_WIDTH + path(LOG_HALF);
  perQuery += 8 * 2 * CHUNKS * 2 + path(LOG_HALF);
  for (let f = 0; f < FRI_LAYERS; f++) perQuery += 8 * 4 + path(friDepth(f));
  return header + NUM_QUERIES * perQuery;
}

export function encodeProof(p: Proof): Uint8Array {
  const parts: Uint8Array[] = [MAGIC_V2, u8(PARAM_ID), u8(p.batch)];
  const fe = (vals: bigint[]) => vals.forEach((v) => parts.push(u64be(v)));
  parts.push(...p.traceCap, ...p.quotCap);
  for (const c of p.friCaps) parts.push(...c);
  p.ood.forEach((e) => parts.push(extBytes(e)));
  p.finalPoly.forEach((e) => parts.push(extBytes(e)));
  parts.push(u64be(p.nonce));
  for (const q of p.queries) {
    fe(q.trace); parts.push(...q.tracePath);
    fe(q.pre); parts.push(...q.prePath);
    fe(q.quot); parts.push(...q.quotPath);
    for (const fr of q.fri) {
      fe(fr.vals); parts.push(...fr.path);
    }
  }
  return concat(parts);
}

class Reader {
  o = 0;
  constructor(public b: Uint8Array) {}
  f(): bigint {
    const v = bytesToBig(this.b.subarray(this.o, this.o + 8));
    this.o += 8;
    if (v >= P) throw new Error("non-canonical field element");
    return v;
  }
  fs(n: number): bigint[] {
    return Array.from({ length: n }, () => this.f());
  }
  e(): Ext {
    return [this.f(), this.f()];
  }
  b32(): Uint8Array {
    const v = this.b.slice(this.o, this.o + 32);
    this.o += 32;
    return v;
  }
  nodes(n: number): Uint8Array[] {
    return Array.from({ length: n }, () => this.b32());
  }
}

function startsWith(b: Uint8Array, m: Uint8Array): boolean {
  return b.length >= m.length && m.every((x, i) => b[i] === x);
}

/** Header checks and exact length check. Returns the batch size or a rejection reason. */
function checkHeader(b: Uint8Array): number | string {
  if (startsWith(b, MAGIC_V1)) return "v1 proof format is not supported";
  if (!startsWith(b, MAGIC_V2)) return "bad magic";
  if (b.length < 6) return "length";
  if (b[4] !== PARAM_ID) return "unknown parameter set";
  const batch = b[5];
  if (batch < 1 || batch > MAX_BATCH) return "bad batch";
  if (b.length !== proofLength(batch)) return "length";
  return batch;
}

export function decodeProof(b: Uint8Array): Proof {
  const h = checkHeader(b);
  if (typeof h === "string") throw new Error(h);
  const batch = h;
  const r = new Reader(b);
  r.o = 6;
  const traceCap = r.nodes(CAP_SIZE);
  const quotCap = r.nodes(CAP_SIZE);
  const friCaps = Array.from({ length: FRI_LAYERS }, () => r.nodes(CAP_SIZE));
  const ood = Array.from({ length: oodCount(batch) }, () => r.e());
  const finalPoly = Array.from({ length: FINAL_DEGREE }, () => r.e());
  const nonce = bytesToBig(b.subarray(r.o, r.o + 8));
  r.o += 8;
  const pathLen = LOG_HALF - CAP_HEIGHT;
  const queries: QueryOpening[] = [];
  for (let q = 0; q < NUM_QUERIES; q++) {
    const trace = r.fs(2 * WIDTH * batch);
    const tracePath = r.nodes(pathLen);
    const pre = r.fs(2 * PRE_WIDTH);
    const prePath = r.nodes(pathLen);
    const quot = r.fs(2 * CHUNKS * 2);
    const quotPath = r.nodes(pathLen);
    const fri: FriOpening[] = [];
    for (let f = 0; f < FRI_LAYERS; f++) fri.push({ vals: r.fs(4), path: r.nodes(friDepth(f) - CAP_HEIGHT) });
    queries.push({ trace, tracePath, pre, prePath, quot, quotPath, fri });
  }
  if (r.o !== b.length) throw new Error("length");
  return { batch, traceCap, quotCap, friCaps, ood, finalPoly, nonce, queries };
}

// ---------------------------------------------------------------- verifier
export interface VerifyResult {
  ok: boolean;
  reason: string;
}
const reject = (reason: string): VerifyResult => ({ ok: false, reason });

/** Verifies encoded proof bytes; never throws. */
export function verifyDetailed(proof: Uint8Array, statements: Statement[]): VerifyResult {
  try {
    const h = checkHeader(proof);
    if (typeof h === "string") return reject(h);
    if (h !== statements.length) return reject("batch size mismatch");
    let p: Proof;
    try {
      p = decodeProof(proof);
    } catch (e) {
      return reject(String((e as Error).message));
    }
    return verifyBatchDetailed(p, statements);
  } catch (e) {
    return reject("error: " + String((e as Error).message));
  }
}

export function verifyProofBytes(proof: Uint8Array, statements: Statement[]): boolean {
  return verifyDetailed(proof, statements).ok;
}

export function verifyBatchDetailed(p: Proof, statements: Statement[]): VerifyResult {
  const batch = p.batch;
  if (batch < 1 || batch > MAX_BATCH || batch !== statements.length) return reject("batch size mismatch");
  const pubs: PublicLimbs[] = [];
  for (const s of statements) {
    const pl = publicLimbs(s);
    if (!pl) return reject("statement");
    pubs.push(pl);
  }
  const pre = preprocessed();
  const t = new Transcript(pre.tree.root);
  t.absorbBatch(batch);
  statements.forEach((s, i) => t.absorbStatement(i, s));
  t.absorbCap(TREE.TRACE, p.traceCap);
  const alphaPows = powers(t.squeezeExt(LABEL.ALPHA), NUM_CONSTRAINTS * batch);
  t.absorbCap(TREE.QUOTIENT, p.quotCap);
  const z = squeezeZ(t);
  if (!z) return reject("z");
  if (p.ood.length !== oodCount(batch)) return reject("length");
  t.absorbExtValues(p.ood);
  if (!aliHolds(z, splitOod(p.ood, batch), pubs, alphaPows)) return reject("ali");
  const deep = deepSetup(t.squeezeExt(LABEL.GAMMA), p.ood, batch, z);
  const betas: Ext[] = [];
  for (let f = 0; f < FRI_FOLDS; f++) {
    betas.push(t.squeezeExt(LABEL.BETA + f));
    if (f < FRI_LAYERS) t.absorbCap(TREE.FRI + f, p.friCaps[f]);
  }
  t.absorbFinalPoly(p.finalPoly);
  if (leadingZeroBits(t.grindHash(p.nonce)) < GRINDING_BITS) return reject("grinding");
  t.absorbNonce(p.nonce);
  const indices = squeezeQueries(t);
  if (!indices) return reject("queries");

  const xs = ldePoints();
  const tw = 2 * WIDTH * batch;
  for (let q = 0; q < NUM_QUERIES; q++) {
    const o = p.queries[q];
    const i = indices[q];
    if (o.trace.length !== tw || o.pre.length !== 2 * PRE_WIDTH || o.quot.length !== 4 * CHUNKS) return reject("length");
    if (!verifyCapPath(p.traceCap, i, hashLeaf(o.trace), o.tracePath, LOG_HALF)) return reject("merkle trace");
    if (!verifyCapPath(pre.tree.cap, i, hashLeaf(o.pre), o.prePath, LOG_HALF)) return reject("merkle preprocessed");
    if (!verifyCapPath(p.quotCap, i, hashLeaf(o.quot), o.quotPath, LOG_HALF)) return reject("merkle quotient");

    // DEEP quotient at x_i and -x_i
    const x = xs[i];
    const q2: Ext[] = [0, 1].map((side) => {
      const px = side === 0 ? x : sub(0n, x);
      const tr = o.trace.slice(side * WIDTH * batch, (side + 1) * WIDTH * batch);
      const pr = o.pre.slice(side * PRE_WIDTH, (side + 1) * PRE_WIDTH);
      const qv = o.quot.slice(side * 2 * CHUNKS, (side + 1) * 2 * CHUNKS);
      const quot: Ext[] = [0, 1, 2].map((k) => [qv[2 * k], qv[2 * k + 1]] as Ext);
      return deepAt(deep, tr, pr, quot, einv(esub([px, 0n], z)), einv(esub([px, 0n], deep.gz)));
    });
    let value = foldPair(q2[0], q2[1], betas[0], inv(mul(2n, x)));

    // FRI query phase
    let pos = i;
    let shift = mul(COSET_SHIFT, COSET_SHIFT);
    for (let f = 0; f < FRI_LAYERS; f++) {
      const lsize = D >> (f + 1);
      const h = lsize >> 1;
      const leaf = pos % h;
      const fr = o.fri[f];
      if (fr.vals.length !== 4) return reject("length");
      if (!verifyCapPath(p.friCaps[f], leaf, hashLeaf(fr.vals), fr.path, friDepth(f))) return reject("merkle fri " + (f + 1));
      const a: Ext = [fr.vals[0], fr.vals[1]];
      const b: Ext = [fr.vals[2], fr.vals[3]];
      if (!eeq(value, pos < h ? a : b)) return reject("fri fold " + (f + 1));
      const xf = mul(shift, pow(rootOfUnity(lsize), BigInt(leaf)));
      value = foldPair(a, b, betas[f + 1], inv(mul(2n, xf)));
      pos = leaf;
      shift = mul(shift, shift);
    }
    const finalSize = D >> FRI_FOLDS;
    if (pos >= finalSize) return reject("fri final");
    const xFinal = mul(shift, pow(rootOfUnity(finalSize), BigInt(pos)));
    if (!eeq(value, evalExtPoly(p.finalPoly, [xFinal, 0n]))) return reject("fri final");
  }
  return { ok: true, reason: "ok" };
}

