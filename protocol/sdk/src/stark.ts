// FRI/STARK prover and verifier: Keccak-256 Merkle commitments, Fiat-Shamir transcript binding the
// 5-field public statement, FRI folding down to a constant, query decommitments. Supports batches.
import {
  P, add, sub, mul, inv, pow, div, keccak256, u64be, u256be, concat, bytesToBig, rootOfUnity,
} from "./field.ts";
import { interpolate, evaluateCoset, evalPoly } from "./ntt.ts";
import {
  TRACE_LEN as N, BLOWUP, LDE_LEN as D, COSET_SHIFT, NUM_QUERIES, WIDTH, MAX_BATCH,
  COL, selectors, buildTrace, statementArray, type Statement, type Witness,
} from "./air.ts";

export const PROTOCOL_TAG = "stark-innocence-verifier.fri.v1";
export const PRE_COLS = 13;
export const FRI_FOLDS = 9; // 2048 -> 4, degree bound 512 -> 1
export const FINAL_LEN = D >> FRI_FOLDS; // 8
const LOG_D = 11;

// ---------------------------------------------------------------- Merkle
const LEAF = Uint8Array.of(0x00);
const NODE = Uint8Array.of(0x01);
const PRE_DOMAIN = keccak256(new TextEncoder().encode("stark-innocence-verifier.preprocessed.v1"));

export function hashLeaf(vals: bigint[]): Uint8Array {
  return keccak256(concat([LEAF, ...vals.map(u64be)]));
}
export function hashNode(l: Uint8Array, r: Uint8Array): Uint8Array {
  return keccak256(concat([NODE, l, r]));
}
export class MerkleTree {
  readonly leaves: number;
  readonly nodes: Uint8Array[]; // heap: index 1 root, leaves at [leaves, 2*leaves)
  constructor(rows: bigint[][]) {
    const n = rows.length;
    this.leaves = n;
    this.nodes = new Array(2 * n);
    for (let i = 0; i < n; i++) this.nodes[n + i] = hashLeaf(rows[i]);
    for (let i = n - 1; i >= 1; i--) this.nodes[i] = hashNode(this.nodes[2 * i], this.nodes[2 * i + 1]);
  }
  get root(): Uint8Array {
    return this.nodes[1];
  }
  path(index: number): Uint8Array[] {
    const out: Uint8Array[] = [];
    let i = this.leaves + index;
    while (i > 1) {
      out.push(this.nodes[i ^ 1]);
      i >>= 1;
    }
    return out;
  }
}
export function verifyPath(root: Uint8Array, index: number, leaf: Uint8Array, path: Uint8Array[]): boolean {
  let node = leaf;
  let i = index;
  for (const sib of path) {
    node = (i & 1) === 0 ? hashNode(node, sib) : hashNode(sib, node);
    i >>= 1;
  }
  return i === 0 && Buffer.from(node).equals(Buffer.from(root));
}

// ---------------------------------------------------------------- transcript
export class Transcript {
  state: Uint8Array;
  constructor() {
    this.state = keccak256(new TextEncoder().encode(PROTOCOL_TAG));
  }
  absorb(data: Uint8Array): void {
    this.state = keccak256(concat([this.state, data]));
  }
  absorbField(x: bigint): void {
    this.absorb(u64be(x));
  }
  absorbStatement(batchIndex: number, s: Statement): void {
    this.absorb(Uint8Array.of(batchIndex));
    for (const v of statementArray(s)) this.absorb(u256be(v));
  }
  /** Squeeze a field element; updates state. */
  challenge(): bigint {
    this.state = keccak256(concat([this.state, Uint8Array.of(0x01)]));
    return bytesToBig(this.state) % P;
  }
  index(modulus: number): number {
    this.state = keccak256(concat([this.state, Uint8Array.of(0x02)]));
    return Number(bytesToBig(this.state.subarray(0, 8)) % BigInt(modulus));
  }
}

// ---------------------------------------------------------------- preprocessed
let PRE_CACHE: { lde: bigint[][]; tree: MerkleTree } | null = null;
export function preprocessed(): { lde: bigint[][]; tree: MerkleTree } {
  if (PRE_CACHE) return PRE_CACHE;
  const s = selectors();
  const cols = [s.full, s.partial, s.cst, s.bitc, s.l01, s.l12, s.l2s, s.lss, s.lsa, s.laa, s.boolean, s.rc0, s.rc1, s.rc2].slice(0, PRE_COLS);
  // order: full, partial, cst, bitc, l01, l12, l2s, lss, lsa, laa, boolean, rc0, rc1  -- rc2 appended below
  const all = [s.full, s.partial, s.cst, s.bitc, s.l01, s.l12, s.l2s, s.lss, s.lsa, s.laa, s.boolean, s.rc0, s.rc1, s.rc2];
  void cols;
  const ldeCols = all.map((c) => evaluateCoset(interpolate(c), BLOWUP, COSET_SHIFT));
  const rows = Array.from({ length: D }, (_, i) => ldeCols.map((c) => c[i]));
  // domain separate preprocessed leaves
  const tree = new MerkleTree(rows.map((r) => r));
  PRE_CACHE = { lde: rows, tree };
  return PRE_CACHE;
}
void PRE_DOMAIN;

export const PRE = {
  FULL: 0, PARTIAL: 1, CST: 2, BITC: 3, L01: 4, L12: 5, L2S: 6, LSS: 7, LSA: 8, LAA: 9, BOOL: 10, RC0: 11, RC1: 12, RC2: 13,
} as const;
export const PRE_WIDTH = 14;

// ---------------------------------------------------------------- constraints
export const NUM_CONSTRAINTS = 54;

/**
 * Evaluates all constraint quotients at a coset point and returns their random linear combination.
 * cur/nxt: trace columns of one statement at x and omega*x. pre: preprocessed columns at x.
 */
export function compositionAt(
  cur: bigint[], nxt: bigint[], pre: bigint[], stmt: Statement, x: bigint, alphas: bigint[], alphaOffset: number,
): bigint {
  const terms: bigint[] = [];
  const zh = sub(pow(x, BigInt(N)), 1n);
  const zhInv = inv(zh);
  const omega = rootOfUnity(N);
  const trans = (v: bigint) => mul(v, zhInv);
  const point = (v: bigint, row: number) => mul(v, inv(sub(x, pow(omega, BigInt(row)))));

  const full = pre[PRE.FULL], partial = pre[PRE.PARTIAL];
  const sboxSel = [add(full, partial), full, full];
  for (let j = 0; j < 3; j++) {
    const a = add(cur[j], pre[PRE.RC0 + j]);
    const p2 = cur[COL.P2_0 + 4 * j], p4 = cur[COL.P4_0 + 4 * j], p6 = cur[COL.P6_0 + 4 * j], p7 = cur[COL.P7_0 + 4 * j];
    const sel = sboxSel[j];
    terms.push(trans(mul(sel, sub(p2, mul(a, a)))));
    terms.push(trans(mul(sel, sub(p4, mul(p2, p2)))));
    terms.push(trans(mul(sel, sub(p6, mul(p4, p2)))));
    terms.push(trans(mul(sel, sub(p7, mul(p6, a)))));
  }
  const MDS = MDS_REF;
  for (let k = 0; k < 3; k++) {
    const eFull = add(add(mul(MDS[k][0], cur[COL.P7_0]), mul(MDS[k][1], cur[COL.P7_1])), mul(MDS[k][2], cur[COL.P7_2]));
    terms.push(trans(mul(full, sub(nxt[k], eFull))));
    const ePart = add(add(mul(MDS[k][0], cur[COL.P7_0]), mul(MDS[k][1], add(cur[1], pre[PRE.RC1]))), mul(MDS[k][2], add(cur[2], pre[PRE.RC2])));
    terms.push(trans(mul(partial, sub(nxt[k], ePart))));
  }
  for (const c of [COL.NUL, COL.VAL, COL.COM, COL.CTX]) terms.push(trans(mul(pre[PRE.CST], sub(nxt[c], cur[c]))));
  terms.push(trans(mul(pre[PRE.BITC], sub(nxt[COL.BIT], cur[COL.BIT]))));
  terms.push(trans(mul(pre[PRE.BITC], sub(nxt[COL.SIB], cur[COL.SIB]))));
  terms.push(trans(mul(pre[PRE.BOOL], mul(cur[COL.BIT], sub(cur[COL.BIT], 1n)))));
  // links
  terms.push(trans(mul(pre[PRE.L01], nxt[0])));
  terms.push(trans(mul(pre[PRE.L01], sub(nxt[1], cur[1]))));
  terms.push(trans(mul(pre[PRE.L01], sub(nxt[2], cur[COL.VAL]))));
  terms.push(trans(mul(pre[PRE.L12], nxt[0])));
  terms.push(trans(mul(pre[PRE.L12], sub(nxt[1], cur[COL.NUL]))));
  terms.push(trans(mul(pre[PRE.L12], nxt[2])));
  const mux = (sel: bigint, src: bigint) => {
    const b = nxt[COL.BIT], sb = nxt[COL.SIB];
    terms.push(trans(mul(sel, nxt[0])));
    terms.push(trans(mul(sel, sub(nxt[1], add(mul(b, sb), mul(sub(1n, b), src))))));
    terms.push(trans(mul(sel, sub(nxt[2], add(mul(b, src), mul(sub(1n, b), sb))))));
  };
  mux(pre[PRE.L2S], cur[COL.COM]);
  mux(pre[PRE.LSA], cur[COL.COM]);
  mux(pre[PRE.LSS], cur[1]);
  mux(pre[PRE.LAA], cur[1]);
  // boundaries
  terms.push(point(cur[0], 0));
  terms.push(point(sub(cur[1], cur[COL.NUL]), 0));
  terms.push(point(sub(cur[COL.VAL], stmt.withdrawnValue % P), 0));
  terms.push(point(sub(cur[COL.CTX], stmt.contextHash % P), 0));
  terms.push(point(sub(cur[COL.COM], cur[1]), 33));
  terms.push(point(cur[0], 34));
  terms.push(point(sub(cur[1], cur[COL.NUL]), 34));
  terms.push(point(cur[2], 34));
  terms.push(point(sub(cur[1], stmt.nullifierHash % P), 50));
  terms.push(point(sub(cur[1], stmt.stateRoot % P), 118));
  terms.push(point(sub(cur[1], stmt.aspRoot % P), 186));

  if (terms.length !== NUM_CONSTRAINTS) throw new Error("constraint count " + terms.length);
  let acc = 0n;
  for (let i = 0; i < terms.length; i++) acc = add(acc, mul(alphas[alphaOffset + i], terms[i]));
  return acc;
}

import { MDS as MDS_REF } from "./air.ts";

// ---------------------------------------------------------------- FRI
function friFold(vals: bigint[], beta: bigint, shift: bigint, size: number): bigint[] {
  const half = size >> 1;
  const omega = rootOfUnity(size);
  const out = new Array<bigint>(half);
  const twoInv = inv(2n);
  for (let i = 0; i < half; i++) {
    const a = vals[i], b = vals[i + half];
    const x = mul(shift, pow(omega, BigInt(i)));
    const even = mul(add(a, b), twoInv);
    const odd = mul(sub(a, b), inv(mul(2n, x)));
    out[i] = add(even, mul(beta, odd));
  }
  return out;
}

// ---------------------------------------------------------------- proof structure
export interface QueryOpening {
  index: number;
  trace: bigint[];
  tracePath: Uint8Array[];
  traceNext: bigint[];
  traceNextPath: Uint8Array[];
  pre: bigint[];
  prePath: Uint8Array[];
  comp: bigint;
  compPath: Uint8Array[];
  fri: { a: bigint; b: bigint; pathA: Uint8Array[]; pathB: Uint8Array[] }[];
}
export interface Proof {
  batch: number;
  traceRoot: Uint8Array;
  compRoot: Uint8Array;
  friRoots: Uint8Array[];
  finalLayer: bigint[];
  queries: QueryOpening[];
}

function validateStatements(statements: Statement[]): void {
  if (statements.length < 1 || statements.length > MAX_BATCH) throw new Error("batch size must be 1.." + MAX_BATCH);
  for (const s of statements) {
    const arr = statementArray(s);
    for (const v of arr) if (v < 0n || v >= (1n << 256n)) throw new Error("statement field out of range");
  }
}

function initTranscript(statements: Statement[], preRoot: Uint8Array): Transcript {
  const t = new Transcript();
  t.absorb(Uint8Array.of(statements.length));
  statements.forEach((s, i) => t.absorbStatement(i, s));
  t.absorb(preRoot);
  return t;
}

function alphasFor(t: Transcript, batch: number): bigint[] {
  const alpha = t.challenge();
  const out: bigint[] = [];
  let p = 1n;
  for (let i = 0; i < NUM_CONSTRAINTS * batch; i++) {
    out.push(p);
    p = mul(p, alpha);
  }
  return out;
}

// ---------------------------------------------------------------- prover
export function proveBatch(statements: Statement[], witnesses: Witness[]): Proof {
  validateStatements(statements);
  if (witnesses.length !== statements.length) throw new Error("witness count mismatch");
  for (const s of statements) {
    const arr = statementArray(s);
    for (let i = 0; i < 4; i++) if (arr[i] >= P) throw new Error("statement field >= Goldilocks modulus");
  }
  const batch = statements.length;
  const pre = preprocessed();

  // trace columns
  const traces = statements.map((s, i) => buildTrace(s, witnesses[i]));
  const colLde: bigint[][] = [];
  for (let b = 0; b < batch; b++) {
    for (let c = 0; c < WIDTH; c++) {
      const col = traces[b].map((r) => r[c]);
      colLde.push(evaluateCoset(interpolate(col), BLOWUP, COSET_SHIFT));
    }
  }
  const traceRows = Array.from({ length: D }, (_, i) => colLde.map((c) => c[i]));
  const traceTree = new MerkleTree(traceRows);

  const t = initTranscript(statements, pre.tree.root);
  t.absorb(traceTree.root);
  const alphas = alphasFor(t, batch);

  // composition on LDE
  const comp = new Array<bigint>(D);
  const omegaLde = rootOfUnity(D);
  for (let i = 0; i < D; i++) {
    const x = mul(COSET_SHIFT, pow(omegaLde, BigInt(i)));
    const ni = (i + BLOWUP) % D;
    let acc = 0n;
    for (let b = 0; b < batch; b++) {
      const cur = colLde.slice(b * WIDTH, (b + 1) * WIDTH).map((c) => c[i]);
      const nxt = colLde.slice(b * WIDTH, (b + 1) * WIDTH).map((c) => c[ni]);
      acc = add(acc, compositionAt(cur, nxt, pre.lde[i], statements[b], x, alphas, b * NUM_CONSTRAINTS));
    }
    comp[i] = acc;
  }
  const compTree = new MerkleTree(comp.map((v) => [v]));
  t.absorb(compTree.root);

  // FRI
  const layers: bigint[][] = [comp];
  const trees: MerkleTree[] = [compTree];
  const betas: bigint[] = [];
  let shift = COSET_SHIFT;
  let size = D;
  const friRoots: Uint8Array[] = [];
  for (let f = 0; f < FRI_FOLDS; f++) {
    const beta = t.challenge();
    betas.push(beta);
    const next = friFold(layers[f], beta, shift, size);
    layers.push(next);
    shift = mul(shift, shift);
    size >>= 1;
    if (f < FRI_FOLDS - 1) {
      const tree = new MerkleTree(next.map((v) => [v]));
      trees.push(tree);
      friRoots.push(tree.root);
      t.absorb(tree.root);
    }
  }
  const finalLayer = layers[FRI_FOLDS];
  for (const v of finalLayer) t.absorbField(v);

  const queries: QueryOpening[] = [];
  for (let q = 0; q < NUM_QUERIES; q++) {
    const index = t.index(D);
    const ni = (index + BLOWUP) % D;
    const fri: QueryOpening["fri"] = [];
    let idx = index;
    let sz = D;
    for (let f = 0; f < FRI_FOLDS; f++) {
      const half = sz >> 1;
      const i0 = idx % half;
      const i1 = i0 + half;
      const tree = trees[f];
      fri.push({ a: layers[f][i0], b: layers[f][i1], pathA: tree.path(i0), pathB: tree.path(i1) });
      idx = i0;
      sz = half;
    }
    queries.push({
      index,
      trace: traceRows[index],
      tracePath: traceTree.path(index),
      traceNext: traceRows[ni],
      traceNextPath: traceTree.path(ni),
      pre: pre.lde[index],
      prePath: pre.tree.path(index),
      comp: comp[index],
      compPath: compTree.path(index),
      fri,
    });
  }
  return { batch, traceRoot: traceTree.root, compRoot: compTree.root, friRoots, finalLayer, queries };
}

export function prove(statement: Statement, witness: Witness): Proof {
  return proveBatch([statement], [witness]);
}

// ---------------------------------------------------------------- encoding
class Writer {
  parts: Uint8Array[] = [];
  u8(x: number) { this.parts.push(Uint8Array.of(x)); }
  u16(x: number) { this.parts.push(Uint8Array.of(x >> 8, x & 0xff)); }
  f(x: bigint) { this.parts.push(u64be(x)); }
  b32(x: Uint8Array) { this.parts.push(x); }
  out() { return concat(this.parts); }
}
const MAGIC = Uint8Array.of(0x53, 0x49, 0x56, 0x31); // "SIV1"

export function encodeProof(p: Proof): Uint8Array {
  const w = new Writer();
  w.parts.push(MAGIC);
  w.u8(p.batch);
  w.b32(p.traceRoot);
  w.b32(p.compRoot);
  for (const r of p.friRoots) w.b32(r);
  for (const v of p.finalLayer) w.f(v);
  for (const q of p.queries) {
    w.u16(q.index);
    for (const v of q.trace) w.f(v);
    for (const h of q.tracePath) w.b32(h);
    for (const v of q.traceNext) w.f(v);
    for (const h of q.traceNextPath) w.b32(h);
    for (const v of q.pre) w.f(v);
    for (const h of q.prePath) w.b32(h);
    w.f(q.comp);
    for (const h of q.compPath) w.b32(h);
    for (const fr of q.fri) {
      w.f(fr.a); w.f(fr.b);
      for (const h of fr.pathA) w.b32(h);
      for (const h of fr.pathB) w.b32(h);
    }
  }
  return w.out();
}

class Reader {
  o = 0;
  constructor(public b: Uint8Array) {}
  need(n: number) { if (this.o + n > this.b.length) throw new Error("truncated proof"); }
  u8() { this.need(1); return this.b[this.o++]; }
  u16() { this.need(2); const v = (this.b[this.o] << 8) | this.b[this.o + 1]; this.o += 2; return v; }
  f() {
    this.need(8);
    const v = bytesToBig(this.b.subarray(this.o, this.o + 8));
    this.o += 8;
    if (v >= P) throw new Error("non-canonical field element");
    return v;
  }
  b32() { this.need(32); const v = this.b.subarray(this.o, this.o + 32); this.o += 32; return v; }
  path(n: number) { return Array.from({ length: n }, () => this.b32()); }
}

export function decodeProof(b: Uint8Array): Proof {
  const r = new Reader(b);
  for (const m of MAGIC) if (r.u8() !== m) throw new Error("bad magic");
  const batch = r.u8();
  if (batch < 1 || batch > MAX_BATCH) throw new Error("bad batch");
  const traceRoot = r.b32();
  const compRoot = r.b32();
  const friRoots = Array.from({ length: FRI_FOLDS - 1 }, () => r.b32());
  const finalLayer = Array.from({ length: FINAL_LEN }, () => r.f());
  const cols = WIDTH * batch;
  const queries: QueryOpening[] = [];
  for (let q = 0; q < NUM_QUERIES; q++) {
    const index = r.u16();
    if (index >= D) throw new Error("query index out of range");
    const trace = Array.from({ length: cols }, () => r.f());
    const tracePath = r.path(LOG_D);
    const traceNext = Array.from({ length: cols }, () => r.f());
    const traceNextPath = r.path(LOG_D);
    const pre = Array.from({ length: PRE_WIDTH }, () => r.f());
    const prePath = r.path(LOG_D);
    const comp = r.f();
    const compPath = r.path(LOG_D);
    const fri: QueryOpening["fri"] = [];
    let sz = D;
    for (let f = 0; f < FRI_FOLDS; f++) {
      const a = r.f(), bb = r.f();
      const depth = Math.log2(sz);
      fri.push({ a, b: bb, pathA: r.path(depth), pathB: r.path(depth) });
      sz >>= 1;
    }
    queries.push({ index, trace, tracePath, traceNext, traceNextPath, pre, prePath, comp, compPath, fri });
  }
  if (r.o !== b.length) throw new Error("trailing bytes");
  return p_({ batch, traceRoot, compRoot, friRoots, finalLayer, queries });
}
function p_(p: Proof): Proof { return p; }

// ---------------------------------------------------------------- verifier
export function verifyProofBytes(proof: Uint8Array, statements: Statement[]): boolean {
  try {
    return verifyBatch(decodeProof(proof), statements);
  } catch {
    return false;
  }
}

export function verifyBatch(p: Proof, statements: Statement[]): boolean {
  try {
    validateStatements(statements);
  } catch {
    return false;
  }
  if (p.batch !== statements.length) return false;
  for (const s of statements) {
    const arr = statementArray(s);
    for (let i = 0; i < 4; i++) if (arr[i] >= P) return false;
  }
  const pre = preprocessed();
  const t = initTranscript(statements, pre.tree.root);
  t.absorb(p.traceRoot);
  const alphas = alphasFor(t, p.batch);
  t.absorb(p.compRoot);
  const betas: bigint[] = [];
  for (let f = 0; f < FRI_FOLDS; f++) {
    betas.push(t.challenge());
    if (f < FRI_FOLDS - 1) t.absorb(p.friRoots[f]);
  }
  const c0 = p.finalLayer[0];
  for (const v of p.finalLayer) {
    if (v !== c0) return false;
    t.absorbField(v);
  }
  const omegaLde = rootOfUnity(D);
  const twoInv = inv(2n);
  for (let q = 0; q < NUM_QUERIES; q++) {
    const o = p.queries[q];
    const index = t.index(D);
    if (o.index !== index) return false;
    const ni = (index + BLOWUP) % D;
    if (!verifyPath(p.traceRoot, index, hashLeaf(o.trace), o.tracePath)) return false;
    if (!verifyPath(p.traceRoot, ni, hashLeaf(o.traceNext), o.traceNextPath)) return false;
    if (!verifyPath(pre.tree.root, index, hashLeaf(o.pre), o.prePath)) return false;
    if (!verifyPath(p.compRoot, index, hashLeaf([o.comp]), o.compPath)) return false;
    const x = mul(COSET_SHIFT, pow(omegaLde, BigInt(index)));
    let acc = 0n;
    for (let b = 0; b < p.batch; b++) {
      const cur = o.trace.slice(b * WIDTH, (b + 1) * WIDTH);
      const nxt = o.traceNext.slice(b * WIDTH, (b + 1) * WIDTH);
      acc = add(acc, compositionAt(cur, nxt, o.pre, statements[b], x, alphas, b * NUM_CONSTRAINTS));
    }
    if (acc !== o.comp) return false;

    // FRI: fold the opened layer values and follow the query index down to the final layer.
    let idx = index;
    let sz = D;
    let shift = COSET_SHIFT;
    let expected = o.comp;
    for (let f = 0; f < FRI_FOLDS; f++) {
      const half = sz >> 1;
      const i0 = idx % half;
      const fr = o.fri[f];
      const a = fr.a, b = fr.b;
      const root = f === 0 ? p.compRoot : p.friRoots[f - 1];
      if (!verifyPath(root, i0, hashLeaf([a]), fr.pathA)) return false;
      if (!verifyPath(root, i0 + half, hashLeaf([b]), fr.pathB)) return false;
      const current = idx < half ? a : b;
      if (current !== expected) return false;
      const xx = mul(shift, pow(rootOfUnity(sz), BigInt(i0)));
      const even = mul(add(a, b), twoInv);
      const odd = mul(sub(a, b), inv(mul(2n, xx)));
      expected = add(even, mul(betas[f], odd));
      idx = i0;
      sz = half;
      shift = mul(shift, shift);
    }
    if (sz !== FINAL_LEN) return false;
    if (expected !== p.finalLayer[idx]) return false;
  }
  return true;
}
