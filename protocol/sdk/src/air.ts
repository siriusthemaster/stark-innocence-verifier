// Compact AIR for the Privacy Pools innocence statement over Goldilocks Poseidon (alpha = 7).
//
// Statement (same 5-field ABI as IInnocenceVerifier):
//   [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]
// Witness: nullifier, secret, value, state Merkle path, association-set Merkle path.
// Relation:
//   precommitment = Poseidon2(nullifier, secret)
//   commitment    = Poseidon2(precommitment, value)
//   nullifierHash = Poseidon1(nullifier)
//   value         = withdrawnValue
//   commitment is in the depth-4 Goldilocks Poseidon state tree with root stateRoot
//   commitment is in the depth-4 Goldilocks Poseidon association tree with root aspRoot
//   contextHash is bound (committed column equal to the public contextHash, and absorbed by Fiat-Shamir)
import { P, add, mul, sub, keccak256, bytesToBig, u64be, concat } from "./field.ts";

export const TRACE_LEN = 256;
export const BLOWUP = 8;
export const LDE_LEN = TRACE_LEN * BLOWUP; // 2048
export const COSET_SHIFT = 7n;
export const TREE_DEPTH = 4;
export const NUM_QUERIES = 32;
export const WIDTH = 21; // trace columns per statement
export const MAX_BATCH = 4;

export const COL = {
  S0: 0, S1: 1, S2: 2, NUL: 3, VAL: 4, COM: 5, CTX: 6, BIT: 7, SIB: 8,
  P2_0: 9, P4_0: 10, P6_0: 11, P7_0: 12,
  P2_1: 13, P4_1: 14, P6_1: 15, P7_1: 16,
  P2_2: 17, P4_2: 18, P6_2: 19, P7_2: 20,
} as const;

// Poseidon schedule: 4 full + 8 partial + 4 full = 16 rounds.
export const ROUNDS = 16;
export const BLOCK = 17; // 16 rounds + output row, next block starts after the link row

export function isFullRound(r: number): boolean {
  return r < 4 || r >= 12;
}

// Hash blocks: 0 precommitment, 1 commitment, 2 nullifier hash, 3..6 state path, 7..10 asp path.
export const HASH_BLOCKS = 11;
export function blockStart(k: number): number {
  return BLOCK * k;
}
export const LAST_ROW = blockStart(10) + 16; // 186

// ---------------------------------------------------------------- Poseidon constants
function constantFromLabel(label: string, i: number): bigint {
  const h = keccak256(concat([new TextEncoder().encode(label), u64be(BigInt(i))]));
  return bytesToBig(h) % P;
}

/** Round constants [round][lane]. Prototype constants derived from Keccak-256 (not a generated nothing-up-my-sleeve audit). */
export const RC: bigint[][] = Array.from({ length: ROUNDS }, (_, r) =>
  [0, 1, 2].map((j) => constantFromLabel("stark-innocence-verifier.poseidon.rc.v1", r * 3 + j)),
);

/** Cauchy MDS matrix M[i][j] = 1 / (x_i + y_j). */
export const MDS: bigint[][] = (() => {
  const xs = [0n, 1n, 2n];
  const ys = [3n, 4n, 5n];
  const inv = (a: bigint) => {
    let r = 1n, b = a % P, e = P - 2n;
    while (e > 0n) { if (e & 1n) r = (r * b) % P; b = (b * b) % P; e >>= 1n; }
    return r;
  };
  return xs.map((x) => ys.map((y) => inv((x + y) % P)));
})();

export function poseidonPermute(state: bigint[]): bigint[] {
  let s = state.slice();
  for (let r = 0; r < ROUNDS; r++) {
    const t = s.map((v, j) => add(v, RC[r][j]));
    const u = isFullRound(r) ? t.map((v) => pow7(v)) : [pow7(t[0]), t[1], t[2]];
    s = MDS.map((row) => row.reduce((acc, m, j) => add(acc, mul(m, u[j])), 0n));
  }
  return s;
}
export function pow7(x: bigint): bigint {
  const x2 = mul(x, x);
  const x4 = mul(x2, x2);
  const x6 = mul(x4, x2);
  return mul(x6, x);
}
/** Digest convention: lane 1 of the output state. */
export function hash2(a: bigint, b: bigint): bigint {
  return poseidonPermute([0n, a, b])[1];
}
export function hash1(a: bigint): bigint {
  return poseidonPermute([0n, a, 0n])[1];
}

// ---------------------------------------------------------------- Merkle trees (off-chain witness trees)
export interface Path {
  siblings: bigint[];
  bits: number[];
}
export function merkleRootAndPath(leaves: bigint[], index: number): { root: bigint; path: Path } {
  const depth = Math.log2(leaves.length);
  if (!Number.isInteger(depth)) throw new Error("leaf count must be a power of two");
  let level = leaves.slice();
  const siblings: bigint[] = [];
  const bits: number[] = [];
  let idx = index;
  for (let d = 0; d < depth; d++) {
    siblings.push(level[idx ^ 1]);
    bits.push(idx & 1);
    const next: bigint[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(hash2(level[i], level[i + 1]));
    level = next;
    idx >>= 1;
  }
  return { root: level[0], path: { siblings, bits } };
}

export interface Statement {
  stateRoot: bigint;
  aspRoot: bigint;
  nullifierHash: bigint;
  withdrawnValue: bigint;
  contextHash: bigint;
}
export interface Witness {
  nullifier: bigint;
  secret: bigint;
  value: bigint;
  statePath: Path;
  aspPath: Path;
}

export function statementArray(s: Statement): bigint[] {
  return [s.stateRoot, s.aspRoot, s.nullifierHash, s.withdrawnValue, s.contextHash];
}

/** Builds a deterministic demo statement + witness from a seed (for tests and fixtures). */
export function demoInstance(seed: number, contextHash: bigint): { statement: Statement; witness: Witness } {
  const rnd = (tag: string, i: number) => constantFromLabel("demo." + tag + "." + seed, i);
  const nullifier = rnd("nul", 0) % (1n << 60n);
  const secret = rnd("sec", 0) % (1n << 60n);
  const value = 1n + (rnd("val", 0) % 1000n);
  const pre = hash2(nullifier, secret);
  const commitment = hash2(pre, value);
  const n = 1 << TREE_DEPTH;
  const stateLeaves = Array.from({ length: n }, (_, i) => rnd("state", i));
  const aspLeaves = Array.from({ length: n }, (_, i) => rnd("asp", i));
  const si = seed % n;
  const ai = (seed * 3 + 1) % n;
  stateLeaves[si] = commitment;
  aspLeaves[ai] = commitment;
  const st = merkleRootAndPath(stateLeaves, si);
  const asp = merkleRootAndPath(aspLeaves, ai);
  return {
    statement: {
      stateRoot: st.root,
      aspRoot: asp.root,
      nullifierHash: hash1(nullifier),
      withdrawnValue: value,
      contextHash,
    },
    witness: { nullifier, secret, value, statePath: st.path, aspPath: asp.path },
  };
}

// ---------------------------------------------------------------- trace
function sboxCols(row: bigint[], lane: number, a: bigint): void {
  const a2 = mul(a, a);
  const a4 = mul(a2, a2);
  const a6 = mul(a4, a2);
  const a7 = mul(a6, a);
  row[COL.P2_0 + 4 * lane] = a2;
  row[COL.P4_0 + 4 * lane] = a4;
  row[COL.P6_0 + 4 * lane] = a6;
  row[COL.P7_0 + 4 * lane] = a7;
}

function roundStep(state: bigint[], r: number, row: bigint[]): bigint[] {
  const t = state.map((v, j) => add(v, RC[r][j]));
  if (isFullRound(r)) {
    for (let j = 0; j < 3; j++) sboxCols(row, j, t[j]);
    const u = t.map(pow7);
    return MDS.map((mrow) => mrow.reduce((acc, m, j) => add(acc, mul(m, u[j])), 0n));
  }
  sboxCols(row, 0, t[0]);
  const u = [pow7(t[0]), t[1], t[2]];
  return MDS.map((mrow) => mrow.reduce((acc, m, j) => add(acc, mul(m, u[j])), 0n));
}

/** Returns trace rows (TRACE_LEN x WIDTH). Throws if the witness does not satisfy the statement. */
export function buildTrace(stmt: Statement, w: Witness): bigint[][] {
  {
    const arr = statementArray(stmt);
    for (let i = 0; i < 4; i++) if (arr[i] >= P) throw new Error("statement field not canonical Goldilocks");
    if (stmt.contextHash < 0n || stmt.contextHash >= (1n << 256n)) throw new Error("contextHash out of range");
  }
  if (w.statePath.siblings.length !== TREE_DEPTH || w.aspPath.siblings.length !== TREE_DEPTH) throw new Error("bad path depth");
  const rows: bigint[][] = Array.from({ length: TRACE_LEN }, () => new Array<bigint>(WIDTH).fill(0n));
  const nul = w.nullifier % P;
  const pre = hash2(nul, w.secret % P);
  const com = hash2(pre, w.value % P);

  // per-row bit/sib schedule
  const bitAt = new Array<bigint>(TRACE_LEN).fill(0n);
  const sibAt = new Array<bigint>(TRACE_LEN).fill(0n);
  const setPath = (k: number, path: Path, level: number) => {
    const b = BigInt(path.bits[level]);
    if (b !== 0n && b !== 1n) throw new Error("path bit not boolean");
    for (let r = blockStart(k); r <= blockStart(k) + 16 && r < TRACE_LEN; r++) {
      bitAt[r] = b;
      sibAt[r] = path.siblings[level] % P;
    }
  };
  for (let l = 0; l < TREE_DEPTH; l++) setPath(3 + l, w.statePath, l);
  for (let l = 0; l < TREE_DEPTH; l++) setPath(7 + l, w.aspPath, l);

  let state: bigint[] = [0n, nul, w.secret % P];
  for (let k = 0; k < HASH_BLOCKS; k++) {
    const start = blockStart(k);
    for (let r = 0; r < ROUNDS; r++) {
      const row = rows[start + r];
      row[COL.S0] = state[0]; row[COL.S1] = state[1]; row[COL.S2] = state[2];
      state = roundStep(state, r, row);
    }
    const outRow = rows[start + 16];
    outRow[COL.S0] = state[0]; outRow[COL.S1] = state[1]; outRow[COL.S2] = state[2];
    if (k === HASH_BLOCKS - 1) break;
    // link row is the output row; next block input:
    const digest = state[1];
    if (k === 0) state = [0n, digest, w.value % P];
    else if (k === 1) state = [0n, nul, 0n];
    else if (k === 2) {
      const b = bitAt[start + 17];
      const sb = sibAt[start + 17];
      state = b === 0n ? [0n, com, sb] : [0n, sb, com];
    } else if (k === 6) {
      const b = bitAt[start + 17];
      const sb = sibAt[start + 17];
      state = b === 0n ? [0n, com, sb] : [0n, sb, com];
    } else {
      const b = bitAt[start + 17];
      const sb = sibAt[start + 17];
      state = b === 0n ? [0n, digest, sb] : [0n, sb, digest];
    }
  }
  for (let r = 0; r < TRACE_LEN; r++) {
    rows[r][COL.NUL] = nul;
    rows[r][COL.VAL] = w.value % P;
    rows[r][COL.COM] = com;
    rows[r][COL.CTX] = stmt.contextHash % P;
    rows[r][COL.BIT] = bitAt[r];
    rows[r][COL.SIB] = sibAt[r];
  }
  // padding rows after LAST_ROW keep constants; state columns stay zero.
  const errs = checkTrace(rows, stmt);
  if (errs.length) throw new Error("witness does not satisfy statement: " + errs.slice(0, 4).join("; "));
  return rows;
}

// ---------------------------------------------------------------- selectors (preprocessed, as row vectors)
export interface Selectors {
  full: bigint[]; partial: bigint[]; cst: bigint[]; bitc: bigint[];
  l01: bigint[]; l12: bigint[]; l2s: bigint[]; lss: bigint[]; lsa: bigint[]; laa: bigint[];
  boolean: bigint[];
  rc0: bigint[]; rc1: bigint[]; rc2: bigint[];
}
export function selectors(): Selectors {
  const z = () => new Array<bigint>(TRACE_LEN).fill(0n);
  const s: Selectors = { full: z(), partial: z(), cst: z(), bitc: z(), l01: z(), l12: z(), l2s: z(), lss: z(), lsa: z(), laa: z(), boolean: z(), rc0: z(), rc1: z(), rc2: z() };
  for (let k = 0; k < HASH_BLOCKS; k++) {
    const st = blockStart(k);
    for (let r = 0; r < ROUNDS; r++) {
      const row = st + r;
      if (isFullRound(r)) s.full[row] = 1n; else s.partial[row] = 1n;
      s.rc0[row] = RC[r][0]; s.rc1[row] = RC[r][1]; s.rc2[row] = RC[r][2];
      if (k >= 3) s.bitc[row] = 1n;
    }
    if (k >= 3) s.boolean[st] = 1n;
  }
  for (let i = 0; i <= LAST_ROW - 1; i++) s.cst[i] = 1n;
  s.l01[blockStart(0) + 16] = 1n;
  s.l12[blockStart(1) + 16] = 1n;
  s.l2s[blockStart(2) + 16] = 1n;
  for (const k of [3, 4, 5]) s.lss[blockStart(k) + 16] = 1n;
  s.lsa[blockStart(6) + 16] = 1n;
  for (const k of [7, 8, 9]) s.laa[blockStart(k) + 16] = 1n;
  return s;
}

/** Direct constraint checker on the trace domain. Returns list of violations. */
export function checkTrace(rows: bigint[][], stmt: Statement): string[] {
  const s = selectors();
  const e: string[] = [];
  const R = (i: number, c: number) => rows[i][c];
  if (R(0, COL.S0) !== 0n) e.push("row0 s0");
  if (R(0, COL.S1) !== R(0, COL.NUL)) e.push("row0 s1 != nul");
  if (R(0, COL.VAL) !== stmt.withdrawnValue) e.push("value");
  if (R(0, COL.CTX) !== stmt.contextHash % P) e.push("ctx");
  if (R(blockStart(1) + 16, COL.COM) !== R(blockStart(1) + 16, COL.S1)) e.push("com bind");
  const h2 = blockStart(2);
  if (R(h2, COL.S0) !== 0n || R(h2, COL.S1) !== R(h2, COL.NUL) || R(h2, COL.S2) !== 0n) e.push("hash2 input");
  if (R(blockStart(2) + 16, COL.S1) !== stmt.nullifierHash) e.push("nullifierHash");
  if (R(blockStart(6) + 16, COL.S1) !== stmt.stateRoot) e.push("stateRoot");
  if (R(LAST_ROW, COL.S1) !== stmt.aspRoot) e.push("aspRoot");
  for (let i = 0; i < TRACE_LEN; i++) {
    const n = (i + 1) % TRACE_LEN;
    const rc = [s.rc0[i], s.rc1[i], s.rc2[i]];
    const lanes = s.full[i] === 1n ? [0, 1, 2] : s.partial[i] === 1n ? [0] : [];
    for (const j of lanes) {
      const a = add(R(i, j), rc[j]);
      const p2 = R(i, COL.P2_0 + 4 * j), p4 = R(i, COL.P4_0 + 4 * j), p6 = R(i, COL.P6_0 + 4 * j), p7 = R(i, COL.P7_0 + 4 * j);
      if (p2 !== mul(a, a)) e.push(`p2 ${i} ${j}`);
      if (p4 !== mul(p2, p2)) e.push(`p4 ${i} ${j}`);
      if (p6 !== mul(p4, p2)) e.push(`p6 ${i} ${j}`);
      if (p7 !== mul(p6, a)) e.push(`p7 ${i} ${j}`);
    }
    if (s.full[i] === 1n || s.partial[i] === 1n) {
      const u = s.full[i] === 1n
        ? [R(i, COL.P7_0), R(i, COL.P7_1), R(i, COL.P7_2)]
        : [R(i, COL.P7_0), add(R(i, 1), rc[1]), add(R(i, 2), rc[2])];
      for (let k = 0; k < 3; k++) {
        const exp = MDS[k].reduce((acc, m, j) => add(acc, mul(m, u[j])), 0n);
        if (R(n, k) !== exp) e.push(`mds ${i} ${k}`);
      }
    }
    if (s.cst[i] === 1n) for (const c of [COL.NUL, COL.VAL, COL.COM, COL.CTX]) if (R(n, c) !== R(i, c)) e.push(`const ${i} ${c}`);
    if (s.bitc[i] === 1n && (R(n, COL.BIT) !== R(i, COL.BIT) || R(n, COL.SIB) !== R(i, COL.SIB))) e.push(`bitconst ${i}`);
    if (s.boolean[i] === 1n && mul(R(i, COL.BIT), sub(R(i, COL.BIT), 1n)) !== 0n) e.push(`bool ${i}`);
    if (s.l01[i] === 1n) {
      if (R(n, 0) !== 0n || R(n, 1) !== R(i, 1) || R(n, 2) !== R(i, COL.VAL)) e.push(`l01 ${i}`);
    }
    if (s.l12[i] === 1n) {
      if (R(n, 0) !== 0n || R(n, 1) !== R(i, COL.NUL) || R(n, 2) !== 0n) e.push(`l12 ${i}`);
    }
    const mux = (sel: bigint, src: bigint, name: string) => {
      if (sel !== 1n) return;
      const b = R(n, COL.BIT), sb = R(n, COL.SIB);
      if (R(n, 0) !== 0n) e.push(`${name} s0 ${i}`);
      if (R(n, 1) !== add(mul(b, sb), mul(sub(1n, b), src))) e.push(`${name} left ${i}`);
      if (R(n, 2) !== add(mul(b, src), mul(sub(1n, b), sb))) e.push(`${name} right ${i}`);
    };
    mux(s.l2s[i], R(i, COL.COM), "l2s");
    mux(s.lsa[i], R(i, COL.COM), "lsa");
    mux(s.lss[i], R(i, 1), "lss");
    mux(s.laa[i], R(i, 1), "laa");
  }
  return e;
}
