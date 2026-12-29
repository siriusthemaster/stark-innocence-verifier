// AIR for the Privacy Pools innocence statement, format v2 (SIV2-A), over Goldilocks Poseidon2 width 12.
//
// Statement (same 5-word ABI as IInnocenceVerifier):
//   [stateRoot, aspRoot, nullifierHash, withdrawnValue, contextHash]
// stateRoot, aspRoot and nullifierHash are 4-element digests packed into one 256-bit word
// (limb i = bits 64 i .. 64 i + 63, each limb below p). withdrawnValue is below 2^128 and enters the AIR as
// four 32-bit limbs. contextHash is bound only through the Fiat-Shamir transcript (full 256-bit word).
//
// Witness: nullifier[4], secret[4], value, state Merkle path, association-set Merkle path (depth 4).
// Relation (every hash is one Poseidon2 call, capacity lane 8 = domain tag, lane 9 = input length 8):
//   precommitment = H_1(nullifier, secret)
//   commitment    = H_2(precommitment, value limbs)
//   nullifierHash = H_3(nullifier, 0, 0, 0, 0)
//   commitment is a leaf of the depth-4 state tree with root stateRoot (nodes H_4(left, right))
//   commitment is a leaf of the depth-4 association tree with root aspRoot
//
// Layout: one permutation per 32-row block. Block row 0 is the input, the transition 0 -> 1 applies M_E,
// the transition r -> r + 1 (r = 1..30) applies round r, row 31 is the output and the transition from
// row 31 into the next block's row 0 is the link (copy or Merkle mux). 11 blocks use rows 0..351 of 512.
import { P, add, mul, keccak256, bytesToBig, u64be, concat } from "./field.ts";
import {
  T, ROUNDS, TAG, type Digest, type Ring, BASE, externalLayer, internalLayer, applyRound, isFullRound, isPartialRound,
  roundConstants, hashInput, hash8,
} from "./poseidon2.ts";

export const TRACE_LEN = 512;
export const BLOCK = 32;
export const HASH_BLOCKS = 11;
export const LAST_ROW = BLOCK * (HASH_BLOCKS - 1) + 31; // 351
export const TREE_DEPTH = 4;

// ---------------------------------------------------------------- columns
export const COL = { STATE: 0, SBOX: 12, NUL: 24, COM: 28, BIT: 32, SIB: 33 } as const;
export const WIDTH = 37;

export const PRE = {
  INIT: 0, FULL: 1, PARTIAL: 2, CST: 3, BITC: 4, BOOL: 5, COPY_PC: 6, COPY_NUL: 7, LEAF_MUX: 8, INNER_MUX: 9,
  RC: 10, CAP: 22,
} as const;
export const PRE_WIDTH = 26;

/** Constraint count per statement: 70 transition constraints, then 24 boundary constraints. */
export const NUM_TRANSITION = 70;
export const NUM_BOUNDARY = 24;
export const NUM_CONSTRAINTS = NUM_TRANSITION + NUM_BOUNDARY; // 94
/** Boundary rows, 4 constraints each, in constraint order. */
export const BOUNDARY_ROWS = [0, 32, 63, 95, 223, 351] as const;

export function blockStart(k: number): number {
  return BLOCK * k;
}

// ---------------------------------------------------------------- statement encoding
export interface Statement {
  stateRoot: bigint;
  aspRoot: bigint;
  nullifierHash: bigint;
  withdrawnValue: bigint;
  contextHash: bigint;
}
export interface Path {
  siblings: Digest[];
  bits: number[];
}
export interface Witness {
  nullifier: Digest;
  secret: Digest;
  value: bigint;
  statePath: Path;
  aspPath: Path;
}

const WORD = 1n << 256n;
export const MAX_VALUE = 1n << 128n;

export function statementArray(s: Statement): bigint[] {
  return [s.stateRoot, s.aspRoot, s.nullifierHash, s.withdrawnValue, s.contextHash];
}

export function digestToWord(d: Digest): bigint {
  let w = 0n;
  for (let i = 3; i >= 0; i--) {
    if (d[i] < 0n || d[i] >= P) throw new Error("digest limb not canonical");
    w = (w << 64n) | d[i];
  }
  return w;
}

/** Splits a 256-bit word into 4 limbs; returns null if the word is out of range or a limb is not below p. */
export function wordToDigest(w: bigint): Digest | null {
  if (w < 0n || w >= WORD) return null;
  const out: bigint[] = [];
  for (let i = 0; i < 4; i++) {
    const limb = (w >> (64n * BigInt(i))) & 0xffffffffffffffffn;
    if (limb >= P) return null;
    out.push(limb);
  }
  return out as Digest;
}

export function valueLimbs(v: bigint): bigint[] | null {
  if (v < 0n || v >= MAX_VALUE) return null;
  return [0, 1, 2, 3].map((i) => (v >> (32n * BigInt(i))) & 0xffffffffn);
}

/** Public inputs as field elements, or null if the statement is not a valid v2 statement. */
export interface PublicLimbs {
  stateRoot: Digest;
  aspRoot: Digest;
  nullifierHash: Digest;
  value: bigint[];
}
export function publicLimbs(s: Statement): PublicLimbs | null {
  for (const v of statementArray(s)) if (typeof v !== "bigint" || v < 0n || v >= WORD) return null;
  const stateRoot = wordToDigest(s.stateRoot);
  const aspRoot = wordToDigest(s.aspRoot);
  const nullifierHash = wordToDigest(s.nullifierHash);
  const value = valueLimbs(s.withdrawnValue);
  if (!stateRoot || !aspRoot || !nullifierHash || !value) return null;
  return { stateRoot, aspRoot, nullifierHash, value };
}

// ---------------------------------------------------------------- off-chain hashes and trees
export function precommitment(nullifier: Digest, secret: Digest): Digest {
  return hash8([...nullifier, ...secret], TAG.PRECOMMITMENT);
}
export function commitment(pre: Digest, value: bigint): Digest {
  const limbs = valueLimbs(value);
  if (!limbs) throw new Error("value must be below 2^128");
  return hash8([...pre, ...limbs], TAG.COMMITMENT);
}
export function nullifierHash(nullifier: Digest): Digest {
  return hash8([...nullifier, 0n, 0n, 0n, 0n], TAG.NULLIFIER_HASH);
}
export function merkleNode(left: Digest, right: Digest): Digest {
  return hash8([...left, ...right], TAG.MERKLE_NODE);
}

export function merkleRootAndPath(leaves: Digest[], index: number): { root: Digest; path: Path } {
  const depth = Math.log2(leaves.length);
  if (!Number.isInteger(depth)) throw new Error("leaf count must be a power of two");
  let level = leaves.slice();
  const siblings: Digest[] = [];
  const bits: number[] = [];
  let idx = index;
  for (let d = 0; d < depth; d++) {
    siblings.push(level[idx ^ 1]);
    bits.push(idx & 1);
    const next: Digest[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(merkleNode(level[i], level[i + 1]));
    level = next;
    idx >>= 1;
  }
  return { root: level[0], path: { siblings, bits } };
}

function labelElement(label: string, i: number): bigint {
  return bytesToBig(keccak256(concat([new TextEncoder().encode(label), u64be(BigInt(i))]))) % P;
}
function labelDigest(label: string): Digest {
  return [0, 1, 2, 3].map((i) => labelElement(label, i)) as Digest;
}

/** Deterministic demo statement and witness from a seed (tests and fixtures only, not a key derivation). */
export function demoInstance(seed: number, contextHash: bigint): { statement: Statement; witness: Witness } {
  const tag = (t: string) => "stark-innocence-verifier.demo.v2." + t + "." + seed;
  const nullifier = labelDigest(tag("nullifier"));
  const secret = labelDigest(tag("secret"));
  // values above p are allowed in v2; alternate small and large values across seeds
  const raw = bytesToBig(keccak256(new TextEncoder().encode(tag("value"))));
  const value = seed % 2 === 0 ? 1n + (raw % 1000n) : raw % MAX_VALUE;
  const com = commitment(precommitment(nullifier, secret), value);
  const n = 1 << TREE_DEPTH;
  const stateLeaves = Array.from({ length: n }, (_, i) => labelDigest(tag("state." + i)));
  const aspLeaves = Array.from({ length: n }, (_, i) => labelDigest(tag("asp." + i)));
  const si = seed % n;
  const ai = (seed * 3 + 1) % n;
  stateLeaves[si] = com;
  aspLeaves[ai] = com;
  const st = merkleRootAndPath(stateLeaves, si);
  const asp = merkleRootAndPath(aspLeaves, ai);
  return {
    statement: {
      stateRoot: digestToWord(st.root),
      aspRoot: digestToWord(asp.root),
      nullifierHash: digestToWord(nullifierHash(nullifier)),
      withdrawnValue: value,
      contextHash,
    },
    witness: { nullifier, secret, value, statePath: st.path, aspPath: asp.path },
  };
}

// ---------------------------------------------------------------- preprocessed columns (row vectors)
const CAP_TAGS = [TAG.PRECOMMITMENT, TAG.COMMITMENT, TAG.NULLIFIER_HASH];

export function preprocessedRows(): bigint[][] {
  const rows: bigint[][] = Array.from({ length: TRACE_LEN }, () => new Array<bigint>(PRE_WIDTH).fill(0n));
  for (let k = 0; k < HASH_BLOCKS; k++) {
    const st = blockStart(k);
    rows[st][PRE.INIT] = 1n;
    const tag = k < 3 ? CAP_TAGS[k] : TAG.MERKLE_NODE;
    rows[st][PRE.CAP] = tag;
    rows[st][PRE.CAP + 1] = 8n;
    for (let r = 1; r <= ROUNDS; r++) {
      const row = rows[st + r];
      if (isFullRound(r)) row[PRE.FULL] = 1n;
      if (isPartialRound(r)) row[PRE.PARTIAL] = 1n;
      const rc = roundConstants(r);
      for (let j = 0; j < T; j++) row[PRE.RC + j] = rc[j];
    }
    if (k >= 3) {
      rows[st][PRE.BOOL] = 1n;
      for (let o = 0; o <= 30; o++) rows[st + o][PRE.BITC] = 1n;
    }
  }
  for (let i = 0; i < LAST_ROW; i++) rows[i][PRE.CST] = 1n;
  rows[blockStart(0) + 31][PRE.COPY_PC] = 1n;
  rows[blockStart(1) + 31][PRE.COPY_NUL] = 1n;
  for (const k of [2, 6]) rows[blockStart(k) + 31][PRE.LEAF_MUX] = 1n;
  for (const k of [3, 4, 5, 7, 8, 9]) rows[blockStart(k) + 31][PRE.INNER_MUX] = 1n;
  return rows;
}

// ---------------------------------------------------------------- constraints
export interface Alg<V> extends Ring<V> {
  /** Embeds a base field constant. */
  c(k: bigint): V;
}
export const BASE_ALG: Alg<bigint> = { ...BASE, c: (k) => k % P };

/**
 * Constraint numerators of one statement at one point: 70 transition numerators (all divided by
 * Z_H(x) = x^N - 1; selectors are zero outside the rows they act on) followed by 24 boundary numerators
 * (4 per row of BOUNDARY_ROWS, divided by x - g^row). cur and nxt are the 37 trace columns at x and g x,
 * pre the 26 preprocessed columns at x.
 */
export function constraintNumerators<V>(F: Alg<V>, cur: V[], nxt: V[], pre: V[], pub: PublicLimbs): V[] {
  const out: V[] = [];
  const one = F.c(1n);
  const init = pre[PRE.INIT], full = pre[PRE.FULL], partial = pre[PRE.PARTIAL];
  const a: V[] = [], s: V[] = [], y: V[] = [];
  for (let j = 0; j < T; j++) {
    a.push(F.add(cur[j], pre[PRE.RC + j]));
    s.push(cur[COL.SBOX + j]);
  }
  // S-box registers: s_j = (x_j + rc_j)^3 on full rounds, lane 0 also on partial rounds (12)
  const sel0 = F.add(full, partial);
  for (let j = 0; j < T; j++) {
    const cube = F.mul(F.mul(a[j], a[j]), a[j]);
    out.push(F.mul(j === 0 ? sel0 : full, F.sub(s[j], cube)));
    y.push(F.mul(F.mul(s[j], s[j]), a[j])); // (x + rc)^7 when the register is correct
  }
  // Next state: M_E(y) on full rounds, M_I on partial rounds, M_E(cur) on block input rows (12)
  const eFull = externalLayer(F, y);
  const eInit = externalLayer(F, cur.slice(0, T));
  const yPart = [y[0], ...a.slice(1)];
  const ePart = internalLayer(F, yPart);
  for (let k = 0; k < T; k++) {
    const n = nxt[k];
    out.push(F.add(F.add(F.mul(full, F.sub(n, eFull[k])), F.mul(partial, F.sub(n, ePart[k]))), F.mul(init, F.sub(n, eInit[k]))));
  }
  // Capacity initialisation on every block input row (4)
  for (let i = 0; i < 4; i++) out.push(F.mul(init, F.sub(cur[8 + i], pre[PRE.CAP + i])));
  // Nullifier and commitment columns constant over the used rows (8)
  for (let i = 0; i < 4; i++) out.push(F.mul(pre[PRE.CST], F.sub(nxt[COL.NUL + i], cur[COL.NUL + i])));
  for (let i = 0; i < 4; i++) out.push(F.mul(pre[PRE.CST], F.sub(nxt[COL.COM + i], cur[COL.COM + i])));
  // Path bit and sibling constant within a Merkle block (5)
  out.push(F.mul(pre[PRE.BITC], F.sub(nxt[COL.BIT], cur[COL.BIT])));
  for (let i = 0; i < 4; i++) out.push(F.mul(pre[PRE.BITC], F.sub(nxt[COL.SIB + i], cur[COL.SIB + i])));
  // Path bit boolean (1)
  out.push(F.mul(pre[PRE.BOOL], F.mul(cur[COL.BIT], F.sub(cur[COL.BIT], one))));
  // Precommitment digest copied into the commitment input (4)
  for (let i = 0; i < 4; i++) out.push(F.mul(pre[PRE.COPY_PC], F.sub(nxt[i], cur[i])));
  // Nullifier copied into the nullifier hash input, zero padding (8)
  for (let i = 0; i < 4; i++) out.push(F.mul(pre[PRE.COPY_NUL], F.sub(nxt[i], cur[COL.NUL + i])));
  for (let i = 0; i < 4; i++) out.push(F.mul(pre[PRE.COPY_NUL], nxt[4 + i]));
  // Merkle mux: left = b ? sibling : source, right = b ? source : sibling (8 + 8)
  const mux = (sel: V, src: (i: number) => V) => {
    const b = nxt[COL.BIT];
    for (let i = 0; i < 4; i++) {
      const sb = nxt[COL.SIB + i], sr = src(i);
      out.push(F.mul(sel, F.sub(F.sub(nxt[i], sr), F.mul(b, F.sub(sb, sr)))));
    }
    for (let i = 0; i < 4; i++) {
      const sb = nxt[COL.SIB + i], sr = src(i);
      out.push(F.mul(sel, F.sub(F.sub(nxt[4 + i], sb), F.mul(b, F.sub(sr, sb)))));
    }
  };
  mux(pre[PRE.LEAF_MUX], (i) => cur[COL.COM + i]);
  mux(pre[PRE.INNER_MUX], (i) => cur[i]);
  // Boundaries (24): row 0 nullifier, row 32 value limbs, row 63 commitment, row 95 nullifier hash,
  // row 223 state root, row 351 association root
  for (let i = 0; i < 4; i++) out.push(F.sub(cur[i], cur[COL.NUL + i]));
  for (let i = 0; i < 4; i++) out.push(F.sub(cur[4 + i], F.c(pub.value[i])));
  for (let i = 0; i < 4; i++) out.push(F.sub(cur[i], cur[COL.COM + i]));
  for (let i = 0; i < 4; i++) out.push(F.sub(cur[i], F.c(pub.nullifierHash[i])));
  for (let i = 0; i < 4; i++) out.push(F.sub(cur[i], F.c(pub.stateRoot[i])));
  for (let i = 0; i < 4; i++) out.push(F.sub(cur[i], F.c(pub.aspRoot[i])));
  if (out.length !== NUM_CONSTRAINTS) throw new Error("constraint count " + out.length);
  return out;
}

// ---------------------------------------------------------------- trace
function setBlock(rows: bigint[][], k: number, input: bigint[]): bigint[] {
  const st = blockStart(k);
  let state = input.slice();
  for (let j = 0; j < T; j++) rows[st][j] = state[j];
  state = externalLayer(BASE, state);
  for (let r = 1; r <= ROUNDS; r++) {
    const row = rows[st + r];
    for (let j = 0; j < T; j++) row[j] = state[j];
    const rc = roundConstants(r);
    const lanes = isFullRound(r) ? T : 1;
    for (let j = 0; j < lanes; j++) {
      const x = add(state[j], rc[j]);
      row[COL.SBOX + j] = mul(mul(x, x), x);
    }
    state = applyRound(state, r);
  }
  for (let j = 0; j < T; j++) rows[st + 31][j] = state[j];
  return state;
}

function muxInput(src: Digest, sib: Digest, bit: number): bigint[] {
  return hashInput(bit === 0 ? [...src, ...sib] : [...sib, ...src], TAG.MERKLE_NODE);
}

/** Returns trace rows (TRACE_LEN x WIDTH). Throws if the witness does not satisfy the statement. */
export function buildTrace(stmt: Statement, w: Witness): bigint[][] {
  const pub = publicLimbs(stmt);
  if (!pub) throw new Error("statement is not a valid v2 statement");
  if (w.statePath.siblings.length !== TREE_DEPTH || w.aspPath.siblings.length !== TREE_DEPTH) throw new Error("bad path depth");
  for (const b of [...w.statePath.bits, ...w.aspPath.bits]) if (b !== 0 && b !== 1) throw new Error("path bit not boolean");
  const limbs = valueLimbs(w.value);
  if (!limbs) throw new Error("value must be below 2^128");
  const rows: bigint[][] = Array.from({ length: TRACE_LEN }, () => new Array<bigint>(WIDTH).fill(0n));
  const nul = w.nullifier.map((v) => v % P) as Digest;
  const sec = w.secret.map((v) => v % P) as Digest;
  const out0 = setBlock(rows, 0, hashInput([...nul, ...sec], TAG.PRECOMMITMENT));
  const pc = out0.slice(0, 4) as Digest;
  const out1 = setBlock(rows, 1, hashInput([...pc, ...limbs], TAG.COMMITMENT));
  const com = out1.slice(0, 4) as Digest;
  setBlock(rows, 2, hashInput([...nul, 0n, 0n, 0n, 0n], TAG.NULLIFIER_HASH));
  const tree = (first: number, path: Path) => {
    let src: Digest = com;
    for (let l = 0; l < TREE_DEPTH; l++) {
      const k = first + l;
      const sib = path.siblings[l].map((v) => v % P) as Digest;
      for (let o = 0; o < BLOCK; o++) {
        rows[blockStart(k) + o][COL.BIT] = BigInt(path.bits[l]);
        for (let i = 0; i < 4; i++) rows[blockStart(k) + o][COL.SIB + i] = sib[i];
      }
      src = setBlock(rows, k, muxInput(src, sib, path.bits[l])).slice(0, 4) as Digest;
    }
  };
  tree(3, w.statePath);
  tree(7, w.aspPath);
  for (let r = 0; r <= LAST_ROW; r++) {
    for (let i = 0; i < 4; i++) {
      rows[r][COL.NUL + i] = nul[i];
      rows[r][COL.COM + i] = com[i];
    }
  }
  // padding rows 352..511 stay zero
  const errs = checkTrace(rows, stmt);
  if (errs.length) throw new Error("witness does not satisfy statement: " + errs.slice(0, 4).join("; "));
  return rows;
}

/** Direct constraint check on the trace domain. Returns the list of violated (row, constraint) pairs. */
export function checkTrace(rows: bigint[][], stmt: Statement): string[] {
  const pub = publicLimbs(stmt);
  if (!pub) return ["statement"];
  const pre = preprocessedRows();
  const e: string[] = [];
  for (let i = 0; i < TRACE_LEN; i++) {
    const n = constraintNumerators(BASE_ALG, rows[i], rows[(i + 1) % TRACE_LEN], pre[i], pub);
    for (let c = 0; c < NUM_TRANSITION; c++) if (n[c] !== 0n) e.push(`row ${i} transition ${c}`);
    BOUNDARY_ROWS.forEach((row, b) => {
      if (row !== i) return;
      for (let c = 0; c < 4; c++) if (n[NUM_TRANSITION + 4 * b + c] !== 0n) e.push(`row ${i} boundary ${4 * b + c}`);
    });
  }
  return e;
}


