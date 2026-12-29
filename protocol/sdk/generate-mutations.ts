// Deterministic mutation vectors over the v2 (SIV2-A) fixtures, with the SDK verdict for each.
//
//   node --experimental-transform-types generate-mutations.ts           writes the vector file
//   node --experimental-transform-types generate-mutations.ts --check   regenerates and fails on any difference
//
// The Solidity verifier test (StarkV2Agreement.t.sol) applies every vector to the same fixture and requires
// the Solidity verdict to equal the SDK verdict recorded here.
//
// A second file holds adversarial proofs made with the test-only prover hooks: committed trace columns that
// are not low degree (all Merkle openings and the AIR check at z stay consistent, so only FRI rejects) and a
// grinding nonce below the target. They are rejection vectors only.
//
// Vector operations (fields op, a, b, c):
//   0 xor:        proof[a] ^= b
//   1 set word:   proof[a .. a + 8] = u64be(b)
//   2 truncate:   proof = proof[0 .. a]
//   3 append:     proof = proof || a zero bytes
//   4 statement:  statements[a][b] = c
//   5 add:        statements[a][b] += c (mod 2^256)
//   6 swap:       swap statements a and b
//   7 drop:       keep only the first a statements
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { type Statement } from "./src/air.ts";
import { verifyDetailed, prove, encodeProof, ldePoints, D, oodCount, CAP_SIZE, FRI_LAYERS, NUM_QUERIES, FINAL_DEGREE, proofLength } from "./src/stark.ts";
import { WIDTH, PRE_WIDTH, COL, demoInstance, statementArray } from "./src/air.ts";
import { P, u64be, keccak256, bytesToBig, pow, mul, sub, hex } from "./src/field.ts";

const FIXTURES = new URL("../contracts/test/fixtures/stark_v2_proofs.json", import.meta.url).pathname;
export const MUTATIONS_PATH = new URL("../contracts/test/fixtures/stark_v2_mutations.json", import.meta.url).pathname;
export const ADVERSARIAL_PATH = new URL("../contracts/test/fixtures/stark_v2_adversarial.json", import.meta.url).pathname;

const WORD = 1n << 256n;
const TARGETS = ["single", "batch2", "batch3", "sweep"] as const;

interface Vector {
  name: string;
  target: number;
  op: number;
  a: bigint;
  b: bigint;
  c: bigint;
}

function fromHex(h: string): Uint8Array {
  return Uint8Array.from(Buffer.from(h.slice(2), "hex"));
}

function toStatement(row: string[]): Statement {
  const v = row.map((x) => BigInt(x));
  return { stateRoot: v[0], aspRoot: v[1], nullifierHash: v[2], withdrawnValue: v[3], contextHash: v[4] };
}

function loadTargets(): { proof: Uint8Array; statements: bigint[][] }[] {
  const j = JSON.parse(readFileSync(FIXTURES, "utf8"));
  return TARGETS.map((t) => {
    const f = j[t];
    const rows: string[][] = f.statements ?? [f.statement];
    return { proof: fromHex(f.proof), statements: rows.map((r) => r.map(BigInt)) };
  });
}

function apply(v: Vector, proof: Uint8Array, statements: bigint[][]): { proof: Uint8Array; statements: bigint[][] } {
  let p = proof.slice();
  const s = statements.map((r) => r.slice());
  const a = Number(v.a);
  const b = Number(v.b);
  switch (v.op) {
    case 0:
      p[a] ^= b;
      break;
    case 1:
      p.set(u64be(v.b), a);
      break;
    case 2:
      p = p.slice(0, a);
      break;
    case 3: {
      const q = new Uint8Array(p.length + a);
      q.set(p, 0);
      p = q;
      break;
    }
    case 4:
      s[a][b] = v.c;
      break;
    case 5:
      s[a][b] = (s[a][b] + v.c) % WORD;
      break;
    case 6:
      [s[a], s[b]] = [s[b], s[a]];
      break;
    case 7:
      s.length = a;
      break;
    default:
      throw new Error("op");
  }
  return { proof: p, statements: s };
}

/** Byte offsets of every proof section for a batch size (same layout as the Solidity constants). */
function layout(batch: number) {
  const w = WIDTH * batch;
  const caps = 6;
  const ood = caps + 32 * CAP_SIZE * (2 + FRI_LAYERS);
  const fin = ood + 16 * oodCount(batch);
  const nonce = fin + 16 * FINAL_DEGREE;
  const q0 = nonce + 8;
  const qlen = (proofLength(batch) - q0) / NUM_QUERIES;
  const trace = 0;
  const tracePath = 16 * w;
  const pre = tracePath + 224;
  const prePath = pre + 16 * PRE_WIDTH;
  const quot = prePath + 224;
  const quotPath = quot + 96;
  const fri: { vals: number; path: number }[] = [];
  let o = quotPath + 224;
  for (let f = 0; f < FRI_LAYERS; f++) {
    fri.push({ vals: o, path: o + 32 });
    o += 32 + 32 * (6 - f);
  }
  if (o !== qlen) throw new Error("layout");
  return { w, caps, ood, fin, nonce, q0, qlen, trace, tracePath, pre, prePath, quot, quotPath, fri };
}

function readU64(p: Uint8Array, o: number): bigint {
  let v = 0n;
  for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(p[o + i]);
  return v;
}

function vectors(targets: { proof: Uint8Array }[]): Vector[] {
  const out: Vector[] = [];
  const add = (name: string, target: number, op: number, a: number | bigint, b: number | bigint = 0, c: bigint = 0n) =>
    out.push({ name, target, op, a: BigInt(a), b: BigInt(b), c });

  // unmodified fixtures
  TARGETS.forEach((t, i) => add(t + " unmodified", i, 0, 0, 0));

  // single proof: every section, first and last query and one in the middle
  const L = layout(1);
  const single = targets[0].proof;
  for (let k = 0; k < 6; k++) add(`header byte ${k}`, 0, 0, k, 0x01);
  add("magic set to SIV1", 0, 0, 3, 0x32 ^ 0x31);
  add("parameter set 0x02", 0, 0, 4, 0x03);
  add("batch byte 2 on a single proof", 0, 0, 5, 0x03);
  const capNames = ["trace", "quotient", "fri 1", "fri 2", "fri 3", "fri 4", "fri 5"];
  capNames.forEach((n, t) => {
    add(`${n} cap node 0`, 0, 0, L.caps + 512 * t, 0x80);
    add(`${n} cap node 15 last byte`, 0, 0, L.caps + 512 * t + 511, 0x01);
  });
  const oodGroups: [string, number][] = [
    ["trace at z", 0],
    ["trace at z last column", L.w - 1],
    ["trace at g z", L.w],
    ["preprocessed at z", 2 * L.w],
    ["preprocessed at z round constant", 2 * L.w + 10],
    ["composition chunk 0", 2 * L.w + PRE_WIDTH],
    ["composition chunk 2", 2 * L.w + PRE_WIDTH + 2],
  ];
  for (const [n, k] of oodGroups) {
    add(`ood ${n} c0`, 0, 0, L.ood + 16 * k + 7, 0x01);
    add(`ood ${n} c1`, 0, 0, L.ood + 16 * k + 15, 0x01);
  }
  for (const k of [0, 7]) add(`final polynomial coefficient ${k}`, 0, 0, L.fin + 16 * k + 7, 0x01);
  add("final polynomial coefficient 7 c1", 0, 0, L.fin + 16 * 7 + 15, 0x01);
  add("grinding nonce low bit", 0, 0, L.nonce + 7, 0x01);
  add("grinding nonce high byte", 0, 0, L.nonce, 0x80);
  for (const q of [0, 17, NUM_QUERIES - 1]) {
    const b = L.q0 + q * L.qlen;
    add(`query ${q} trace value at x`, 0, 0, b + L.trace + 7, 0x01);
    add(`query ${q} trace value at -x`, 0, 0, b + L.trace + 8 * L.w + 7, 0x01);
    add(`query ${q} trace path node 0`, 0, 0, b + L.tracePath, 0x01);
    add(`query ${q} trace path node 6`, 0, 0, b + L.tracePath + 6 * 32 + 31, 0x01);
    add(`query ${q} preprocessed value`, 0, 0, b + L.pre + 7, 0x01);
    add(`query ${q} preprocessed value at -x`, 0, 0, b + L.pre + 8 * PRE_WIDTH + 7, 0x01);
    add(`query ${q} preprocessed path`, 0, 0, b + L.prePath + 31, 0x01);
    add(`query ${q} quotient value`, 0, 0, b + L.quot + 7, 0x01);
    add(`query ${q} quotient value at -x c1`, 0, 0, b + L.quot + 48 + 15, 0x01);
    add(`query ${q} quotient path`, 0, 0, b + L.quotPath + 31, 0x01);
    for (let f = 0; f < FRI_LAYERS; f++) {
      add(`query ${q} fri ${f + 1} value a`, 0, 0, b + L.fri[f].vals + 7, 0x01);
      add(`query ${q} fri ${f + 1} value b c1`, 0, 0, b + L.fri[f].vals + 31, 0x01);
      add(`query ${q} fri ${f + 1} path`, 0, 0, b + L.fri[f].path, 0x01);
    }
  }

  // non-canonical field elements: p, 2^64 - 1, and v + p (same residue) where v + p < 2^64
  const nonCanonical = (name: string, off: number) => {
    add(`${name} set to p`, 0, 1, off, P);
    add(`${name} set to 2^64 - 1`, 0, 1, off, (1n << 64n) - 1n);
    const v = readU64(single, off);
    if (v + P < 1n << 64n) add(`${name} replaced by v + p`, 0, 1, off, v + P);
  };
  nonCanonical("ood trace at z c0", L.ood);
  nonCanonical("ood composition chunk 2 c1", L.ood + 16 * (2 * L.w + PRE_WIDTH + 2) + 8);
  nonCanonical("final polynomial coefficient 0 c0", L.fin);
  const b0 = L.q0;
  nonCanonical("query 0 trace value", b0 + L.trace);
  nonCanonical("query 0 preprocessed value", b0 + L.pre);
  nonCanonical("query 0 quotient value", b0 + L.quot);
  nonCanonical("query 0 fri 1 value", b0 + L.fri[0].vals);
  nonCanonical("query 0 fri 5 value", b0 + L.fri[4].vals + 24);

  // length
  add("truncated by one byte", 0, 2, single.length - 1);
  add("truncated to header", 0, 2, 6);
  add("empty proof", 0, 2, 0);
  add("one trailing zero byte", 0, 3, 1);
  add("32 trailing zero bytes", 0, 3, 32);

  // statements of the single proof
  for (let j = 0; j < 5; j++) add(`statement field ${j} plus one`, 0, 5, 0, j, 1n);
  add("contextHash high bit", 0, 5, 0, 4, 1n << 255n);
  for (const j of [0, 1, 2]) {
    add(`statement field ${j} limb 0 set to p`, 0, 4, 0, j, P);
  }
  add("statement nullifierHash limb 3 set to p", 0, 4, 0, 2, P << 192n);
  add("withdrawnValue set to 2^128", 0, 4, 0, 3, 1n << 128n);

  // batches
  add("batch2 statements swapped", 1, 6, 0, 1);
  add("batch3 statements 1 and 2 swapped", 2, 6, 1, 2);
  add("batch3 proof with two statements", 2, 7, 2);
  add("batch2 proof with one statement", 1, 7, 1);
  add("batch3 statement 2 nullifierHash plus one", 2, 5, 2, 2, 1n);
  add("batch3 statement 1 contextHash plus one", 2, 5, 1, 4, 1n);
  const L3 = layout(3);
  add("batch3 trace value of statement 2 at x", 2, 0, L3.q0 + 8 * (2 * WIDTH) + 7, 0x01);
  add("batch3 last byte", 2, 0, proofLength(3) - 1, 0x01);
  add("batch2 truncated by one byte", 1, 2, proofLength(2) - 1);

  // sweep
  add("sweep contextHash plus one", 3, 5, 0, 4, 1n);
  add("sweep contextHash set to zero", 3, 4, 0, 4, 0n);
  return out;
}

export function buildMutations(): string {
  const targets = loadTargets();
  const vs = vectors(targets);
  const expect: number[] = [];
  const reasons: string[] = [];
  for (const v of vs) {
    const t = targets[v.target];
    const m = apply(v, t.proof, t.statements);
    const r = verifyDetailed(m.proof, m.statements.map((row) => toStatement(row.map(String))));
    expect.push(r.ok ? 1 : 0);
    reasons.push(r.reason);
  }
  const out = {
    count: vs.length,
    name: vs.map((v) => v.name),
    target: vs.map((v) => v.target),
    op: vs.map((v) => v.op),
    a: vs.map((v) => v.a.toString()),
    b: vs.map((v) => v.b.toString()),
    c: vs.map((v) => v.c.toString()),
    sdkAccepts: expect,
    sdkReason: reasons,
  };
  return JSON.stringify(out, null, 2) + "\n";
}

/** Adversarial proofs for the single fixture statement (same instance as the single fixture). */
export function buildAdversarial(): string {
  const one = demoInstance(1, 1001n);
  const xs = ldePoints();
  const rnd = (i: number) => bytesToBig(keccak256(u64be(BigInt(i)))) % P;
  const cases: [string, Parameters<typeof prove>[2]][] = [
    ["random S-box register column", { allowInvalid: true, tamperTraceLde: (lde) => {
      for (let j = 0; j < D; j++) lde[COL.SBOX + 5][j] = rnd(j);
    } }],
    ["column equal to the trace on all rows but of degree 2N", { allowInvalid: true, tamperTraceLde: (lde) => {
      for (let j = 0; j < D; j++) lde[COL.BIT][j] = (lde[COL.BIT][j] + mul(sub(pow(xs[j], 512n), 1n), pow(xs[j], 512n))) % P;
    } }],
    ["one changed LDE point", { allowInvalid: true, tamperTraceLde: (lde) => {
      lde[COL.SIB + 1][1234] = (lde[COL.SIB + 1][1234] + 1n) % P;
    } }],
    ["grinding nonce with 8 to 19 leading zero bits", { weakGrindingBits: 8 }],
  ];
  const names: string[] = [];
  const proofs: string[] = [];
  const accepts: number[] = [];
  const reasons: string[] = [];
  for (const [name, opts] of cases) {
    const proof = encodeProof(prove(one.statement, one.witness, opts));
    const r = verifyDetailed(proof, [one.statement]);
    names.push(name);
    proofs.push(hex(proof));
    accepts.push(r.ok ? 1 : 0);
    reasons.push(r.reason);
  }
  const out = {
    statement: statementArray(one.statement).map(String),
    count: cases.length,
    name: names,
    proof: proofs,
    sdkAccepts: accepts,
    sdkReason: reasons,
  };
  return JSON.stringify(out, null, 2) + "\n";
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const files: [string, string][] = [
    [MUTATIONS_PATH, buildMutations()],
    [ADVERSARIAL_PATH, buildAdversarial()],
  ];
  for (const [path, json] of files) {
    const j = JSON.parse(json);
    const accepted = j.sdkAccepts.filter((x: number) => x === 1).length;
    if (process.argv.includes("--check")) {
      if (!existsSync(path) || readFileSync(path, "utf8") !== json) {
        console.error("vector check failed: regenerated vectors differ from " + path);
        process.exit(1);
      }
      console.log(`vector check passed: ${path} (${j.count} vectors, ${accepted} accepted by the SDK)`);
    } else {
      writeFileSync(path, json);
      console.log(`wrote ${path}: ${j.count} vectors, ${accepted} accepted by the SDK`);
    }
  }
}
