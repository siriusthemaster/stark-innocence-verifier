import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { demoInstance, MAX_VALUE, COL, WIDTH, PRE_WIDTH, type Statement } from "../src/air.ts";
import {
  prove, proveBatch, encodeProof, decodeProof, verifyDetailed, verifyProofBytes, proofLength, oodCount,
  preprocessed, ldePoints, capRoot, MerkleTree, OP, D, HALF, CAP_SIZE, NUM_QUERIES, GRINDING_BITS, FRI_FOLDS,
  FINAL_DEGREE, MAX_BATCH, PARAM_ID, CHUNKS, FRI_LAYERS, CAP_HEIGHT,
} from "../src/stark.ts";
import { P, hex, keccak256, u64be, bytesToBig, mul, pow, sub } from "../src/field.ts";
// @ts-ignore plain ESM estimator without type declarations
import { V2_BASE, v2ProofBytes } from "../../scripts/v2-estimate.mjs";

const one = demoInstance(2, 1002n);
const proof1 = encodeProof(prove(one.statement, one.witness));
const trio = [1, 2, 3].map((s) => demoInstance(s, BigInt(10 + s)));
const proof3 = encodeProof(proveBatch(trio.map((i) => i.statement), trio.map((i) => i.witness)));

/** Byte offsets of the sections of an encoded proof. */
function layout(batch: number) {
  const capsEnd = 6 + 32 * CAP_SIZE * (2 + FRI_LAYERS);
  const oodEnd = capsEnd + 16 * oodCount(batch);
  const finalEnd = oodEnd + 16 * FINAL_DEGREE;
  const queries = finalEnd + 8;
  const path = (11 - CAP_HEIGHT) * 32;
  const traceLeaf = 8 * 2 * WIDTH * batch;
  const preStart = queries + traceLeaf + path;
  const quotStart = preStart + 8 * 2 * PRE_WIDTH + path;
  const fri1Start = quotStart + 8 * 4 * CHUNKS + path;
  return { capsEnd, oodEnd, finalEnd, nonce: oodEnd + 16 * FINAL_DEGREE, queries, traceLeaf, preStart, quotStart, fri1Start };
}
function flip(b: Uint8Array, off: number, mask = 0x01): Uint8Array {
  const c = b.slice();
  c[off] ^= mask;
  return c;
}
const reason = (b: Uint8Array, s: Statement[]) => verifyDetailed(b, s).reason;

test("parameters are the SIV2-A set", () => {
  assert.equal(PARAM_ID, 1);
  assert.equal(D, 4096);
  assert.equal(NUM_QUERIES, 32);
  assert.equal(GRINDING_BITS, 20);
  assert.equal(FRI_FOLDS, 6);
  assert.equal(FINAL_DEGREE, 8);
  assert.equal(MAX_BATCH, 3);
  // absorb and squeeze op tags never share an encoding
  const absorbs = [OP.BATCH, OP.STATEMENT, OP.CAP, OP.EXT_VALUES, OP.FINAL_POLY, OP.NONCE];
  const squeezes = [OP.SQUEEZE_EXT, OP.SQUEEZE_INDEX, OP.GRIND];
  assert.equal(new Set([...absorbs, ...squeezes]).size, 9);
  for (const a of absorbs) assert.ok(a < 0x80);
  for (const s of squeezes) assert.ok(s >= 0x80);
});

test("proof sizes equal the estimator byte model", () => {
  for (let b = 1; b <= MAX_BATCH; b++) assert.equal(proofLength(b), v2ProofBytes(V2_BASE, b).total, "batch " + b);
  assert.deepEqual([1, 2, 3].map(proofLength), [87806, 107934, 128062]);
  assert.equal(proof1.length, 87806);
  assert.equal(proof3.length, 128062);
});

test("honest single and batch proofs verify", () => {
  assert.deepEqual(verifyDetailed(proof1, [one.statement]), { ok: true, reason: "ok" });
  assert.deepEqual(verifyDetailed(proof3, trio.map((i) => i.statement)), { ok: true, reason: "ok" });
  const two = trio.slice(0, 2);
  const proof2 = encodeProof(proveBatch(two.map((i) => i.statement), two.map((i) => i.witness)));
  assert.equal(proof2.length, 107934);
  assert.equal(verifyProofBytes(proof2, two.map((i) => i.statement)), true);
});

test("statement mutations are rejected", () => {
  for (const k of ["stateRoot", "aspRoot", "nullifierHash", "withdrawnValue", "contextHash"] as const) {
    assert.equal(verifyProofBytes(proof1, [{ ...one.statement, [k]: one.statement[k] ^ 1n }]), false, k);
    assert.equal(verifyProofBytes(proof1, [{ ...one.statement, [k]: one.statement[k] ^ (1n << 130n) }]), false, k + " high");
  }
  // the whole 256-bit contextHash is bound, not a residue
  assert.equal(verifyProofBytes(proof1, [{ ...one.statement, contextHash: one.statement.contextHash + P }]), false);
  assert.equal(reason(proof1, [{ ...one.statement, withdrawnValue: MAX_VALUE }]), "statement");
  assert.equal(reason(proof1, [{ ...one.statement, stateRoot: (one.statement.stateRoot & ~0xffffffffffffffffn) | P }]), "statement");
});

test("batch order and size are bound", () => {
  const s = trio.map((i) => i.statement);
  assert.equal(verifyProofBytes(proof3, [s[1], s[0], s[2]]), false);
  assert.equal(reason(proof3, s.slice(0, 2)), "batch size mismatch");
  assert.throws(() => proveBatch([...s, s[0]], [...trio.map((i) => i.witness), trio[0].witness]), /batch size/);
  const four = proof3.slice();
  four[5] = 4;
  assert.equal(reason(four, [...s, s[0]]), "bad batch");
});

test("tampered proofs are rejected", () => {
  const s = [one.statement];
  const L = layout(1);
  assert.equal(reason(flip(proof1, 6), s), "ali", "trace cap");
  assert.equal(reason(flip(proof1, 6 + 32 * CAP_SIZE + 5), s), "ali", "quotient cap");
  assert.equal(reason(flip(proof1, L.capsEnd + 7), s), "ali", "out-of-domain value");
  assert.equal(verifyProofBytes(flip(proof1, 6 + 32 * CAP_SIZE * 2 + 3), s), false, "fri cap");
  assert.equal(verifyProofBytes(flip(proof1, L.oodEnd + 15), s), false, "final polynomial");
  assert.equal(reason(flip(proof1, L.queries + 7), s), "merkle trace", "trace leaf");
  assert.equal(reason(flip(proof1, L.queries + L.traceLeaf), s), "merkle trace", "trace path");
  assert.equal(reason(flip(proof1, L.preStart + 7), s), "merkle preprocessed", "preprocessed leaf");
  assert.equal(reason(flip(proof1, L.quotStart + 7), s), "merkle quotient", "quotient leaf");
  assert.equal(reason(flip(proof1, L.fri1Start + 7), s), "merkle fri 1", "fri leaf");
  assert.equal(reason(flip(proof1, proof1.length - 1), s), "merkle fri 5", "last path node");
  for (const off of [0, 1, 2, 3, 4, 100, 5000, 40000]) assert.equal(verifyProofBytes(flip(proof1, off), s), false, "offset " + off);
  assert.equal(reason(proof1.slice(0, proof1.length - 1), s), "length");
  const trail = new Uint8Array(proof1.length + 1);
  trail.set(proof1);
  assert.equal(reason(trail, s), "length");
  const id = proof1.slice();
  id[4] = 2;
  assert.equal(reason(id, s), "unknown parameter set");
  // a non-canonical element (>= p) is rejected while parsing
  const nc = proof1.slice();
  nc.set(u64be(P), L.queries);
  assert.equal(reason(nc, s), "non-canonical field element");
});

test("the batch proof rejects a tampered byte in its last query", () => {
  const bad = flip(proof3, proof3.length - 5, 0x02);
  assert.equal(verifyProofBytes(bad, trio.map((i) => i.statement)), false);
});

test("a trace column that is not low degree is rejected by FRI", () => {
  const s = [one.statement];
  const xs = ldePoints();
  const rnd = (i: number) => bytesToBig(keccak256(u64be(BigInt(i)))) % P;
  const cases: [string, (lde: bigint[][]) => void][] = [
    // random values on the whole LDE domain for an S-box register column
    ["random column", (lde) => { for (let j = 0; j < D; j++) lde[COL.SBOX + 5][j] = rnd(j); }],
    // agrees with the trace on all 512 rows (padding rows included), but has degree 2N: T + Z_H(x) x^N
    ["Z_H multiple", (lde) => {
      for (let j = 0; j < D; j++) {
        const xN = pow(xs[j], 512n);
        lde[COL.BIT][j] = (lde[COL.BIT][j] + mul(sub(xN, 1n), xN)) % P;
      }
    }],
    // a single LDE point of a sibling column
    ["one point", (lde) => { lde[COL.SIB + 1][1234] = (lde[COL.SIB + 1][1234] + 1n) % P; }],
  ];
  for (const [name, tamper] of cases) {
    const bad = encodeProof(prove(one.statement, one.witness, { tamperTraceLde: tamper, allowInvalid: true }));
    const r = reason(bad, s);
    assert.match(r, /^fri /, name + ": " + r);
  }
});

test("grinding below the target is rejected", () => {
  const weak = encodeProof(prove(one.statement, one.witness, { weakGrindingBits: 8 }));
  assert.equal(reason(weak, [one.statement]), "grinding");
  const L = layout(1);
  assert.equal(reason(flip(proof1, L.nonce + 7), [one.statement]), "grinding");
  assert.equal(reason(flip(proof1, L.nonce), [one.statement]), "grinding");
});

test("v1 proofs are rejected explicitly", () => {
  const v1 = JSON.parse(readFileSync(new URL("../../contracts/test/fixtures/stark_proofs.json", import.meta.url), "utf8"));
  const toStmt = (a: string[]) => ({
    stateRoot: BigInt(a[0]), aspRoot: BigInt(a[1]), nullifierHash: BigInt(a[2]), withdrawnValue: BigInt(a[3]), contextHash: BigInt(a[4]),
  });
  const v1single = Uint8Array.from(Buffer.from(v1.single.proof.slice(2), "hex"));
  assert.equal(hex(v1single.subarray(0, 4)), "0x53495631");
  assert.equal(reason(v1single, [toStmt(v1.single.statement)]), "v1 proof format is not supported");
  const v1batch = Uint8Array.from(Buffer.from(v1.batch.proof.slice(2), "hex"));
  assert.equal(reason(v1batch, v1.batch.statements.map(toStmt)), "v1 proof format is not supported");
  // a v2 body behind a v1 magic is also rejected
  const relabel = proof1.slice();
  relabel[3] = 0x31;
  assert.equal(reason(relabel, [one.statement]), "v1 proof format is not supported");
  assert.throws(() => decodeProof(v1single), /v1 proof format/);
});

test("encoding round trip and deterministic proofs", () => {
  assert.equal(hex(encodeProof(decodeProof(proof1))), hex(proof1));
  assert.equal(hex(encodeProof(prove(one.statement, one.witness))), hex(proof1));
});

test("Merkle caps: 16 nodes under the root, paths shortened by the cap height", () => {
  const pre = preprocessed();
  assert.equal(pre.tree.cap.length, CAP_SIZE);
  assert.equal(hex(capRoot(pre.tree.cap)), hex(pre.tree.root));
  assert.equal(pre.tree.path(0).length, Math.log2(HALF) - CAP_HEIGHT);
  const t = new MerkleTree(Array.from({ length: 64 }, (_, i) => [BigInt(i)]));
  assert.equal(t.path(5).length, 2);
});
