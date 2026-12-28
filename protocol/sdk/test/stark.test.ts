import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { demoInstance, buildTrace, checkTrace, statementArray, TRACE_LEN, BLOWUP, NUM_QUERIES } from "../src/air.ts";
import {
  prove, proveBatch, encodeProof, decodeProof, verifyProofBytes, preprocessed, FRI_FOLDS,
} from "../src/stark.ts";
import { hex } from "../src/field.ts";

const P = (1n << 64n) - (1n << 32n) + 1n;

test("parameters are compact", () => {
  assert.ok(TRACE_LEN >= 64 && TRACE_LEN <= 256);
  assert.ok(BLOWUP >= 4 && BLOWUP <= 8);
  assert.equal(NUM_QUERIES, 32);
  assert.equal(FRI_FOLDS, 9);
});

test("honest witness satisfies AIR and bad witness does not", () => {
  const { statement, witness } = demoInstance(1, 1001n);
  const rows = buildTrace(statement, witness);
  assert.deepEqual(checkTrace(rows, statement), []);
  assert.throws(() => buildTrace({ ...statement, nullifierHash: statement.nullifierHash + 1n }, witness));
  assert.throws(() => buildTrace({ ...statement, withdrawnValue: statement.withdrawnValue + 1n }, witness));
  assert.throws(() => buildTrace(statement, { ...witness, secret: witness.secret + 1n }));
});

test("single proof verifies and rejects statement mutations", () => {
  const { statement, witness } = demoInstance(2, 1002n);
  const t0 = performance.now();
  const proof = encodeProof(prove(statement, witness));
  const proveMs = performance.now() - t0;
  assert.ok(proveMs < 2000, "prove ms " + proveMs);
  assert.equal(verifyProofBytes(proof, [statement]), true);
  for (const k of ["stateRoot", "aspRoot", "nullifierHash", "withdrawnValue", "contextHash"] as const) {
    assert.equal(verifyProofBytes(proof, [{ ...statement, [k]: statement[k] + 1n }]), false, k);
  }
});

test("full-width contextHash is bound", () => {
  const ctx = (1n << 200n) + 12345n;
  const { statement, witness } = demoInstance(4, ctx);
  const proof = encodeProof(prove(statement, witness));
  assert.equal(verifyProofBytes(proof, [statement]), true);
  assert.equal(verifyProofBytes(proof, [{ ...statement, contextHash: ctx + P }]), false);
  assert.equal(verifyProofBytes(proof, [{ ...statement, contextHash: ctx + 1n }]), false);
});

test("tampered proof bytes are rejected", () => {
  const { statement, witness } = demoInstance(6, 1006n);
  const proof = encodeProof(prove(statement, witness));
  for (const off of [0, 10, 100, 400, 1000, proof.length - 1]) {
    const bad = proof.slice();
    bad[off] ^= 0x01;
    assert.equal(verifyProofBytes(bad, [statement]), false, "offset " + off);
  }
  assert.equal(verifyProofBytes(proof.slice(0, proof.length - 1), [statement]), false);
  const trail = new Uint8Array(proof.length + 1);
  trail.set(proof);
  assert.equal(verifyProofBytes(trail, [statement]), false);
});

test("batch proof verifies in order only", () => {
  const a = demoInstance(1, 11n);
  const b = demoInstance(2, 22n);
  const c = demoInstance(3, 33n);
  const t0 = performance.now();
  const proof = encodeProof(proveBatch([a.statement, b.statement, c.statement], [a.witness, b.witness, c.witness]));
  assert.ok(performance.now() - t0 < 2000);
  assert.equal(verifyProofBytes(proof, [a.statement, b.statement, c.statement]), true);
  assert.equal(verifyProofBytes(proof, [b.statement, a.statement, c.statement]), false);
  assert.equal(verifyProofBytes(proof, [a.statement, b.statement]), false);
  const bad = proof.slice();
  bad[bad.length - 5] ^= 0x02;
  assert.equal(verifyProofBytes(bad, [a.statement, b.statement, c.statement]), false);
});

test("proof encoding round trip", () => {
  const { statement, witness } = demoInstance(7, 1007n);
  const proof = encodeProof(prove(statement, witness));
  const again = encodeProof(decodeProof(proof));
  assert.equal(hex(again), hex(proof));
});

test("fixtures match Solidity fixture file", () => {
  const json = JSON.parse(readFileSync("../contracts/test/fixtures/stark_proofs.json", "utf8"));
  const toStmt = (a: string[]) => ({
    stateRoot: BigInt(a[0]), aspRoot: BigInt(a[1]), nullifierHash: BigInt(a[2]), withdrawnValue: BigInt(a[3]), contextHash: BigInt(a[4]),
  });
  const single = Uint8Array.from(Buffer.from(json.single.proof.slice(2), "hex"));
  assert.equal(verifyProofBytes(single, [toStmt(json.single.statement)]), true);
  const batch = Uint8Array.from(Buffer.from(json.batch.proof.slice(2), "hex"));
  assert.equal(verifyProofBytes(batch, json.batch.statements.map(toStmt)), true);
  const sweep = Uint8Array.from(Buffer.from(json.sweep.proof.slice(2), "hex"));
  assert.equal(verifyProofBytes(sweep, [toStmt(json.sweep.statement)]), true);
  assert.equal(hex(preprocessed().tree.root), "0x4ee47980f7731e203bfe20be1d074c46ca13c693966a3994d3e35136d817b125");
  void statementArray;
});

test("deterministic proofs", () => {
  const { statement, witness } = demoInstance(8, 1008n);
  const p1 = encodeProof(prove(statement, witness));
  const p2 = encodeProof(prove(statement, witness));
  assert.equal(hex(p1), hex(p2));
});
