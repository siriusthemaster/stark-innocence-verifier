// node --test scripts/v2-estimate.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import {
  EIP7825_TX_GAS_CAP, V2_BASE, withOverrides, v1ProofBytes, v1Calibration, v2ProofBytes, v2Gas, v2Summary,
  v2Security, v2Trees, friLayers, txGas,
} from "./v2-estimate.mjs";

test("v1 byte model reproduces the published v1 proof sizes", () => {
  assert.equal(v1ProofBytes(1), 193_701);
  assert.equal(v1ProofBytes(3), 215_205);
  // exact length formula used by the v1 verifier: 357 + 32 * (5706 + 336 * batch)
  for (const b of [1, 2, 3, 4]) assert.equal(v1ProofBytes(b), 357 + 32 * (5706 + 336 * b));
});

test("v1 calibration counts 170 Merkle nodes per query and leaves a positive residual", () => {
  const c = v1Calibration();
  assert.equal(c.nodesPerQuery, 170);
  assert.ok(c.residualPerQuery > 0);
  assert.ok(c.constraintEvalPerStatementPerQuery > 0);
});

test("SIV2-A FRI schedule folds degree 512 down to 8 in six arity-2 folds", () => {
  const f = friLayers(V2_BASE);
  assert.deepEqual(f.committed, [2048, 1024, 512, 256, 128]);
  assert.equal(f.folds, 6);
  assert.equal(2 ** f.folds * V2_BASE.finalDegree, V2_BASE.N);
});

test("SIV2-A binds every trace and preprocessed column into an opened tree", () => {
  const trees = v2Trees(V2_BASE);
  const trace = trees.find((t) => t.name === "trace");
  const pre = trees.find((t) => t.name === "preprocessed");
  assert.equal(trace.leafElems(1), 2 * 37);
  assert.equal(trace.leafElems(4), 2 * 37 * 4);
  assert.equal(pre.leafElems(1), 2 * 26);
  assert.equal(pre.inProof, false); // fixed cap held by the verifier
});

test("SIV2-A proof size is exact and grows linearly with batch", () => {
  const s1 = v2ProofBytes(V2_BASE, 1);
  const s2 = v2ProofBytes(V2_BASE, 2);
  const s3 = v2ProofBytes(V2_BASE, 3);
  assert.equal(s1.total, 87_806);
  assert.equal(s2.total - s1.total, s3.total - s2.total);
  assert.equal(s1.perQuery, 2576);
});

test("SIV2-A modelled single verify, batch 3 and sweep stay under the EIP-7825 cap", () => {
  const s = v2Summary(V2_BASE);
  assert.ok(s.rows[0].tx < EIP7825_TX_GAS_CAP / 1.5, "single verify keeps a 1.5x margin");
  assert.ok(s.rows[2].tx < EIP7825_TX_GAS_CAP);
  assert.ok(s.sweepTxConservative < EIP7825_TX_GAS_CAP / 1.25, "sweep keeps a 1.25x margin");
  // batch 4 is modelled within 2 percent of the cap, which is why the draft limits v2 batches to 3
  assert.ok(s.rows[3].tx > 0.98 * EIP7825_TX_GAS_CAP);
});

test("fold arity 4 is worse for gas at these sizes", () => {
  assert.ok(v2Gas(withOverrides({ foldArity: 4 }), 1).exec > v2Gas(V2_BASE, 1).exec);
});

test("SIV2-A PAPER security: at least 100 conjectured bits, every v1 term improves", () => {
  const sec = v2Security(V2_BASE, 4);
  assert.ok(sec.conjectured >= 100, `conjectured ${sec.conjectured}`);
  assert.ok(sec.bits.ali > 100 && sec.bits.friFoldConjectured > 100);
  assert.ok(sec.bits.queryConjectured >= 116);
  assert.ok(sec.proven < sec.conjectured);
});

test("txGas applies the EIP-7623 floor when execution is small", () => {
  assert.equal(txGas(0, 1000), 21_000 + 40 * 1000);
  assert.equal(txGas(1_000_000, 1000), 21_000 + 16 * 1000 + 1_000_000);
});
