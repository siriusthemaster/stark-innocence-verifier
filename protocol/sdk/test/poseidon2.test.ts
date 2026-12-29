import { test } from "node:test";
import assert from "node:assert/strict";
import {
  permute, KAT_INPUT, KAT_OUTPUT, MAT_DIAG, RC_EXTERNAL_INITIAL, RC_EXTERNAL_FINAL, RC_INTERNAL, ROUNDS, hash8, TAG,
  externalLayer, internalLayer, BASE,
} from "../src/poseidon2.ts";
import { P, inv } from "../src/field.ts";

test("Poseidon2 Goldilocks width 12 matches the reference known-answer vector", () => {
  assert.deepEqual(permute(KAT_INPUT), KAT_OUTPUT);
  assert.equal(KAT_OUTPUT[0], 0xf292ab67c0f14b03n);
  assert.equal(KAT_OUTPUT[11], 0x0aaf4489f1f40166n);
});

test("round numbers and constant shapes", () => {
  assert.equal(ROUNDS, 30);
  assert.equal(RC_EXTERNAL_INITIAL.length, 4);
  assert.equal(RC_EXTERNAL_FINAL.length, 4);
  assert.equal(RC_INTERNAL.length, 22);
  for (const r of [...RC_EXTERNAL_INITIAL, ...RC_EXTERNAL_FINAL]) assert.equal(r.length, 12);
  for (const c of [...RC_EXTERNAL_INITIAL.flat(), ...RC_EXTERNAL_FINAL.flat(), ...RC_INTERNAL]) assert.ok(c < P);
});

test("internal diagonal is -2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/4, -1/4, 1/8", () => {
  const m = (v: bigint) => ((v % P) + P) % P;
  const want = [-2n, 1n, 2n, inv(2n), 3n, 4n, P - inv(2n), -3n, -4n, inv(4n), P - inv(4n), inv(8n)].map(m);
  assert.deepEqual(MAT_DIAG, want);
});

test("linear layers match the matrix definitions on unit vectors", () => {
  const M4 = [[2n, 3n, 1n, 1n], [1n, 2n, 3n, 1n], [1n, 1n, 2n, 3n], [3n, 1n, 1n, 2n]];
  for (let j = 0; j < 12; j++) {
    const e = Array.from({ length: 12 }, (_, i) => (i === j ? 1n : 0n));
    const me = externalLayer(BASE, e);
    const mi = internalLayer(BASE, e);
    for (let i = 0; i < 12; i++) {
      // M_E = circ(2 M4, M4, M4): block (i / 4, j / 4) is 2 M4 on the diagonal, M4 elsewhere
      const k = M4[i % 4][j % 4] * (Math.floor(i / 4) === Math.floor(j / 4) ? 2n : 1n);
      assert.equal(me[i], k, `M_E ${i} ${j}`);
      assert.equal(mi[i], i === j ? (1n + MAT_DIAG[i]) % P : 1n, `M_I ${i} ${j}`);
    }
  }
});

test("domain tags separate the four hash uses", () => {
  const inputs = Array.from({ length: 8 }, (_, i) => BigInt(i + 1));
  const outs = [TAG.PRECOMMITMENT, TAG.COMMITMENT, TAG.NULLIFIER_HASH, TAG.MERKLE_NODE].map((t) => hash8(inputs, t).join(","));
  assert.equal(new Set(outs).size, 4);
});
