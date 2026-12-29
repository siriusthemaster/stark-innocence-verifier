import { test } from "node:test";
import assert from "node:assert/strict";
import {
  demoInstance, buildTrace, checkTrace, publicLimbs, wordToDigest, digestToWord, valueLimbs, MAX_VALUE,
  NUM_CONSTRAINTS, WIDTH, PRE_WIDTH, TRACE_LEN, LAST_ROW, preprocessedRows, COL, type Digest,
} from "../src/air.ts";
import { P } from "../src/field.ts";

test("AIR dimensions follow the v2 parameter set", () => {
  assert.equal(TRACE_LEN, 512);
  assert.equal(WIDTH, 37);
  assert.equal(PRE_WIDTH, 26);
  assert.equal(NUM_CONSTRAINTS, 94);
  assert.equal(LAST_ROW, 351);
  const pre = preprocessedRows();
  // no selector is active on the padding rows or on the wrap from the last row to row 0
  for (let r = LAST_ROW + 1; r < TRACE_LEN; r++) assert.ok(pre[r].every((v) => v === 0n), "row " + r);
});

test("honest witness satisfies the AIR, bad witnesses do not", () => {
  for (const seed of [1, 2, 5]) {
    const { statement, witness } = demoInstance(seed, 1000n + BigInt(seed));
    const rows = buildTrace(statement, witness);
    assert.deepEqual(checkTrace(rows, statement), []);
    assert.throws(() => buildTrace({ ...statement, nullifierHash: statement.nullifierHash ^ 1n }, witness));
    assert.throws(() => buildTrace({ ...statement, stateRoot: statement.stateRoot ^ (1n << 70n) }, witness));
    assert.throws(() => buildTrace({ ...statement, aspRoot: statement.aspRoot ^ (1n << 200n) }, witness));
    assert.throws(() => buildTrace({ ...statement, withdrawnValue: statement.withdrawnValue ^ 1n }, witness));
    const secret = witness.secret.slice() as Digest;
    secret[3] = (secret[3] + 1n) % P;
    assert.throws(() => buildTrace(statement, { ...witness, secret }));
    const bits = witness.statePath.bits.slice();
    bits[2] ^= 1;
    assert.throws(() => buildTrace(statement, { ...witness, statePath: { ...witness.statePath, bits } }));
  }
});

test("a modified trace cell is caught by the constraint checker", () => {
  const { statement, witness } = demoInstance(3, 7n);
  const rows = buildTrace(statement, witness);
  // row 34 is a full round (all 12 S-box registers constrained); in partial rounds only lane 0 is used
  for (const [r, c] of [[34, COL.SBOX + 3], [40, COL.SBOX], [100, COL.BIT], [10, COL.STATE + 11], [200, COL.SIB + 2]]) {
    const bad = rows.map((x) => x.slice());
    bad[r][c] = (bad[r][c] + 1n) % P;
    assert.ok(checkTrace(bad, statement).length > 0, `row ${r} col ${c}`);
  }
});

test("statement encoding: 4 limbs below p per digest, value below 2^128", () => {
  const d: Digest = [1n, P - 1n, 0n, 12345n];
  assert.deepEqual(wordToDigest(digestToWord(d)), d);
  assert.equal(wordToDigest(P), null); // limb 0 = p is not canonical
  assert.equal(wordToDigest(P << 192n), null);
  assert.equal(wordToDigest(1n << 256n), null);
  assert.equal(wordToDigest(-1n), null);
  assert.deepEqual(valueLimbs(MAX_VALUE - 1n), [0xffffffffn, 0xffffffffn, 0xffffffffn, 0xffffffffn]);
  assert.equal(valueLimbs(MAX_VALUE), null);
  const { statement } = demoInstance(1, 1n);
  assert.ok(statement.withdrawnValue > P, "demo seed 1 uses a value above p");
  assert.ok(publicLimbs(statement));
  assert.equal(publicLimbs({ ...statement, withdrawnValue: MAX_VALUE }), null);
  assert.equal(publicLimbs({ ...statement, nullifierHash: (statement.nullifierHash & ~0xffffffffffffffffn) | P }), null);
  assert.equal(publicLimbs({ ...statement, contextHash: 1n << 256n }), null);
  assert.ok(publicLimbs({ ...statement, contextHash: (1n << 256n) - 1n }));
});
