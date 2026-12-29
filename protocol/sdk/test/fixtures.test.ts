import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { demoInstance } from "../src/air.ts";
import { prove, encodeProof, verifyDetailed, preprocessedRoot } from "../src/stark.ts";
import { hex } from "../src/field.ts";
import { FIXTURE_PATH } from "../generate-fixtures.ts";

const json = JSON.parse(readFileSync(FIXTURE_PATH, "utf8"));
const toStmt = (a: string[]) => ({
  stateRoot: BigInt(a[0]), aspRoot: BigInt(a[1]), nullifierHash: BigInt(a[2]), withdrawnValue: BigInt(a[3]), contextHash: BigInt(a[4]),
});
const bytes = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));

test("every v2 fixture verifies", () => {
  assert.equal(json.format, "SIV2");
  assert.deepEqual(verifyDetailed(bytes(json.single.proof), [toStmt(json.single.statement)]), { ok: true, reason: "ok" });
  assert.deepEqual(verifyDetailed(bytes(json.batch2.proof), json.batch2.statements.map(toStmt)), { ok: true, reason: "ok" });
  assert.deepEqual(verifyDetailed(bytes(json.batch3.proof), json.batch3.statements.map(toStmt)), { ok: true, reason: "ok" });
  assert.deepEqual(verifyDetailed(bytes(json.sweep.proof), [toStmt(json.sweep.statement)]), { ok: true, reason: "ok" });
  assert.equal(json.sweep.statement[4], json.sweep.contextHash);
});

test("preprocessed root is pinned", () => {
  assert.equal(json.preprocessedRoot, hex(preprocessedRoot()));
  assert.equal(hex(preprocessedRoot()), "0x53a1eb22739d67bf2e49ee7b5dad94693240418fe08e5fec33c8d0326deb8fe3");
});

test("the single fixture is reproduced byte for byte", () => {
  const { statement, witness } = demoInstance(1, 1001n);
  assert.deepEqual(toStmt(json.single.statement), statement);
  assert.equal(hex(encodeProof(prove(statement, witness))), json.single.proof);
});
