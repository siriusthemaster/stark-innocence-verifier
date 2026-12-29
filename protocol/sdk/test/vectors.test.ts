import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { verifyDetailed } from "../src/stark.ts";
import { buildMutations, MUTATIONS_PATH, ADVERSARIAL_PATH } from "../generate-mutations.ts";

const bytes = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), "hex"));

test("mutation vectors on disk match the SDK verdicts", () => {
  assert.equal(readFileSync(MUTATIONS_PATH, "utf8"), buildMutations());
  const j = JSON.parse(readFileSync(MUTATIONS_PATH, "utf8"));
  // only the four unmodified fixtures are accepted
  assert.equal(j.sdkAccepts.filter((x: number) => x === 1).length, 4);
  for (let i = 0; i < 4; i++) assert.equal(j.sdkAccepts[i], 1);
});

test("adversarial proofs on disk are rejected by the SDK", () => {
  const j = JSON.parse(readFileSync(ADVERSARIAL_PATH, "utf8"));
  const s = j.statement.map((x: string) => BigInt(x));
  const st = [{ stateRoot: s[0], aspRoot: s[1], nullifierHash: s[2], withdrawnValue: s[3], contextHash: s[4] }];
  assert.equal(j.count, 4);
  for (let i = 0; i < j.count; i++) {
    const r = verifyDetailed(bytes(j.proof[i]), st);
    assert.equal(r.ok, false, j.name[i]);
    assert.equal(r.reason, j.sdkReason[i], j.name[i]);
    assert.equal(j.sdkAccepts[i], 0);
  }
});
