// Keccak-256 vectors. Expected digests were produced locally with Foundry `cast keccak`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { keccak256, keccak256Js, keccak256Native, NATIVE_KECCAK } from "../src/keccak.ts";

const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");
const pattern = (n: number) => Uint8Array.from({ length: n }, (_, i) => (i * 7 + 3) & 255);

const VECTORS: [Uint8Array, string][] = [
  [new Uint8Array(0), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"],
  [new TextEncoder().encode("abc"), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"],
  [Uint8Array.from({ length: 300 }, (_, i) => i & 255), "a679e749a6af300c36e7ff2255d220864eab27b382f9cfdc5aa4d13563ba36ff"],
  [pattern(135), "00ef96af9cf4b24c7f269d922294444a197d0a33638c2e56634c57e892103a8f"],
  [pattern(136), "742061bcad767ed4c4f5883b1dcb1aad11afdcc140dc469d953759b127b9f9ed"],
  [pattern(137), "e3371f61e770abf254c34239c3b0099ad90594507415bc81dd0a10b9692bbf2a"],
  [pattern(272), "ac141fd7b0a0ffcd2e967254d508da3ec616596493c36fa304425647d90e6de5"],
];

test("pure Keccak-256 matches reference vectors, including rate boundaries", () => {
  for (const [msg, want] of VECTORS) assert.equal(hex(keccak256Js(msg)), want, "length " + msg.length);
});

test("exported keccak256 matches the vectors", () => {
  for (const [msg, want] of VECTORS) assert.equal(hex(keccak256(msg)), want);
  if (NATIVE_KECCAK) for (const [msg, want] of VECTORS) assert.equal(hex(keccak256Native(msg)), want);
});
