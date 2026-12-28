import { writeFileSync, mkdirSync } from "node:fs";
import { demoInstance, statementArray } from "./src/air.ts";
import { prove, proveBatch, encodeProof, verifyProofBytes } from "./src/stark.ts";
import { keccak256, concat, u256be, bytesToBig } from "./src/field.ts";

const hex = (b: Uint8Array) => "0x" + Buffer.from(b).toString("hex");
const P = (1n << 64n) - (1n << 32n) + 1n;
const BN = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

// Harness context: chainid 31337, harness deployed at nonce 2 by default sender.
const chainId = 31337n;
const harness = process.env.HARNESS ?? "0x0000000000000000000000000000000000000000";
const recipient = "0x000000000000000000000000000000000000bEEF";
const relayer = "0x000000000000000000000000000000000000dEa0";
const fee = 3n;

function contextHash(pool: string): bigint {
  const addr = (a: string) => Uint8Array.from(Buffer.from(a.slice(2).padStart(64, "0"), "hex"));
  const enc = concat([u256be(chainId), addr(pool), addr(recipient), addr(relayer), u256be(fee)]);
  return bytesToBig(keccak256(enc)) % BN;
}

const ctx = contextHash(harness);
const inst = [1, 2, 3, 4].map((s) => demoInstance(s, BigInt(1000 + s)));
const sweep = demoInstance(9, ctx);
const single = encodeProof(prove(inst[0].statement, inst[0].witness));
const batch = encodeProof(proveBatch(inst.slice(0, 3).map((i) => i.statement), inst.slice(0, 3).map((i) => i.witness)));
const sweepProof = encodeProof(prove(sweep.statement, sweep.witness));
if (!verifyProofBytes(single, [inst[0].statement])) throw new Error("single invalid");
if (!verifyProofBytes(batch, inst.slice(0, 3).map((i) => i.statement))) throw new Error("batch invalid");
if (!verifyProofBytes(sweepProof, [sweep.statement])) throw new Error("sweep invalid");
const out = {
  single: { proof: hex(single), statement: statementArray(inst[0].statement).map(String) },
  batch: { proof: hex(batch), statements: inst.slice(0, 3).map((i) => statementArray(i.statement).map(String)) },
  sweep: {
    proof: hex(sweepProof),
    statement: statementArray(sweep.statement).map(String),
    harness,
    recipient,
    relayer,
    fee: fee.toString(),
    contextHash: ctx.toString(),
  },
};
mkdirSync("../contracts/test/fixtures", { recursive: true });
writeFileSync("../contracts/test/fixtures/stark_proofs.json", JSON.stringify(out, null, 2));
console.log("ctx", ctx.toString(), ">=P", ctx >= P, "single", single.length, "batch", batch.length, "sweep", sweepProof.length);
