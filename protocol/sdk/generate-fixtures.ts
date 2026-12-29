// Deterministic v2 (SIV2-A) proof fixtures.
//
//   node --experimental-transform-types generate-fixtures.ts           writes the fixture file
//   node --experimental-transform-types generate-fixtures.ts --check   regenerates and fails on any difference
//
// The v1 fixture file (stark_proofs.json) is left untouched: the v2 SDK and the v2 Solidity verifier use
// its proofs only as rejection vectors.
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { demoInstance, statementArray, type Statement, type Witness } from "./src/air.ts";
import {
  prove, proveBatch, encodeProof, verifyDetailed, lastProveStats, preprocessedRoot, PARAM_ID, GRINDING_BITS,
} from "./src/stark.ts";
import { keccak256, concat, u256be, bytesToBig, hex } from "./src/field.ts";

export const FIXTURE_PATH = new URL("../contracts/test/fixtures/stark_v2_proofs.json", import.meta.url).pathname;

const BN = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

// Harness context: chain id 31337 and the harness address from HARNESS. The default is the address of the
// second contract created by the default local anvil deployer (nonce 1, after the verifier at nonce 0), so
// the sweep fixture also verifies against a plain local anvil deployment of verifier then StarkSweepBench.
const chainId = 31337n;
const harness = process.env.HARNESS ?? "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512";
const recipient = "0x000000000000000000000000000000000000bEEF";
const relayer = "0x000000000000000000000000000000000000dEa0";
const fee = 3n;

function contextHash(pool: string): bigint {
  const addr = (a: string) => Uint8Array.from(Buffer.from(a.slice(2).padStart(64, "0"), "hex"));
  const enc = concat([u256be(chainId), addr(pool), addr(recipient), addr(relayer), u256be(fee)]);
  return bytesToBig(keccak256(enc)) % BN;
}

interface Timed {
  proof: Uint8Array;
  ms: number;
  grindMs: number;
}
function timed(f: () => Uint8Array): Timed {
  const t = performance.now();
  const proof = f();
  return { proof, ms: performance.now() - t, grindMs: lastProveStats ? lastProveStats.grindMs : 0 };
}
function checked(t: Timed, statements: Statement[], name: string): Timed {
  const r = verifyDetailed(t.proof, statements);
  if (!r.ok) throw new Error(name + " invalid: " + r.reason);
  return t;
}

export function buildFixtures(log = false): string {
  const inst = [1, 2, 3].map((s) => demoInstance(s, BigInt(1000 + s)));
  const ctx = contextHash(harness);
  const sweep = demoInstance(9, ctx);
  const st = (k: number) => inst.slice(0, k).map((i) => i.statement);
  const wt = (k: number): Witness[] => inst.slice(0, k).map((i) => i.witness);
  const single = checked(timed(() => encodeProof(prove(inst[0].statement, inst[0].witness))), st(1), "single");
  const batch2 = checked(timed(() => encodeProof(proveBatch(st(2), wt(2)))), st(2), "batch2");
  const batch3 = checked(timed(() => encodeProof(proveBatch(st(3), wt(3)))), st(3), "batch3");
  const sw = checked(timed(() => encodeProof(prove(sweep.statement, sweep.witness))), [sweep.statement], "sweep");
  if (log) {
    for (const [n, t] of [["single", single], ["batch2", batch2], ["batch3", batch3], ["sweep", sw]] as const) {
      console.log(`${n}: ${t.proof.length} bytes, prove ${t.ms.toFixed(0)} ms (grinding ${t.grindMs.toFixed(0)} ms)`);
    }
  }
  const out = {
    format: "SIV2",
    parameterSet: PARAM_ID,
    grindingBits: GRINDING_BITS,
    preprocessedRoot: hex(preprocessedRoot()),
    single: { proof: hex(single.proof), statement: statementArray(inst[0].statement).map(String) },
    batch2: { proof: hex(batch2.proof), statements: st(2).map((s) => statementArray(s).map(String)) },
    batch3: { proof: hex(batch3.proof), statements: st(3).map((s) => statementArray(s).map(String)) },
    sweep: {
      proof: hex(sw.proof),
      statement: statementArray(sweep.statement).map(String),
      harness,
      recipient,
      relayer,
      fee: fee.toString(),
      contextHash: ctx.toString(),
    },
  };
  return JSON.stringify(out, null, 2) + "\n";
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const check = process.argv.includes("--check");
  const json = buildFixtures(true);
  if (check) {
    if (!existsSync(FIXTURE_PATH)) {
      console.error("fixtures check failed: missing " + FIXTURE_PATH);
      process.exit(1);
    }
    const onDisk = readFileSync(FIXTURE_PATH, "utf8");
    if (onDisk !== json) {
      console.error("fixtures check failed: regenerated fixtures differ from " + FIXTURE_PATH);
      process.exit(1);
    }
    console.log("fixtures check passed: " + FIXTURE_PATH);
  } else {
    mkdirSync(new URL("../contracts/test/fixtures/", import.meta.url).pathname, { recursive: true });
    writeFileSync(FIXTURE_PATH, json);
    console.log("wrote " + FIXTURE_PATH);
  }
}
