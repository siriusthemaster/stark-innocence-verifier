// Poseidon2 permutation over Goldilocks, width 12, S-box x^7, R_F = 8 (4 + 4), R_P = 22.
//
// Constants, linear layers and the known-answer vector are taken from the Plonky3 reference implementation
// (crate p3-goldilocks 0.8.0, src/poseidon2.rs; its round constants are generated with the Grain LFSR for
// field_type 1, alpha 7, n 64, t 12, R_F 8, R_P 22). test/poseidon2.test.ts checks the known-answer vector.
//
// Permutation: M_E, then 4 full rounds, 22 partial rounds, 4 full rounds.
//   full round:    x_i += rc_i on all lanes, x_i = x_i^7 on all lanes, x = M_E x
//   partial round: x_0 += rc, x_0 = x_0^7, x = M_I x
// M_E = circ(2 M4, M4, M4) with M4 = [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]].
// M_I = J + diag(MAT_DIAG) with J the all-ones matrix: (M_I x)_i = sum(x) + d_i x_i.
import { P, add, mul } from "./field.ts";

export const T = 12;
export const RF_HALF = 4;
export const RP = 22;
export const ROUNDS = 2 * RF_HALF + RP; // 30

export const RC_EXTERNAL_INITIAL: bigint[][] = [
  [
    0x13dcf33aba214f46n,
    0x30b3b654a1da6d83n,
    0x1fc634ada6159b56n,
    0x937459964dc03466n,
    0xedd2ef2ca7949924n,
    0xede9affde0e22f68n,
    0x8515b9d6bac9282dn,
    0x6b5c07b4e9e900d8n,
    0x1ec66368838c8a08n,
    0x9042367d80d1fbabn,
    0x400283564a3c3799n,
    0x4a00be0466bca75en,
  ],
  [
    0x7913beee58e3817fn,
    0xf545e88532237d90n,
    0x22f8cb8736042005n,
    0x6f04990e247a2623n,
    0xfe22e87ba37c38cdn,
    0xd20e32c85ffe2815n,
    0x117227674048fe73n,
    0x4e9fb7ea98a6b145n,
    0xe0866c232b8af08bn,
    0x00bbc77916884964n,
    0x7031c0fb990d7116n,
    0x240a9e87cf35108fn,
  ],
  [
    0x2e6363a5a12244b3n,
    0x5e1c3787d1b5011cn,
    0x4132660e2a196e8bn,
    0x3a013b648d3d4327n,
    0xf79839f49888ea43n,
    0xfe85658ebafe1439n,
    0xb6889825a14240bdn,
    0x578453605541382bn,
    0x4508cda8f6b63ce9n,
    0x9c3ef35848684c91n,
    0x0812bde23c87178cn,
    0xfe49638f7f722c14n,
  ],
  [
    0x8e3f688ce885cbf5n,
    0xb8e110acf746a87dn,
    0xb4b2e8973a6dabefn,
    0x9e714c5da3d462ecn,
    0x6438f9033d3d0c15n,
    0x24312f7cf1a27199n,
    0x23f843bb47acbf71n,
    0x9183f11a34be9f01n,
    0x839062fbb9d45dbfn,
    0x24b56e7e6c2e43fan,
    0xe1683da61c962a72n,
    0xa95c63971a19bfa7n,
  ],
];

export const RC_EXTERNAL_FINAL: bigint[][] = [
  [
    0xc68be7c94882a24dn,
    0xaf996d5d5cdaedd9n,
    0x9717f025e7daf6a5n,
    0x6436679e6e7216f4n,
    0x8a223d99047af267n,
    0xbb512e35a133ba9an,
    0xfbbf44097671aa03n,
    0xf04058ebf6811e61n,
    0x5cca84703fac7ffbn,
    0x9b55c7945de6469fn,
    0x8e05bf09808e934fn,
    0x2ea900de876307d7n,
  ],
  [
    0x7748fff2b38dfb89n,
    0x6b99a676dd3b5d81n,
    0xac4bb7c627cf7c13n,
    0xadb6ebe5e9e2f5ban,
    0x2d33378cafa24ae3n,
    0x1e5b73807543f8c2n,
    0x09208814bfebb10fn,
    0x782e64b6bb5b93ddn,
    0xadd5a48eac90b50fn,
    0xadd4c54c736ea4b1n,
    0xd58dbb86ed817fd8n,
    0x6d5ed1a533f34dddn,
  ],
  [
    0x28686aa3e36b7cb9n,
    0x591abd3476689f36n,
    0x047d766678f13875n,
    0xa2a11112625f5b49n,
    0x21fd10a3f8304958n,
    0xf9b40711443b0280n,
    0xd2697eb8b2bde88en,
    0x3493790b51731b3fn,
    0x11caf9dd73764023n,
    0x7acfb8f72878164en,
    0x744ec4db23cefc26n,
    0x1e00e58f422c6340n,
  ],
  [
    0x21dd28d906a62ddan,
    0xf32a46ab5f465b5fn,
    0xbfce13201f3f7e6bn,
    0xf30d2e7adb5304e2n,
    0xecdf4ee4abad48e9n,
    0xf94e82182d395019n,
    0x4ee52e3744d887c5n,
    0xa1341c7cac0083b2n,
    0x2302fb26c30c834an,
    0xaea3c587273bf7d3n,
    0xf798e24961823ec7n,
    0x962deba3e9a2cd94n,
  ],
];

export const RC_INTERNAL: bigint[] = [
  0x4adf842aa75d4316n,
  0xf8fbb871aa4ab4ebn,
  0x68e85b6eb2dd6aebn,
  0x07a0b06b2d270380n,
  0xd94e0228bd282de4n,
  0x8bdd91d3250c5278n,
  0x209c68b88bba778fn,
  0xb5e18cdab77f3877n,
  0xb296a3e808da93fan,
  0x8370ecbda11a327en,
  0x3f9075283775dad8n,
  0xb78095bb23c6aa84n,
  0x3f36b9fe72ad4e5fn,
  0x69bc96780b10b553n,
  0x3f1d341f2eb7b881n,
  0x4e939e9815838818n,
  0xda366b3ae2a31604n,
  0xbc89db1e7287d509n,
  0x6102f411f9ef5659n,
  0x58725c5e7ac1f0abn,
  0x0df5856c798883e7n,
  0xf7bb62a8da4c961bn,
];

/** Internal diagonal: -2, 1, 2, 1/2, 3, 4, -1/2, -3, -4, 1/4, -1/4, 1/8 (mod p). */
export const MAT_DIAG: bigint[] = [
  0xfffffffeffffffffn,
  0x0000000000000001n,
  0x0000000000000002n,
  0x7fffffff80000001n,
  0x0000000000000003n,
  0x0000000000000004n,
  0x7fffffff80000000n,
  0xfffffffefffffffen,
  0xfffffffefffffffdn,
  0xbfffffff40000001n,
  0x3fffffffc0000000n,
  0xdfffffff20000001n,
];

/** Known-answer vector from the reference test: permute([0, 1, ..., 11]). */
export const KAT_INPUT: bigint[] = Array.from({ length: 12 }, (_, i) => BigInt(i));
export const KAT_OUTPUT: bigint[] = [
  0xf292ab67c0f14b03n,
  0x0a32f1b37656544cn,
  0x053c61ab895498den,
  0x02ff92e55b196ffbn,
  0x58176e8f6f58cab2n,
  0xb0aa1206e7aec0f8n,
  0xe90c13f3dce83ca4n,
  0xf4da15333edf39c2n,
  0x23b701c053c2ca6cn,
  0xd233d593dcdfbf58n,
  0x4effa5f9516fb52en,
  0x0aaf4489f1f40166n,
];

/** Minimal ring interface so the same linear layers serve the base field, the extension and the AIR. */
export interface Ring<V> {
  add(a: V, b: V): V;
  sub(a: V, b: V): V;
  mul(a: V, b: V): V;
  /** Multiply by a base field constant. */
  scale(a: V, k: bigint): V;
  zero: V;
}

export const BASE: Ring<bigint> = {
  add,
  sub: (a, b) => (a >= b ? a - b : a - b + P),
  mul,
  scale: (a, k) => (a * k) % P,
  zero: 0n,
};

/** External linear layer M_E. */
export function externalLayer<V>(R: Ring<V>, x: V[]): V[] {
  const y = new Array<V>(T);
  for (let o = 0; o < T; o += 4) {
    const a = x[o], b = x[o + 1], c = x[o + 2], d = x[o + 3];
    const ab = R.add(a, b), cd = R.add(c, d), abcd = R.add(ab, cd);
    y[o] = R.add(R.add(abcd, a), R.scale(b, 2n)); // 2a + 3b + c + d
    y[o + 1] = R.add(R.add(abcd, b), R.scale(c, 2n)); // a + 2b + 3c + d
    y[o + 2] = R.add(R.add(abcd, c), R.scale(d, 2n)); // a + b + 2c + 3d
    y[o + 3] = R.add(R.add(abcd, d), R.scale(a, 2n)); // 3a + b + c + 2d
  }
  const sums = [R.zero, R.zero, R.zero, R.zero];
  for (let i = 0; i < T; i++) sums[i % 4] = R.add(sums[i % 4], y[i]);
  return y.map((v, i) => R.add(v, sums[i % 4]));
}

/** Internal linear layer M_I. */
export function internalLayer<V>(R: Ring<V>, x: V[]): V[] {
  let sum = R.zero;
  for (const v of x) sum = R.add(sum, v);
  return x.map((v, i) => R.add(sum, R.scale(v, MAT_DIAG[i])));
}

export function pow7(x: bigint): bigint {
  const x2 = mul(x, x);
  const x3 = mul(x2, x);
  return mul(mul(x3, x3), x);
}

/** Round r in 1..30 is full for r <= 4 or r >= 27, partial otherwise. */
export function isFullRound(r: number): boolean {
  return r <= RF_HALF || r > RF_HALF + RP;
}
export function isPartialRound(r: number): boolean {
  return r > RF_HALF && r <= RF_HALF + RP;
}
/** Round constants of round r (1..30) as 12 lanes; partial rounds carry a constant on lane 0 only. */
export function roundConstants(r: number): bigint[] {
  if (r < 1 || r > ROUNDS) throw new Error("round out of range");
  if (r <= RF_HALF) return RC_EXTERNAL_INITIAL[r - 1].slice();
  if (r <= RF_HALF + RP) {
    const out = new Array<bigint>(T).fill(0n);
    out[0] = RC_INTERNAL[r - RF_HALF - 1];
    return out;
  }
  return RC_EXTERNAL_FINAL[r - RF_HALF - RP - 1].slice();
}

/** Applies round r (1..30) to the state. */
export function applyRound(state: bigint[], r: number): bigint[] {
  const rc = roundConstants(r);
  if (isFullRound(r)) return externalLayer(BASE, state.map((v, i) => pow7(add(v, rc[i]))));
  const y = state.slice();
  y[0] = pow7(add(y[0], rc[0]));
  return internalLayer(BASE, y);
}

export function permute(input: bigint[]): bigint[] {
  if (input.length !== T) throw new Error("Poseidon2 width is 12");
  let s = externalLayer(BASE, input.map((v) => v % P));
  for (let r = 1; r <= ROUNDS; r++) s = applyRound(s, r);
  return s;
}

/** Domain tags carried in capacity lane 8; lane 9 carries the input length (8). */
export const TAG = { PRECOMMITMENT: 1n, COMMITMENT: 2n, NULLIFIER_HASH: 3n, MERKLE_NODE: 4n } as const;

export type Digest = [bigint, bigint, bigint, bigint];

/** Sponge input state for one 8-element absorb with a domain tag. */
export function hashInput(inputs: bigint[], tag: bigint): bigint[] {
  if (inputs.length !== 8) throw new Error("hash8 takes 8 inputs");
  return [...inputs.map((v) => v % P), tag, 8n, 0n, 0n];
}

/** One permutation call over 8 rate inputs; digest = first 4 lanes of the output. */
export function hash8(inputs: bigint[], tag: bigint): Digest {
  const out = permute(hashInput(inputs, tag));
  return [out[0], out[1], out[2], out[3]];
}
