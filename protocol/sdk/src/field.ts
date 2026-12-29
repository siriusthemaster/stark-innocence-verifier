// Goldilocks field p = 2^64 - 2^32 + 1 and byte helpers.
import { keccak256 as keccakImpl } from "./keccak.ts";

export const P = (1n << 64n) - (1n << 32n) + 1n;
export const EPSILON = (1n << 32n) - 1n; // 2^64 = 2^32 - 1 (mod p)

export function add(a: bigint, b: bigint): bigint {
  const r = a + b;
  return r >= P ? r - P : r;
}
export function sub(a: bigint, b: bigint): bigint {
  const r = a - b;
  return r < 0n ? r + P : r;
}
export function mul(a: bigint, b: bigint): bigint {
  return (a * b) % P;
}
export function neg(a: bigint): bigint {
  return a === 0n ? 0n : P - a;
}
export function pow(a: bigint, e: bigint): bigint {
  let r = 1n;
  let b = a % P;
  let x = e;
  while (x > 0n) {
    if (x & 1n) r = (r * b) % P;
    b = (b * b) % P;
    x >>= 1n;
  }
  return r;
}
export function inv(a: bigint): bigint {
  if (a === 0n) throw new Error("inverse of zero");
  return pow(a, P - 2n);
}
export function div(a: bigint, b: bigint): bigint {
  return mul(a, inv(b));
}

/** Multiplicative generator of Goldilocks. */
export const GENERATOR = 7n;

/** Primitive n-th root of unity, n a power of two <= 2^32. */
export function rootOfUnity(n: number): bigint {
  const lg = Math.log2(n);
  if (!Number.isInteger(lg) || lg > 32) throw new Error("bad root order");
  return pow(GENERATOR, (P - 1n) / BigInt(n));
}

export function keccak256(data: Uint8Array): Uint8Array {
  return keccakImpl(data);
}

export function u64be(x: bigint): Uint8Array {
  const out = new Uint8Array(8);
  let v = x;
  for (let i = 7; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function u16be(x: number): Uint8Array {
  return Uint8Array.of((x >> 8) & 0xff, x & 0xff);
}

export function u256be(x: bigint): Uint8Array {
  const out = new Uint8Array(32);
  let v = x;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function concat(parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function bytesToBig(b: Uint8Array): bigint {
  let v = 0n;
  for (const x of b) v = (v << 8n) | BigInt(x);
  return v;
}

export function hex(b: Uint8Array): string {
  return "0x" + Buffer.from(b).toString("hex");
}
