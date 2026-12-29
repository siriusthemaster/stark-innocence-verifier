// Goldilocks quadratic extension F_p[u] / (u^2 - 7). 7 generates F_p^*, so it is a non-residue and
// u^2 - 7 is irreducible. An element is a pair [c0, c1] meaning c0 + c1 u, both canonical in [0, p).
import { P, add, sub, mul, neg, inv, u64be } from "./field.ts";

export type Ext = [bigint, bigint];

export const W = 7n;
export const EZERO: Ext = [0n, 0n];
export const EONE: Ext = [1n, 0n];

export function ext(c0: bigint, c1 = 0n): Ext {
  return [c0 % P, c1 % P];
}
export function eadd(a: Ext, b: Ext): Ext {
  return [add(a[0], b[0]), add(a[1], b[1])];
}
export function esub(a: Ext, b: Ext): Ext {
  return [sub(a[0], b[0]), sub(a[1], b[1])];
}
export function eneg(a: Ext): Ext {
  return [neg(a[0]), neg(a[1])];
}
export function emul(a: Ext, b: Ext): Ext {
  const a0b0 = a[0] * b[0];
  const a1b1 = a[1] * b[1];
  return [(a0b0 + W * a1b1) % P, (a[0] * b[1] + a[1] * b[0]) % P];
}
/** Base field element times extension element. */
export function escale(a: Ext, k: bigint): Ext {
  return [(a[0] * k) % P, (a[1] * k) % P];
}
export function esquare(a: Ext): Ext {
  return emul(a, a);
}
export function epow(a: Ext, e: bigint): Ext {
  let r: Ext = EONE;
  let b = a;
  let x = e;
  while (x > 0n) {
    if (x & 1n) r = emul(r, b);
    b = emul(b, b);
    x >>= 1n;
  }
  return r;
}
/** (c0 + c1 u)^-1 = (c0 - c1 u) / (c0^2 - 7 c1^2). */
export function einv(a: Ext): Ext {
  const norm = sub(mul(a[0], a[0]), mul(W, mul(a[1], a[1])));
  const ni = inv(norm);
  return [mul(a[0], ni), mul(neg(a[1]), ni)];
}
export function ediv(a: Ext, b: Ext): Ext {
  return emul(a, einv(b));
}
export function eeq(a: Ext, b: Ext): boolean {
  return a[0] === b[0] && a[1] === b[1];
}
export function isBase(a: Ext): boolean {
  return a[1] === 0n;
}
/** 16-byte encoding: c0 then c1, each 8 bytes big endian. */
export function extBytes(a: Ext): Uint8Array {
  const out = new Uint8Array(16);
  out.set(u64be(a[0]), 0);
  out.set(u64be(a[1]), 8);
  return out;
}

/** Batch inversion (Montgomery trick) for base field elements. All inputs must be non-zero. */
export function batchInv(xs: bigint[]): bigint[] {
  const n = xs.length;
  const pre = new Array<bigint>(n);
  let acc = 1n;
  for (let i = 0; i < n; i++) {
    pre[i] = acc;
    acc = (acc * xs[i]) % P;
  }
  let ia = inv(acc);
  const out = new Array<bigint>(n);
  for (let i = n - 1; i >= 0; i--) {
    out[i] = (ia * pre[i]) % P;
    ia = (ia * xs[i]) % P;
  }
  return out;
}

/** Batch inversion for extension elements. All inputs must be non-zero. */
export function batchEInv(xs: Ext[]): Ext[] {
  const n = xs.length;
  const pre = new Array<Ext>(n);
  let acc: Ext = EONE;
  for (let i = 0; i < n; i++) {
    pre[i] = acc;
    acc = emul(acc, xs[i]);
  }
  let ia = einv(acc);
  const out = new Array<Ext>(n);
  for (let i = n - 1; i >= 0; i--) {
    out[i] = emul(ia, pre[i]);
    ia = emul(ia, xs[i]);
  }
  return out;
}
