// Iterative radix-2 NTT over Goldilocks.
import { P, inv, mul, rootOfUnity } from "./field.ts";

function bitReverse(a: bigint[]): void {
  const n = a.length;
  let j = 0;
  for (let i = 1; i < n; i++) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) {
      const t = a[i];
      a[i] = a[j];
      a[j] = t;
    }
  }
}

/** In-place NTT. inverse=false: coefficients -> evaluations on <root>. */
export function ntt(a: bigint[], inverse: boolean): void {
  const n = a.length;
  bitReverse(a);
  for (let len = 2; len <= n; len <<= 1) {
    let w = rootOfUnity(len);
    if (inverse) w = inv(w);
    const half = len >> 1;
    for (let i = 0; i < n; i += len) {
      let wn = 1n;
      for (let k = 0; k < half; k++) {
        const u = a[i + k];
        const v = mul(a[i + k + half], wn);
        a[i + k] = u + v >= P ? u + v - P : u + v;
        a[i + k + half] = u >= v ? u - v : u - v + P;
        wn = mul(wn, w);
      }
    }
  }
  if (inverse) {
    const nInv = inv(BigInt(n));
    for (let i = 0; i < n; i++) a[i] = mul(a[i], nInv);
  }
}

/** Evaluations on subgroup of size n -> coefficients. */
export function interpolate(evals: bigint[]): bigint[] {
  const c = evals.slice();
  ntt(c, true);
  return c;
}

/** Evaluate coefficient polynomial on the coset shift * <omega>, omega of order n*blowup. */
export function evaluateCoset(coeffs: bigint[], blowup: number, shift: bigint): bigint[] {
  const n = coeffs.length;
  const size = n * blowup;
  const a = new Array<bigint>(size).fill(0n);
  // scale coefficients by shift^i so that NTT evaluates at shift * omega^j
  let s = 1n;
  for (let i = 0; i < n; i++) {
    a[i] = mul(coeffs[i], s);
    s = mul(s, shift);
  }
  ntt(a, false);
  return a;
}

/** Evaluate polynomial at a single point (Horner). */
export function evalPoly(coeffs: bigint[], x: bigint): bigint {
  let r = 0n;
  for (let i = coeffs.length - 1; i >= 0; i--) r = (r * x + coeffs[i]) % P;
  return r;
}

/** Coset evaluations f(shift * omega^j), j < n, omega of order n -> coefficients of f (degree < n). */
export function cosetInterpolate(evals: bigint[], shift: bigint): bigint[] {
  const c = interpolate(evals);
  const sInv = inv(shift);
  let s = 1n;
  for (let i = 0; i < c.length; i++) {
    c[i] = mul(c[i], s);
    s = mul(s, sInv);
  }
  return c;
}
