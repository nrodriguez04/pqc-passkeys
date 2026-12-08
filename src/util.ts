import { randomBytes } from "@noble/hashes/utils.js";

export const b64url = (b: Uint8Array): string => Buffer.from(b).toString("base64url");
export const fromB64url = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "base64url"));

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export const newChallenge = (): string => b64url(randomBytes(32));
