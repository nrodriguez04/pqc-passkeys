// COSE key parsing for the algorithms this relying party accepts.
//
// ML-DSA keys follow RFC 9964: key type AKP (7), with the raw FIPS 204
// public key in the "pub" parameter (label -1).
// ES256 keys follow RFC 9053: key type EC2 (2), curve P-256 (1), x (-2), y (-3).

import { decode } from "cbor-x";

export const COSE_ALG = {
  ES256: -7,
  ML_DSA_44: -48,
  ML_DSA_65: -49,
  ML_DSA_87: -50,
} as const;

export type CoseAlg = (typeof COSE_ALG)[keyof typeof COSE_ALG];

export const ALG_NAMES: Record<number, string> = {
  [COSE_ALG.ES256]: "ES256 (ECDSA P-256), classical",
  [COSE_ALG.ML_DSA_44]: "ML-DSA-44, post-quantum",
  [COSE_ALG.ML_DSA_65]: "ML-DSA-65, post-quantum",
  [COSE_ALG.ML_DSA_87]: "ML-DSA-87, post-quantum",
};

// FIPS 204, Table 2: public key sizes in bytes.
export const ML_DSA_PUBKEY_LEN: Record<number, number> = {
  [COSE_ALG.ML_DSA_44]: 1312,
  [COSE_ALG.ML_DSA_65]: 1952,
  [COSE_ALG.ML_DSA_87]: 2592,
};

export const isPostQuantum = (alg: number) => alg in ML_DSA_PUBKEY_LEN;

const KTY_EC2 = 2;
const KTY_AKP = 7;

export interface ParsedCoseKey {
  alg: CoseAlg;
  /** ES256: uncompressed SEC1 point (65 bytes). ML-DSA: raw FIPS 204 public key. */
  publicKey: Uint8Array;
}

function toMap(input: Uint8Array | Map<number, unknown>): Map<number, unknown> {
  if (input instanceof Map) return input;
  const decoded = decode(input);
  if (decoded instanceof Map) return decoded;
  // cbor-x decodes integer-keyed maps to plain objects by default.
  const m = new Map<number, unknown>();
  for (const [k, v] of Object.entries(decoded as object)) m.set(Number(k), v);
  return m;
}

function bytes(v: unknown, what: string): Uint8Array {
  if (v instanceof Uint8Array) return new Uint8Array(v);
  throw new Error(`COSE key: ${what} missing or not a byte string`);
}

export function parseCoseKey(input: Uint8Array | Map<number, unknown>): ParsedCoseKey {
  const m = toMap(input);
  const kty = m.get(1);
  const alg = m.get(3) as number;

  if (alg === COSE_ALG.ES256) {
    if (kty !== KTY_EC2) throw new Error("COSE key: ES256 requires kty EC2");
    if (m.get(-1) !== 1) throw new Error("COSE key: ES256 requires crv P-256");
    const x = bytes(m.get(-2), "x");
    const y = bytes(m.get(-3), "y");
    if (x.length !== 32 || y.length !== 32) throw new Error("COSE key: bad P-256 coordinate length");
    const pub = new Uint8Array(65);
    pub[0] = 0x04;
    pub.set(x, 1);
    pub.set(y, 33);
    return { alg, publicKey: pub };
  }

  if (isPostQuantum(alg)) {
    if (kty !== KTY_AKP) throw new Error("COSE key: ML-DSA requires kty AKP (7)");
    const pub = bytes(m.get(-1), "pub");
    if (pub.length !== ML_DSA_PUBKEY_LEN[alg]) {
      throw new Error(`COSE key: ML-DSA public key is ${pub.length} bytes, expected ${ML_DSA_PUBKEY_LEN[alg]}`);
    }
    return { alg: alg as CoseAlg, publicKey: pub };
  }

  throw new Error(`COSE key: unsupported alg ${alg}`);
}
