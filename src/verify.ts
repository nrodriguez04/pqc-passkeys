// Signature verification. All crypto comes from audited libraries
// (@noble/post-quantum, @noble/curves). Nothing here implements a primitive.

import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { p256 } from "@noble/curves/nist.js";
import { COSE_ALG, type ParsedCoseKey } from "./cose.js";

const ML_DSA = {
  [COSE_ALG.ML_DSA_44]: ml_dsa44,
  [COSE_ALG.ML_DSA_65]: ml_dsa65,
  [COSE_ALG.ML_DSA_87]: ml_dsa87,
} as const;

/**
 * Verify a WebAuthn assertion or attestation signature over `data`
 * (authenticatorData || SHA-256(clientDataJSON)).
 */
export function verifySignature(key: ParsedCoseKey, data: Uint8Array, signature: Uint8Array): boolean {
  try {
    if (key.alg === COSE_ALG.ES256) {
      // WebAuthn ES256 signatures are DER-encoded; the message is hashed with SHA-256.
      return p256.verify(signature, data, key.publicKey, { format: "der", prehash: true, lowS: false });
    }
    const dsa = ML_DSA[key.alg as keyof typeof ML_DSA];
    if (!dsa) return false;
    // RFC 9964: pure ML-DSA with an empty context string.
    return dsa.verify(signature, data, key.publicKey);
  } catch {
    return false;
  }
}
