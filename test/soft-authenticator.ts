// A software WebAuthn authenticator used by the tests. It produces the same
// byte-level structures a real authenticator would, signing with ML-DSA or ES256.
// Test-only: keys live in memory, nothing is protected.

import { Encoder } from "cbor-x";
import { sha256 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { p256 } from "@noble/curves/nist.js";
import { COSE_ALG } from "../src/cose.js";
import { b64url, concat } from "../src/util.js";

const cbor = new Encoder({ mapsAsObjects: false, useRecords: false });
const DSA: Record<number, typeof ml_dsa65> = {
  [COSE_ALG.ML_DSA_44]: ml_dsa44,
  [COSE_ALG.ML_DSA_65]: ml_dsa65,
  [COSE_ALG.ML_DSA_87]: ml_dsa87,
};

export class SoftAuthenticator {
  readonly credentialId = randomBytes(16);
  private secretKey: Uint8Array;
  private publicKey: Uint8Array;
  signCount = 0;

  constructor(readonly alg: number, readonly origin: string, readonly rpId: string) {
    if (alg === COSE_ALG.ES256) {
      this.secretKey = p256.utils.randomSecretKey();
      this.publicKey = p256.getPublicKey(this.secretKey, false);
    } else {
      const k = DSA[alg].keygen(randomBytes(32));
      this.secretKey = k.secretKey;
      this.publicKey = k.publicKey;
    }
  }

  private coseKey(): Uint8Array {
    if (this.alg === COSE_ALG.ES256) {
      return cbor.encode(
        new Map<number, unknown>([
          [1, 2],
          [3, this.alg],
          [-1, 1],
          [-2, this.publicKey.slice(1, 33)],
          [-3, this.publicKey.slice(33, 65)],
        ]),
      );
    }
    return cbor.encode(new Map<number, unknown>([[1, 7], [3, this.alg], [-1, this.publicKey]]));
  }

  private sign(data: Uint8Array): Uint8Array {
    if (this.alg === COSE_ALG.ES256) return p256.sign(data, this.secretKey, { format: "der", prehash: true });
    return DSA[this.alg].sign(data, this.secretKey);
  }

  private authData(withCredential: boolean): Uint8Array {
    const flags = 0x01 | 0x04 | (withCredential ? 0x40 : 0); // UP | UV | AT
    const counter = new Uint8Array(4);
    new DataView(counter.buffer).setUint32(0, this.signCount);
    const head = concat(sha256(new TextEncoder().encode(this.rpId)), new Uint8Array([flags]), counter);
    if (!withCredential) return head;
    const len = new Uint8Array(2);
    new DataView(len.buffer).setUint16(0, this.credentialId.length);
    return concat(head, new Uint8Array(16), len, this.credentialId, this.coseKey());
  }

  private clientData(type: string, challenge: string): Uint8Array {
    return new TextEncoder().encode(JSON.stringify({ type, challenge, origin: this.origin, crossOrigin: false }));
  }

  create(challenge: string) {
    const clientDataJSON = this.clientData("webauthn.create", challenge);
    const attestationObject = cbor.encode(
      new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", this.authData(true)]]),
    );
    return {
      id: b64url(this.credentialId),
      rawId: b64url(this.credentialId),
      type: "public-key" as const,
      response: { clientDataJSON: b64url(clientDataJSON), attestationObject: b64url(attestationObject) },
    };
  }

  get(challenge: string, userHandle?: string) {
    this.signCount++;
    const clientDataJSON = this.clientData("webauthn.get", challenge);
    const authenticatorData = this.authData(false);
    const signature = this.sign(concat(authenticatorData, sha256(clientDataJSON)));
    return {
      id: b64url(this.credentialId),
      rawId: b64url(this.credentialId),
      type: "public-key" as const,
      response: {
        clientDataJSON: b64url(clientDataJSON),
        authenticatorData: b64url(authenticatorData),
        signature: b64url(signature),
        userHandle: userHandle ?? null,
      },
    };
  }
}
