// WebAuthn relying-party verification, written out step by step so each
// check from the WebAuthn Level 3 spec (sections 7.1 and 7.2) is visible.

import { Decoder } from "cbor-x";
import { sha256 } from "@noble/hashes/sha2.js";
import { parseCoseKey, type ParsedCoseKey, COSE_ALG } from "./cose.js";
import { verifySignature } from "./verify.js";
import { b64url, fromB64url, concat, equalBytes } from "./util.js";

const cbor = new Decoder({ mapsAsObjects: false, useRecords: false });

/** Algorithms offered at registration, in order of preference. */
export const PUB_KEY_CRED_PARAMS = [
  { type: "public-key", alg: COSE_ALG.ML_DSA_65 },
  { type: "public-key", alg: COSE_ALG.ML_DSA_44 },
  { type: "public-key", alg: COSE_ALG.ML_DSA_87 },
  { type: "public-key", alg: COSE_ALG.ES256 }, // classical fallback
] as const;

const ALLOWED_ALGS = new Set<number>(PUB_KEY_CRED_PARAMS.map((p) => p.alg));

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;
const FLAG_ED = 0x80;

export interface RpConfig {
  rpId: string;
  origin: string;
  requireUserVerification: boolean;
}

export interface AuthData {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  credential?: { aaguid: Uint8Array; credentialId: Uint8Array; key: ParsedCoseKey; coseKeyBytes: number };
}

export function parseAuthData(data: Uint8Array): AuthData {
  if (data.length < 37) throw new Error("authenticatorData too short");
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const rpIdHash = data.slice(0, 32);
  const flags = data[32];
  const signCount = view.getUint32(33);
  const out: AuthData = { rpIdHash, flags, signCount };

  if (flags & FLAG_AT) {
    let p = 37;
    const aaguid = data.slice(p, p + 16);
    p += 16;
    const idLen = view.getUint16(p);
    p += 2;
    const credentialId = data.slice(p, p + idLen);
    p += idLen;
    const rest = data.slice(p);
    // The COSE key may be followed by an extensions map when ED is set.
    const items: unknown[] = [];
    cbor.decodeMultiple(rest, (item: unknown) => {
      items.push(item);
    });
    if (items.length < 1) throw new Error("missing credential public key");
    if (!(flags & FLAG_ED) && items.length > 1) throw new Error("unexpected trailing data in authenticatorData");
    const key = parseCoseKey(items[0] as Map<number, unknown>);
    out.credential = { aaguid, credentialId, key, coseKeyBytes: rest.length };
  }
  return out;
}

interface ClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
}

function checkClientData(clientDataJSON: Uint8Array, type: string, expectedChallenge: string, rp: RpConfig): void {
  const c = JSON.parse(new TextDecoder().decode(clientDataJSON)) as ClientData;
  if (c.type !== type) throw new Error(`clientData.type is ${c.type}, expected ${type}`);
  if (c.challenge !== expectedChallenge) throw new Error("challenge mismatch");
  if (c.origin !== rp.origin) throw new Error(`origin ${c.origin} not allowed`);
  if (c.crossOrigin) throw new Error("cross-origin requests not allowed");
}

function checkFlags(ad: AuthData, rp: RpConfig): void {
  if (!equalBytes(ad.rpIdHash, sha256(new TextEncoder().encode(rp.rpId)))) throw new Error("rpIdHash mismatch");
  if (!(ad.flags & FLAG_UP)) throw new Error("user not present");
  if (rp.requireUserVerification && !(ad.flags & FLAG_UV)) throw new Error("user not verified");
}

export interface RegistrationResponse {
  id: string;
  rawId: string;
  type: "public-key";
  response: { clientDataJSON: string; attestationObject: string; transports?: string[] };
}

export interface VerifiedRegistration {
  credentialId: string;
  alg: number;
  publicKey: Uint8Array;
  signCount: number;
  aaguid: string;
  attestationFormat: string;
  userVerified: boolean;
  coseKeyBytes: number;
  transports?: string[];
}

export function verifyRegistration(
  res: RegistrationResponse,
  expectedChallenge: string,
  rp: RpConfig,
  allowedAlgs: Set<number> = ALLOWED_ALGS,
): VerifiedRegistration {
  const clientDataJSON = fromB64url(res.response.clientDataJSON);
  checkClientData(clientDataJSON, "webauthn.create", expectedChallenge, rp);

  const att = cbor.decode(fromB64url(res.response.attestationObject)) as Map<string, unknown>;
  const fmt = att.get("fmt") as string;
  const authData = new Uint8Array(att.get("authData") as Uint8Array);
  const ad = parseAuthData(authData);
  checkFlags(ad, rp);
  if (!ad.credential) throw new Error("no attested credential data");

  const { key, credentialId, aaguid, coseKeyBytes } = ad.credential;
  if (!allowedAlgs.has(key.alg)) {
    throw new Error(`authenticator returned alg ${key.alg}, which this request did not allow (it ignored the post-quantum-only request)`);
  }
  if (b64url(credentialId) !== res.rawId) throw new Error("credential id mismatch");

  // We request attestation "none". If an authenticator sends packed
  // self-attestation anyway, check that signature with the new key; other
  // formats are recorded but not trust-verified (see README).
  if (fmt === "packed") {
    const stmt = att.get("attStmt") as Map<string, unknown>;
    if (!stmt.has("x5c")) {
      if (stmt.get("alg") !== key.alg) throw new Error("self-attestation alg mismatch");
      const signed = concat(authData, sha256(clientDataJSON));
      if (!verifySignature(key, signed, new Uint8Array(stmt.get("sig") as Uint8Array))) {
        throw new Error("self-attestation signature invalid");
      }
    }
  }

  return {
    credentialId: b64url(credentialId),
    alg: key.alg,
    publicKey: key.publicKey,
    signCount: ad.signCount,
    aaguid: [...aaguid].map((b) => b.toString(16).padStart(2, "0")).join(""),
    attestationFormat: fmt,
    userVerified: !!(ad.flags & FLAG_UV),
    coseKeyBytes,
    transports: res.response.transports,
  };
}

export interface AuthenticationResponse {
  id: string;
  rawId: string;
  type: "public-key";
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string | null };
}

export interface StoredCredential {
  credentialId: string;
  alg: number;
  publicKey: Uint8Array;
  signCount: number;
}

export function verifyAuthentication(
  res: AuthenticationResponse,
  expectedChallenge: string,
  cred: StoredCredential,
  rp: RpConfig,
): { newSignCount: number; userVerified: boolean; signatureBytes: number } {
  if (res.rawId !== cred.credentialId) throw new Error("unknown credential");
  const clientDataJSON = fromB64url(res.response.clientDataJSON);
  checkClientData(clientDataJSON, "webauthn.get", expectedChallenge, rp);

  const authData = fromB64url(res.response.authenticatorData);
  const ad = parseAuthData(authData);
  checkFlags(ad, rp);

  const signature = fromB64url(res.response.signature);
  const signed = concat(authData, sha256(clientDataJSON));
  if (!verifySignature({ alg: cred.alg as ParsedCoseKey["alg"], publicKey: cred.publicKey }, signed, signature)) {
    throw new Error("signature invalid");
  }

  // Counter check: synced passkeys usually report 0, so only enforce when non-zero.
  if ((ad.signCount !== 0 || cred.signCount !== 0) && ad.signCount <= cred.signCount) {
    throw new Error("signCount did not increase; possible cloned authenticator");
  }

  return { newSignCount: ad.signCount, userVerified: !!(ad.flags & FLAG_UV), signatureBytes: signature.length };
}
