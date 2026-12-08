import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyRegistration, verifyAuthentication, type RpConfig } from "../src/webauthn.js";
import { COSE_ALG, ML_DSA_PUBKEY_LEN } from "../src/cose.js";
import { newChallenge, fromB64url, b64url } from "../src/util.js";
import { SoftAuthenticator } from "./soft-authenticator.js";

const rp: RpConfig = { rpId: "localhost", origin: "http://localhost:3000", requireUserVerification: true };

function enroll(alg: number) {
  const authr = new SoftAuthenticator(alg, rp.origin, rp.rpId);
  const challenge = newChallenge();
  const reg = verifyRegistration(authr.create(challenge), challenge, rp);
  return { authr, cred: { ...reg } };
}

for (const [name, alg] of Object.entries(COSE_ALG)) {
  test(`${name}: register then sign in`, () => {
    const { authr, cred } = enroll(alg);
    assert.equal(cred.alg, alg);
    if (alg !== COSE_ALG.ES256) assert.equal(cred.publicKey.length, ML_DSA_PUBKEY_LEN[alg]);

    const challenge = newChallenge();
    const r = verifyAuthentication(authr.get(challenge), challenge, cred, rp);
    assert.equal(r.newSignCount, 1);
    assert.ok(r.userVerified);
  });
}

test("rejects a tampered ML-DSA signature", () => {
  const { authr, cred } = enroll(COSE_ALG.ML_DSA_65);
  const challenge = newChallenge();
  const res = authr.get(challenge);
  const sig = fromB64url(res.response.signature);
  sig[100] ^= 0x01;
  res.response.signature = b64url(sig);
  assert.throws(() => verifyAuthentication(res, challenge, cred, rp), /signature invalid/);
});

test("rejects a signature from a different ML-DSA key", () => {
  const { cred } = enroll(COSE_ALG.ML_DSA_65);
  const attacker = new SoftAuthenticator(COSE_ALG.ML_DSA_65, rp.origin, rp.rpId);
  const challenge = newChallenge();
  const res = attacker.get(challenge);
  res.rawId = cred.credentialId;
  assert.throws(() => verifyAuthentication(res, challenge, cred, rp), /signature invalid/);
});

test("rejects wrong challenge", () => {
  const { authr, cred } = enroll(COSE_ALG.ML_DSA_65);
  assert.throws(() => verifyAuthentication(authr.get(newChallenge()), newChallenge(), cred, rp), /challenge/);
});

test("rejects phishing origin", () => {
  const evil = new SoftAuthenticator(COSE_ALG.ML_DSA_65, "https://evil.example", rp.rpId);
  const challenge = newChallenge();
  assert.throws(() => verifyRegistration(evil.create(challenge), challenge, rp), /origin/);
});

test("rejects credential scoped to another rpId", () => {
  const other = new SoftAuthenticator(COSE_ALG.ML_DSA_65, rp.origin, "evil.example");
  const challenge = newChallenge();
  assert.throws(() => verifyRegistration(other.create(challenge), challenge, rp), /rpIdHash/);
});

test("rejects a sign counter that goes backwards", () => {
  const { authr, cred } = enroll(COSE_ALG.ML_DSA_65);
  const c1 = newChallenge();
  const r1 = verifyAuthentication(authr.get(c1), c1, cred, rp);
  const updated = { ...cred, signCount: r1.newSignCount + 5 };
  const c2 = newChallenge();
  assert.throws(() => verifyAuthentication(authr.get(c2), c2, updated, rp), /signCount/);
});

test("post-quantum-only registration rejects an ES256 credential", () => {
  const authr = new SoftAuthenticator(COSE_ALG.ES256, rp.origin, rp.rpId);
  const challenge = newChallenge();
  const pqOnly = new Set<number>([COSE_ALG.ML_DSA_44, COSE_ALG.ML_DSA_65, COSE_ALG.ML_DSA_87]);
  assert.throws(() => verifyRegistration(authr.create(challenge), challenge, rp, pqOnly), /did not allow/);
});
