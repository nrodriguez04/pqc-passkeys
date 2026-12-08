import express from "express";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  PUB_KEY_CRED_PARAMS,
  verifyRegistration,
  verifyAuthentication,
  type RpConfig,
  type RegistrationResponse,
  type AuthenticationResponse,
} from "./webauthn.js";
import { ALG_NAMES, isPostQuantum } from "./cose.js";
import { authenticatorName } from "./aaguids.js";
import { newChallenge, b64url } from "./util.js";
import { store } from "./store.js";

const PORT = Number(process.env.PORT ?? 3000);
const rp: RpConfig = {
  rpId: process.env.RP_ID ?? "localhost",
  origin: process.env.ORIGIN ?? `http://localhost:${PORT}`,
  requireUserVerification: true,
};

// Pending ceremonies, keyed by a flow id the client echoes back. Single use, 5 minute TTL.
const flows = new Map<string, { challenge: string; userId?: string; username?: string; pqOnly?: boolean; expires: number }>();
function takeFlow(id: string) {
  const f = flows.get(id);
  flows.delete(id);
  if (!f || f.expires < Date.now()) throw new Error("unknown or expired flow");
  return f;
}

const app = express();
app.use(express.json({ limit: "64kb" })); // ML-DSA-87 responses are ~10 KB base64url
app.use(express.static(join(dirname(fileURLToPath(import.meta.url)), "..", "public")));

app.post("/register/options", (req, res) => {
  const username = String(req.body?.username ?? "").trim();
  if (!/^[\w.@-]{1,64}$/.test(username)) return res.status(400).json({ error: "invalid username" });
  const user = store.getOrCreateUser(username);
  const pqOnly = req.body?.pqOnly === true;
  const params = pqOnly ? PUB_KEY_CRED_PARAMS.filter((p) => isPostQuantum(p.alg)) : PUB_KEY_CRED_PARAMS;
  const challenge = newChallenge();
  const flowId = randomUUID();
  flows.set(flowId, { challenge, userId: user.id, username, pqOnly, expires: Date.now() + 300_000 });
  res.json({
    flowId,
    publicKey: {
      rp: { id: rp.rpId, name: "PQC Passkeys Demo" },
      user: { id: user.id, name: username, displayName: username },
      challenge,
      pubKeyCredParams: params,
      timeout: 300_000,
      attestation: "none",
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      excludeCredentials: store.credentialsFor(user.id).map((c) => ({ type: "public-key", id: c.credentialId })),
    },
  });
});

app.post("/register/verify", (req, res) => {
  try {
    const flow = takeFlow(req.body.flowId);
    const allowed = new Set<number>(
      (flow.pqOnly ? PUB_KEY_CRED_PARAMS.filter((p) => isPostQuantum(p.alg)) : PUB_KEY_CRED_PARAMS).map((p) => p.alg),
    );
    const v = verifyRegistration(req.body.credential as RegistrationResponse, flow.challenge, rp, allowed);
    store.addCredential({ ...v, userId: flow.userId!, createdAt: new Date().toISOString() });
    res.json({
      ok: true,
      username: flow.username,
      alg: v.alg,
      algName: ALG_NAMES[v.alg],
      postQuantum: isPostQuantum(v.alg),
      publicKeyBytes: v.publicKey.length,
      authenticator: authenticatorName(v.aaguid),
      aaguid: v.aaguid,
      requestedPqOnly: !!flow.pqOnly,
      attestationFormat: v.attestationFormat,
    });
  } catch (e) {
    res.status(400).json({ ok: false, error: (e as Error).message });
  }
});

app.post("/login/options", (_req, res) => {
  const challenge = newChallenge();
  const flowId = randomUUID();
  flows.set(flowId, { challenge, expires: Date.now() + 300_000 });
  // Discoverable-credential (usernameless) login: no allowCredentials.
  res.json({ flowId, publicKey: { challenge, rpId: rp.rpId, timeout: 300_000, userVerification: "required" } });
});

app.post("/login/verify", (req, res) => {
  try {
    const flow = takeFlow(req.body.flowId);
    const response = req.body.credential as AuthenticationResponse;
    const cred = store.getCredential(response.rawId);
    if (!cred) throw new Error("unknown credential");
    if (response.response.userHandle && response.response.userHandle !== cred.userId) {
      throw new Error("userHandle does not match credential owner");
    }
    const r = verifyAuthentication(response, flow.challenge, cred, rp);
    store.updateSignCount(cred.credentialId, r.newSignCount);
    const user = store.getUser(cred.userId)!;
    const authenticator = authenticatorName(cred.aaguid);
    res.json({
      ok: true,
      username: user.username,
      alg: cred.alg,
      algName: ALG_NAMES[cred.alg],
      postQuantum: isPostQuantum(cred.alg),
      signatureBytes: r.signatureBytes,
      authenticator,
      // Nudge classical-credential users toward re-enrolling a PQ passkey.
      upgradeRecommended: !isPostQuantum(cred.alg),
    });
  } catch (e) {
    res.status(400).json({ ok: false, error: (e as Error).message });
  }
});

app.get("/credentials", (_req, res) => {
  res.json(
    store.allCredentials().map((c) => ({
      user: store.getUser(c.userId)?.username,
      credentialId: c.credentialId.slice(0, 16) + "…",
      alg: ALG_NAMES[c.alg],
      publicKeyBytes: c.publicKey.length,
      publicKeyPreview: b64url(c.publicKey.slice(0, 12)) + "…",
      createdAt: c.createdAt,
    })),
  );
});

app.listen(PORT, () => {
  console.log(`PQC passkeys demo on ${rp.origin} (rpId ${rp.rpId})`);
});
