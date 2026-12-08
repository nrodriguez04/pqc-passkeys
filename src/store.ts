// Minimal JSON-file store. Fine for a demo; swap for a real database
// (note: ML-DSA public keys are up to 2,592 bytes, so size columns accordingly).

import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { b64url, fromB64url } from "./util.js";
import { randomBytes } from "@noble/hashes/utils.js";

export interface User {
  id: string; // base64url WebAuthn user handle
  username: string;
}

export interface Credential {
  credentialId: string;
  userId: string;
  alg: number;
  publicKey: Uint8Array;
  signCount: number;
  aaguid: string;
  attestationFormat: string;
  transports?: string[];
  createdAt: string;
}

const FILE = process.env.DATA_FILE ?? "data/db.json";

interface Db {
  users: User[];
  credentials: (Omit<Credential, "publicKey"> & { publicKey: string })[];
}

function load(): Db {
  if (!existsSync(FILE)) return { users: [], credentials: [] };
  return JSON.parse(readFileSync(FILE, "utf8"));
}

let db = load();
function save() {
  mkdirSync(FILE.replace(/\/[^/]*$/, ""), { recursive: true });
  writeFileSync(FILE, JSON.stringify(db, null, 2));
}

const hydrate = (c: Db["credentials"][number]): Credential => ({ ...c, publicKey: fromB64url(c.publicKey) });

export const store = {
  getOrCreateUser(username: string): User {
    let u = db.users.find((x) => x.username === username);
    if (!u) {
      u = { id: b64url(randomBytes(16)), username };
      db.users.push(u);
      save();
    }
    return u;
  },
  getUser: (id: string) => db.users.find((u) => u.id === id),
  credentialsFor: (userId: string) => db.credentials.filter((c) => c.userId === userId).map(hydrate),
  getCredential(id: string): Credential | undefined {
    const c = db.credentials.find((x) => x.credentialId === id);
    return c && hydrate(c);
  },
  allCredentials: () => db.credentials.map(hydrate),
  addCredential(c: Credential & Record<string, unknown>) {
    db.credentials.push({
      credentialId: c.credentialId,
      userId: c.userId,
      alg: c.alg,
      publicKey: b64url(c.publicKey),
      signCount: c.signCount,
      aaguid: c.aaguid,
      attestationFormat: c.attestationFormat,
      transports: c.transports,
      createdAt: c.createdAt,
    });
    save();
  },
  updateSignCount(id: string, n: number) {
    const c = db.credentials.find((x) => x.credentialId === id);
    if (c) {
      c.signCount = n;
      save();
    }
  },
  /** For tests. */
  reset() {
    db = { users: [], credentials: [] };
  },
};
