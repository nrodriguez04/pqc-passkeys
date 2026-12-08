# pqc-passkeys

A reference WebAuthn relying party that asks for **post-quantum ML-DSA passkeys** first and falls back to classical ES256.

> **Experimental.** This is a learning and reference project that nobody has reviewed. Don't use it to protect real accounts.

## Why

Almost every passkey today signs with ES256 (ECDSA on P-256), which a large enough quantum computer could break. ML-DSA (FIPS 204) is NIST's post-quantum signature standard, and RFC 9964 (May 2026) gave it COSE identifiers, so WebAuthn can carry it now. Support is still thin, though. Very few authenticators create ML-DSA passkeys, and some platforms quietly return ES256 when you ask for ML-DSA.

This repo shows what a relying party needs to do, verifying each step in readable code.

## What it does

- Registration offers `ML-DSA-65 (-49)`, then `ML-DSA-44 (-48)`, then `ML-DSA-87 (-50)`, then `ES256 (-7)`, in that order.
- Parses RFC 9964 `AKP` COSE keys and verifies pure ML-DSA signatures (empty context) over `authenticatorData || SHA-256(clientDataJSON)`.
- Runs the standard WebAuthn checks: challenge, origin, rpIdHash, user presence and verification, sign counter, and single-use 5-minute challenges.
- Reports which algorithm your authenticator actually used, and flags classical credentials for upgrade.
- Includes a **software ML-DSA authenticator** (`test/soft-authenticator.ts`) that produces real byte-level WebAuthn responses for testing.

All crypto comes from audited libraries ([`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) and [`@noble/curves`](https://github.com/paulmillr/noble-curves)). This repo implements no primitives.

## Run it

```bash
npm install
npm test        # 10 tests: all ML-DSA levels + ES256, tampering, phishing origin, wrong rpId, counter rollback
npm start       # http://localhost:3000
```

Open `http://localhost:3000`, create a passkey, then sign in. The badge shows whether you got a post-quantum or a classical credential.

To get an ML-DSA passkey in a real browser today, use an authenticator that supports it, such as 1Password (8.12.44 or later), or a security key with ML-DSA firmware.

| Env var | Default |
|---|---|
| `PORT` | `3000` |
| `RP_ID` | `localhost` |
| `ORIGIN` | `http://localhost:$PORT` |
| `DATA_FILE` | `data/db.json` |

## What changes compared with classical passkeys

| | ES256 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|
| Public key | 65 B | 1,312 B | 1,952 B | 2,592 B |
| Signature | ~72 B | 2,420 B | 3,309 B | 4,627 B |

In practice that means:
- Size your credential storage for keys up to about 2.6 KB.
- Raise request body limits, since an ML-DSA-87 assertion is about 10 KB as base64url.
- Always keep a classical fallback during migration, or most users can't register.
- Track the algorithm per credential so you can push users to re-enroll and later retire ES256.

## Layout

```
src/cose.ts       COSE key parsing (EC2 + AKP/ML-DSA)
src/verify.ts     signature verification (library calls only)
src/webauthn.ts   registration + authentication ceremonies
src/server.ts     Express RP (JSON-file store)
public/           plain-JS browser client
test/             software authenticator + tests
```

## Known limitations

- Attestation: requests `none`. It checks packed self-attestation if an authenticator sends it anyway, but it doesn't verify attestation certificate chains or FIDO MDS metadata.
- No sessions after login. The demo only verifies the ceremony.
- Single-process, in-memory challenge store, and a JSON file for credentials.
- The rest of the stack, such as hybrid ML-KEM TLS and session-token signing, is out of scope, but it matters as much as the passkey.

## Roadmap

- [ ] Browser extension software authenticator so anyone can test ML-DSA passkeys
- [ ] "PQC passkey readiness" check that reports what your browser and authenticator actually return
- [ ] Hybrid / composite (ES256 + ML-DSA) experiments
- [ ] Relying-party migration guide

## References

- [FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- RFC 9964: ML-DSA for JOSE and COSE
- [W3C WebAuthn Level 3](https://www.w3.org/TR/webauthn-3/)

## License

MIT
