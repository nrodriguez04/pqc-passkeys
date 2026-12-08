// Browser side: plain WebAuthn calls, no framework.

const $ = (id) => document.getElementById(id);
const b64urlToBuf = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0)).buffer;
const bufToB64url = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function post(path, body) {
  const r = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return r.json();
}

function show(result) {
  const status = $("status");
  if (!result.ok) {
    status.innerHTML = `<span class="badge fail">Failed</span> ${result.error}`;
  } else if (result.postQuantum) {
    status.innerHTML = `<span class="badge pq">Post-quantum</span> ${result.algName}`;
  } else {
    status.innerHTML = `<span class="badge classic">Classical fallback</span> ${result.algName}. Your authenticator doesn't create ML-DSA passkeys yet.`;
  }
  $("out").hidden = false;
  $("out").textContent = JSON.stringify(result, null, 2);
}

function creationOptions(o) {
  return {
    ...o,
    challenge: b64urlToBuf(o.challenge),
    user: { ...o.user, id: b64urlToBuf(o.user.id) },
    excludeCredentials: o.excludeCredentials.map((c) => ({ ...c, id: b64urlToBuf(c.id) })),
  };
}

$("register").onclick = async () => {
  try {
    const { flowId, publicKey, error } = await post("/register/options", { username: $("username").value });
    if (error) return show({ ok: false, error });
    const cred = await navigator.credentials.create({ publicKey: creationOptions(publicKey) });
    const credential = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        attestationObject: bufToB64url(cred.response.attestationObject),
        transports: cred.response.getTransports?.() ?? [],
      },
    };
    show(await post("/register/verify", { flowId, credential }));
  } catch (e) {
    show({ ok: false, error: e.message });
  }
};

$("login").onclick = async () => {
  try {
    const { flowId, publicKey } = await post("/login/options", {});
    const cred = await navigator.credentials.get({ publicKey: { ...publicKey, challenge: b64urlToBuf(publicKey.challenge) } });
    const credential = {
      id: cred.id,
      rawId: bufToB64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: bufToB64url(cred.response.clientDataJSON),
        authenticatorData: bufToB64url(cred.response.authenticatorData),
        signature: bufToB64url(cred.response.signature),
        userHandle: cred.response.userHandle ? bufToB64url(cred.response.userHandle) : null,
      },
    };
    show(await post("/login/verify", { flowId, credential }));
  } catch (e) {
    show({ ok: false, error: e.message });
  }
};
