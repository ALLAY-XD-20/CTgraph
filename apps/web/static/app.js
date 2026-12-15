let csrfToken = "";

async function api(path, method = "GET", body = null) {
  const headers = {};
  if (body !== null) headers["Content-Type"] = "application/json";
  if (csrfToken && method !== "GET") headers["X-CSRF-Token"] = csrfToken;
  const resp = await fetch(path, {
    method,
    headers,
    body: body !== null ? JSON.stringify(body) : null,
    credentials: "same-origin",
  });
  return resp.json();
}

function escapeText(str) {
  const div = document.createElement("div");
  div.textContent = String(str ?? "");
  return div.textContent;
}

function renderTable(containerEl, headers, rows) {
  containerEl.replaceChildren();
  const table = document.createElement("table");
  const thead = document.createElement("thead");
  const htr = document.createElement("tr");
  for (const h of headers) {
    const th = document.createElement("th");
    th.textContent = h;
    htr.appendChild(th);
  }
  thead.appendChild(htr);
  table.appendChild(thead);
  const tbody = document.createElement("tbody");
  for (const row of rows) {
    const tr = document.createElement("tr");
    for (const cell of row) {
      const td = document.createElement("td");
      td.textContent = escapeText(cell);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  containerEl.appendChild(table);
}

async function refreshDashboard() {
  const sess = await api("/api/session");
  if (!sess.ok) {
    document.getElementById("session-status").textContent = "Signed out";
    return;
  }
  csrfToken = sess.csrf_token;
  document.getElementById("session-status").textContent = `Signed in: ${sess.username}`;
  const dash = await api("/api/dashboard");
  if (!dash.ok) return;

  const keysEl = document.getElementById("keys-list");
  keysEl.textContent = JSON.stringify({ public_keys: dash.public_keys, devices: dash.devices }, null, 2);

  renderTable(
    document.getElementById("containers-table"),
    ["Container ID", "Filename", "Key Version", "Cipher", "KEM", "Integrity", "Signature", "Recovery", "Updated"],
    dash.containers.map((c) => [
      c.container_id, c.filename, `v${c.active_key_version}`, c.cipher, c.kem_mode,
      c.integrity_valid ? "valid" : "corrupted", c.signature_status, c.recovery_status, c.updated_at,
    ])
  );
  renderTable(
    document.getElementById("audit-table"),
    ["Timestamp", "Actor", "Action", "Details"],
    dash.audit_logs.map((a) => [a.timestamp, a.actor, a.action, a.detail_json])
  );
}

document.getElementById("btn-register").addEventListener("click", async () => {
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;
  const res = await api("/api/auth/register", "POST", { username, password });
  document.getElementById("auth-msg").textContent = res.ok ? "Registered. You can now sign in." : res.error;
});

document.getElementById("btn-login").addEventListener("click", async () => {
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;
  const res = await api("/api/auth/login", "POST", { username, password });
  if (res.ok) {
    csrfToken = res.csrf_token;
    document.getElementById("auth-msg").textContent = "Authenticated.";
    await refreshDashboard();
  } else {
    document.getElementById("auth-msg").textContent = res.error;
  }
});

document.getElementById("btn-logout").addEventListener("click", async () => {
  await api("/api/auth/logout", "POST", {});
  csrfToken = "";
  await refreshDashboard();
});

document.getElementById("btn-reg-key").addEventListener("click", async () => {
  try {
    const bundle = JSON.parse(document.getElementById("pubkey-json").value);
    const res = await api("/api/keys", "POST", { public_key: bundle });
    document.getElementById("auth-msg").textContent = res.ok ? `Key registered: ${res.fingerprint}` : res.error;
    await refreshDashboard();
  } catch (err) {
    document.getElementById("auth-msg").textContent = String(err);
  }
});

document.getElementById("btn-reg-device").addEventListener("click", async () => {
  const device_name = document.getElementById("device-name").value;
  const platform = document.getElementById("device-platform").value;
  const res = await api("/api/devices", "POST", { device_name, platform });
  document.getElementById("auth-msg").textContent = res.ok ? "Device registered." : res.error;
  await refreshDashboard();
});

document.getElementById("btn-inspect").addEventListener("click", async () => {
  const file = document.getElementById("ctgraph-file").files[0];
  if (!file) return;
  const buf = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let i = 0; i < buf.length; i++) binary += String.fromCharCode(buf[i]);
  const res = await api("/api/containers/inspect", "POST", {
    filename: file.name,
    container_b64: btoa(binary),
  });
  document.getElementById("inspect-out").textContent = JSON.stringify(res, null, 2);
  await refreshDashboard();
});

document.getElementById("btn-anticlone").addEventListener("click", async () => {
  const file = document.getElementById("ctgraph-file").files[0];
  if (!file) return;
  const buf = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let i = 0; i < buf.length; i++) binary += String.fromCharCode(buf[i]);
  const res = await api("/api/containers/verify-authenticity", "POST", {
    filename: file.name,
    container_b64: btoa(binary),
    register_if_genuine: false,
  });
  document.getElementById("inspect-out").textContent = JSON.stringify(res, null, 2);
  await refreshDashboard();
});

document.getElementById("btn-client-encrypt").addEventListener("click", async () => {
  const file = document.getElementById("local-file").files[0];
  if (!file) return;
  const data = await file.arrayBuffer();
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);
  const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
  document.getElementById("client-encrypt-out").textContent = JSON.stringify({
    mode: "client-side-webcrypto-aes-256-gcm",
    plaintext_bytes: data.byteLength,
    ciphertext_bytes: ct.byteLength,
    iv_hex: Array.from(iv).map((b) => b.toString(16).padStart(2, "0")).join(""),
    ephemeral_key_sha256: await digestHex(rawKey),
    note: "Plaintext never transmitted to server.",
  }, null, 2);
});

async function digestHex(bytes) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(d).map((b) => b.toString(16).padStart(2, "0")).join("");
}

refreshDashboard();
