(() => {
  const LS_KEY = "zsad_gate_pw";
  const SS_KEY = "zsad_gate_pw";
  const gate = document.getElementById("gate");
  const form = document.getElementById("gate-form");
  const input = document.getElementById("gate-pw");
  const btn = document.getElementById("gate-submit");
  const remember = document.getElementById("gate-remember");
  const errEl = document.getElementById("gate-err");

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function clearSaved() {
    try { localStorage.removeItem(LS_KEY); } catch {}
    try { sessionStorage.removeItem(SS_KEY); } catch {}
  }

  function savePassword(pw, persist) {
    try {
      if (persist) {
        localStorage.setItem(LS_KEY, pw);
        sessionStorage.removeItem(SS_KEY);
      } else {
        sessionStorage.setItem(SS_KEY, pw);
        localStorage.removeItem(LS_KEY);
      }
    } catch {}
  }

  function loadSaved() {
    try {
      const ls = localStorage.getItem(LS_KEY);
      if (ls) return { pw: ls, persist: true };
    } catch {}
    try {
      const ss = sessionStorage.getItem(SS_KEY);
      if (ss) return { pw: ss, persist: false };
    } catch {}
    return null;
  }

  async function gunzipText(buf) {
    const stream = new Blob([buf]).stream().pipeThrough(new DecompressionStream("gzip"));
    return new Response(stream).text();
  }

  async function decryptOneVault(vault, baseKey) {
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: b64ToBytes(vault.salt),
        iterations: vault.iter,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const plainGz = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(vault.iv) },
      aesKey,
      b64ToBytes(vault.ct)
    );
    const jsonText = await gunzipText(plainGz);
    return JSON.parse(jsonText);
  }

  function injectScript(code) {
    const s = document.createElement("script");
    s.textContent = code;
    document.body.appendChild(s);
  }

  async function tryUnlock(pw, persist, isAuto) {
    errEl.hidden = true;
    btn.disabled = true;
    btn.textContent = "解密中…";
    try {
      const [resMain, resFigs] = await Promise.all([
        fetch("assets/vault.json", { cache: "no-cache" }),
        fetch("assets/vault_figs.json", { cache: "no-cache" }),
      ]);
      if (!resMain.ok || !resFigs.ok) throw new Error("vault fetch failed");
      const [vaultMain, vaultFigs] = await Promise.all([resMain.json(), resFigs.json()]);

      const enc = new TextEncoder();
      const baseKey = await crypto.subtle.importKey(
        "raw",
        enc.encode(pw),
        "PBKDF2",
        false,
        ["deriveKey"]
      );

      const [payload, figsMap] = await Promise.all([
        decryptOneVault(vaultMain, baseKey),
        decryptOneVault(vaultFigs, baseKey),
      ]);

      const blobUrls = {};
      for (const [relPath, b64] of Object.entries(figsMap || {})) {
        const bytes = b64ToBytes(b64);
        blobUrls[relPath] = URL.createObjectURL(new Blob([bytes], { type: "image/webp" }));
      }
      window.ZSAD_FIG_BLOBS = blobUrls;

      savePassword(pw, persist);
      injectScript(payload.data);
      injectScript(payload.app);

      if (gate && gate.parentNode) gate.parentNode.removeChild(gate);
      document.body.classList.remove("locked");
    } catch {
      clearSaved();
      btn.disabled = false;
      btn.textContent = "进入";
      if (!isAuto) {
        errEl.textContent = "密码不对，再试一次";
        errEl.hidden = false;
        input.focus();
        input.select();
      } else {
        input.focus();
      }
    }
  }

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const pw = input.value;
    if (!pw) {
      input.focus();
      return;
    }
    tryUnlock(pw, remember.checked, false);
  });

  const saved = loadSaved();
  if (saved && saved.pw) {
    remember.checked = saved.persist;
    tryUnlock(saved.pw, saved.persist, true);
  } else {
    input.focus();
  }
})();
