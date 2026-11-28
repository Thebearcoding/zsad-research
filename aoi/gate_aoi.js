(() => {
  const LS_KEY = "zsad_gate_pw";
  const SS_KEY = "zsad_gate_pw";
  const mode = document.body.dataset.mode || "guide";
  const gate = document.getElementById("gate");
  const form = document.getElementById("gate-form");
  const input = document.getElementById("gate-pw");
  const btn = document.getElementById("gate-submit");
  const remember = document.getElementById("gate-remember");
  const errEl = document.getElementById("gate-err");
  let PAYLOAD = null;
  let currentRoute = "guide.html";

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

  async function decryptVault(vault, pw) {
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveKey"]);
    const aesKey = await crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: b64ToBytes(vault.salt), iterations: vault.iter, hash: "SHA-256" },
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
    return JSON.parse(await gunzipText(plainGz));
  }

  function resolveVirtualPath(baseRoute, relHref) {
    if (!relHref || relHref === "../") return null;
    if (relHref === "guide.html" || relHref === "../guide.html") return "guide.html";
    const baseDir = baseRoute.includes("/") ? baseRoute.slice(0, baseRoute.lastIndexOf("/") + 1) : "";
    const parts = (baseDir + relHref).split("/");
    const stack = [];
    for (const seg of parts) {
      if (!seg || seg === ".") continue;
      if (seg === "..") stack.pop();
      else stack.push(seg);
    }
    const norm = stack.join("/");
    if (norm === "guide.html") return "guide.html";
    if (norm === "papers" || norm === "papers/") return "papers/index.html";
    if (PAYLOAD && PAYLOAD.papers && PAYLOAD.papers[norm]) return norm;
    return null;
  }

  function renderVirtualPage(route) {
    if (!PAYLOAD) return;
    const htmlStr = route === "guide.html" ? PAYLOAD.guideHtml : (PAYLOAD.papers && PAYLOAD.papers[route]);
    if (!htmlStr) return;
    currentRoute = route;
    const doc = new DOMParser().parseFromString(htmlStr, "text/html");
    document.title = doc.title || "ZSAD 交互速通";
    document.head.querySelectorAll("style[data-vp]").forEach((el) => el.remove());
    doc.head.querySelectorAll("style").forEach((st) => {
      const clone = document.createElement("style");
      clone.dataset.vp = "1";
      clone.textContent = st.textContent;
      document.head.appendChild(clone);
    });
    const scripts = [];
    doc.body.querySelectorAll("script").forEach((s) => {
      scripts.push(s.textContent);
      s.parentNode.removeChild(s);
    });
    document.body.innerHTML = doc.body.innerHTML;
    if (route === "guide.html") {
      const iframe = document.getElementById("station");
      if (iframe) {
        iframe.removeAttribute("src");
        iframe.srcdoc = PAYLOAD.stationHtml;
      }
      const fullLink = document.getElementById("station-full");
      if (fullLink) fullLink.setAttribute("href", "station.html");
    }
    scripts.forEach((code) => {
      const el = document.createElement("script");
      el.textContent = code;
      document.body.appendChild(el);
    });
    window.scrollTo(0, 0);
  }

  function parseHashRoute() {
    const h = location.hash || "";
    if (h.startsWith("#/")) {
      const r = h.slice(2).split("#")[0];
      if (!r || r === "guide.html") return "guide.html";
      if (r === "papers" || r === "papers/") return "papers/index.html";
      if (PAYLOAD && PAYLOAD.papers && PAYLOAD.papers[r]) return r;
      if (PAYLOAD && PAYLOAD.papers && PAYLOAD.papers["papers/" + r + ".html"]) return "papers/" + r + ".html";
    }
    return "guide.html";
  }

  function mountApp(payload) {
    PAYLOAD = payload;
    if (gate && gate.parentNode) gate.parentNode.removeChild(gate);
    document.body.classList.remove("locked");

    document.addEventListener("click", (e) => {
      const a = e.target.closest && e.target.closest("a[href]");
      if (!a) return;
      const raw = a.getAttribute("href");
      if (!raw || a.target === "_blank" || /^(https?:|mailto:|javascript:)/i.test(raw)) return;
      if (raw === "../") return; // allow returning to parent zsad-research site
      if (raw.startsWith("#") && !raw.startsWith("#/")) {
        e.preventDefault();
        const target = document.getElementById(raw.slice(1));
        if (target) target.scrollIntoView({ behavior: "smooth" });
        return;
      }
      const vpath = raw.startsWith("#/") ? raw.slice(2) : resolveVirtualPath(currentRoute, raw);
      if (vpath) {
        e.preventDefault();
        const nextHash = vpath === "guide.html" ? "#/" : "#/" + vpath;
        if (location.hash !== nextHash) history.pushState(null, "", nextHash);
        renderVirtualPage(vpath);
      }
    });

    window.addEventListener("popstate", () => {
      const r = parseHashRoute();
      if (r !== currentRoute) renderVirtualPage(r);
    });

    renderVirtualPage(parseHashRoute());
  }

  function mountStation(payload) {
    document.open();
    document.write(payload.stationHtml);
    document.close();
  }

  async function tryUnlock(pw, persist, isAuto) {
    errEl.hidden = true;
    btn.disabled = true;
    btn.textContent = "解密中…";
    try {
      const res = await fetch("vault.json", { cache: "no-cache" });
      if (!res.ok) throw new Error("vault fetch failed");
      const vault = await res.json();
      const payload = await decryptVault(vault, pw);
      savePassword(pw, persist);
      if (mode === "station") mountStation(payload);
      else mountApp(payload);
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
    if (!pw) { input.focus(); return; }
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
