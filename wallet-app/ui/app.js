(() => {
  "use strict";

  const tokenMeta = document.querySelector('meta[name="quod-token"]');
  const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  const state = {
    status: null,
    balances: null,
    explorer: null,
    apiInfo: null,
    apiKeyVisible: false,
    generatedMnemonic: "",
    generatedWords: [],
    quizIndices: [],
    seedMasked: false,
    activeView: "wallet",
    chatMode: "mode_a",
    addrValidateTimer: null,
    autoRefreshTimer: null,
    autoRefreshBusy: false,
  };

  function $(id) { return document.getElementById(id); }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtInt(n) {
    const num = Number(n || 0);
    return Number.isFinite(num) ? num.toLocaleString("en-US") : "0";
  }

  function fmtAmount(v) {
    if (v === undefined || v === null) return "0";
    const s = String(v).trim();
    if (!s) return "0";
    const neg = s.startsWith("-");
    const raw = neg ? s.slice(1) : s;
    const dot = raw.indexOf(".");
    const whole = dot >= 0 ? raw.slice(0, dot) : raw;
    const frac = dot >= 0 ? raw.slice(dot + 1) : "";
    const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    return (neg ? "-" : "") + (frac ? `${grouped}.${frac}` : grouped);
  }

  function shortHex(hex, head = 10, tail = 8) {
    if (!hex || hex.length <= head + tail + 3) return hex || "—";
    return hex.slice(0, head) + "…" + hex.slice(-tail);
  }

  async function api(method, path, body) {
    const headers = { "X-Quod-Token": SESSION_TOKEN };
    const opts = { method, headers, credentials: "same-origin" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    let data = {};
    try { data = await resp.json(); } catch (_err) { data = { error: `HTTP ${resp.status}` }; }
    if (!resp.ok) throw new Error(data.error || `Request failed (${resp.status})`);
    return data;
  }

  function showAuthAlert(msg, kind = "error") {
    const box = $("auth-alert");
    box.textContent = msg;
    box.className = "alert " + (kind === "success" ? "alert-success" : "alert-error");
    box.classList.remove("hidden");
  }

  function hideAuthAlert() { $("auth-alert").classList.add("hidden"); }

  let toastTimer = null;
  function showToast(msg, ok = true) {
    const box = $("toast-banner");
    box.textContent = msg;
    box.className = "toast " + (ok ? "toast-ok" : "toast-err");
    box.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => box.classList.add("hidden"), 3600);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`Copied ${label}.`, true);
    } catch (_err) {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      showToast(`Copied ${label}.`, true);
    }
  }

  // =========================================================================
  // Pure-JS ISO/IEC 18004 QR Code (Version 4-L, Byte Mode, 33x33) -> SVG
  // =========================================================================
  const QR_V4_L = (() => {
    const EXP = new Uint8Array(512);
    const LOG = new Uint8Array(256);
    let x = 1;
    for (let i = 0; i < 255; i++) {
      EXP[i] = x;
      LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];

    function gfMul(a, b) { return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]; }
    function rsGenerator(degree) {
      let poly = [1];
      for (let i = 0; i < degree; i++) {
        const next = new Array(poly.length + 1).fill(0);
        const factor = EXP[i];
        for (let j = 0; j < poly.length; j++) {
          next[j] ^= poly[j];
          next[j + 1] ^= gfMul(poly[j], factor);
        }
        poly = next;
      }
      return poly;
    }
    function rsRemainder(data, ecCount) {
      const gen = rsGenerator(ecCount);
      const rem = new Uint8Array(ecCount);
      for (let i = 0; i < data.length; i++) {
        const factor = data[i] ^ rem[0];
        for (let j = 0; j < ecCount - 1; j++) rem[j] = rem[j + 1];
        rem[ecCount - 1] = 0;
        for (let j = 0; j < ecCount; j++) rem[j] ^= gfMul(gen[j + 1], factor);
      }
      return rem;
    }
    function encodeV4L(text) {
      const bytes = new TextEncoder().encode(text);
      const DATA_CAP = 80;
      const EC_LEN = 20;
      const SIZE = 33;
      const bits = [];
      const pushBits = (val, len) => { for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1); };
      const usableLen = Math.min(bytes.length, DATA_CAP - 2);
      pushBits(0b0100, 4);
      pushBits(usableLen, 8);
      for (let i = 0; i < usableLen; i++) pushBits(bytes[i], 8);
      const maxBits = DATA_CAP * 8;
      for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
      while (bits.length % 8 !== 0) bits.push(0);
      const codewords = [];
      for (let i = 0; i < bits.length; i += 8) {
        let b = 0;
        for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
        codewords.push(b);
      }
      const pads = [0xec, 0x11];
      let pi = 0;
      while (codewords.length < DATA_CAP) { codewords.push(pads[pi % 2]); pi++; }
      const ec = rsRemainder(codewords, EC_LEN);
      const allBytes = codewords.concat(Array.from(ec));
      const stream = [];
      for (const b of allBytes) for (let i = 7; i >= 0; i--) stream.push((b >> i) & 1);
      for (let i = 0; i < 7; i++) stream.push(0);
      const mat = Array.from({ length: SIZE }, () => new Int8Array(SIZE));
      const reserved = Array.from({ length: SIZE }, () => new Uint8Array(SIZE));
      function setFn(r, c, dark) {
        if (r < 0 || c < 0 || r >= SIZE || c >= SIZE) return;
        mat[r][c] = dark ? 1 : -1;
        reserved[r][c] = 1;
      }
      function drawFinder(top, left) {
        for (let dr = -1; dr <= 7; dr++) {
          for (let dc = -1; dc <= 7; dc++) {
            const r = top + dr, c = left + dc;
            if (r < 0 || c < 0 || r >= SIZE || c >= SIZE) continue;
            const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
            const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
            const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
            setFn(r, c, inOuter && (isBorder || isCenter));
          }
        }
      }
      function drawAlign(cr, cc) {
        for (let dr = -2; dr <= 2; dr++)
          for (let dc = -2; dc <= 2; dc++)
            setFn(cr + dr, cc + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
      }
      drawFinder(0, 0); drawFinder(0, SIZE - 7); drawFinder(SIZE - 7, 0); drawAlign(26, 26);
      for (let i = 8; i < SIZE - 8; i++) { setFn(6, i, i % 2 === 0); setFn(i, 6, i % 2 === 0); }
      for (let i = 0; i <= 8; i++) { if (!reserved[8][i]) reserved[8][i] = 1; if (!reserved[i][8]) reserved[i][8] = 1; }
      for (let i = SIZE - 8; i < SIZE; i++) { reserved[8][i] = 1; reserved[i][8] = 1; }
      setFn(SIZE - 8, 8, true);
      let bitIdx = 0, upward = true;
      for (let col = SIZE - 1; col > 0; col -= 2) {
        if (col === 6) col--;
        for (let step = 0; step < SIZE; step++) {
          const r = upward ? SIZE - 1 - step : step;
          for (let dc = 0; dc < 2; dc++) {
            const c = col - dc;
            if (!reserved[r][c]) {
              const bit = bitIdx < stream.length ? stream[bitIdx++] : 0;
              mat[r][c] = (((r + c) % 2 === 0) ? (bit ^ 1) : bit) ? 1 : -1;
            }
          }
        }
        upward = !upward;
      }
      const fmt = 0x77c4;
      const fmtBit = (i) => ((fmt >> i) & 1) === 1;
      const coords1 = [[8,0],[8,1],[8,2],[8,3],[8,4],[8,5],[8,7],[8,8],[7,8],[5,8],[4,8],[3,8],[2,8],[1,8],[0,8]];
      const coords2 = [[SIZE-1,8],[SIZE-2,8],[SIZE-3,8],[SIZE-4,8],[SIZE-5,8],[SIZE-6,8],[SIZE-7,8],[8,SIZE-8],[8,SIZE-7],[8,SIZE-6],[8,SIZE-5],[8,SIZE-4],[8,SIZE-3],[8,SIZE-2],[8,SIZE-1]];
      for (let i = 0; i < 15; i++) {
        const dark = fmtBit(14 - i);
        mat[coords1[i][0]][coords1[i][1]] = dark ? 1 : -1;
        mat[coords2[i][0]][coords2[i][1]] = dark ? 1 : -1;
      }
      return { size: SIZE, mat };
    }
    function renderSvg(text) {
      const { size, mat } = encodeV4L(text);
      const quiet = 2, dim = size + quiet * 2;
      const ns = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(ns, "svg");
      svg.setAttribute("viewBox", `0 0 ${dim} ${dim}`);
      svg.setAttribute("shape-rendering", "crispEdges");
      const bg = document.createElementNS(ns, "rect");
      bg.setAttribute("width", String(dim)); bg.setAttribute("height", String(dim)); bg.setAttribute("fill", "#FFFFFF");
      svg.appendChild(bg);
      const dParts = [];
      for (let r = 0; r < size; r++)
        for (let c = 0; c < size; c++)
          if (mat[r][c] === 1) dParts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
      const path = document.createElementNS(ns, "path");
      path.setAttribute("d", dParts.join("")); path.setAttribute("fill", "#111318");
      svg.appendChild(path);
      return svg;
    }
    return { renderSvg };
  })();

  // =========================================================================
  // Auth / Onboarding
  // =========================================================================
  function setAuthTab(tabName) {
    hideAuthAlert();
    ["unlock", "create", "restore"].forEach((name) => {
      $("panel-" + name).classList.toggle("hidden", name !== tabName);
    });
  }

  function wipeSeedDom() {
    state.generatedMnemonic = "";
    state.generatedWords = [];
    state.quizIndices = [];
    state.seedMasked = false;
    clearNode($("seed-grid"));
    clearNode($("quiz-fields"));
    $("create-preview-addr").textContent = "qod1…";
    $("seed-stage").classList.add("hidden");
    $("btn-toggle-seed").classList.add("hidden");
    $("btn-copy-seed").classList.add("hidden");
    $("create-password").value = "";
    $("create-password-confirm").value = "";
    $("create-passphrase").value = "";
  }

  function wipeSensitiveAppDom() {
    wipeSeedDom();
    state.apiInfo = null;
    state.apiKeyVisible = false;
    clearNode($("qr-container"));
    clearNode($("ov-tx-tbody"));
    clearNode($("chat-messages"));
    $("ov-address-pill").textContent = "qod1…";
    $("node-address").textContent = "—";
    $("fp-slh").textContent = "—";
    $("fp-kem").textContent = "—";
    $("fp-iroh").textContent = "—";
    $("api-key-display").textContent = "quod-sk-••••••••••••••••••••••••";
    $("api-snippet").textContent = "";
    $("chat-input").value = "";
    $("send-to").value = "";
    $("send-amount").value = "";
    $("send-memo").value = "";
    $("restore-mnemonic").value = "";
    $("restore-passphrase").value = "";
    $("restore-password").value = "";
    $("restore-password-confirm").value = "";
    $("unlock-password").value = "";
  }

  function renderAuthScreen(status) {
    wipeSeedDom();
    $("auth-screen").classList.remove("hidden");
    $("app-shell").classList.add("hidden");
    const w = status.wallet || {};
    $("auth-node-pill").textContent = status.local_sandbox
      ? `Local Sandbox · #${status.height}`
      : `${(status.network || "mainnet").toUpperCase()} · #${status.height}`;

    $("btn-back-unlock-1").classList.toggle("hidden", !w.exists);
    $("btn-back-unlock-2").classList.toggle("hidden", !w.exists);

    if (w.exists) {
      $("unlock-label").textContent = w.label || "Quod Wallet";
      $("unlock-address").textContent = w.address || "Encrypted local keystore";
      $("unlock-net-badge").textContent = (w.network || status.network || "mainnet").toUpperCase();
      setAuthTab("unlock");
      $("unlock-password").focus();
    } else {
      setAuthTab("create");
    }
  }

  function pickThreeQuizIndices() {
    const pool = Array.from({ length: 24 }, (_, i) => i);
    for (let i = pool.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [pool[i], pool[j]] = [pool[j], pool[i]];
    }
    return pool.slice(0, 3).sort((a, b) => a - b);
  }

  function renderSeedGrid() {
    const grid = $("seed-grid");
    clearNode(grid);
    state.generatedWords.forEach((word, i) => {
      const li = el("li", "seed-word");
      li.appendChild(el("span", "seed-idx", String(i + 1).padStart(2, "0")));
      li.appendChild(el("span", "", state.seedMasked ? "••••••" : word));
      grid.appendChild(li);
    });
  }

  function renderQuizFields() {
    const container = $("quiz-fields");
    clearNode(container);
    state.quizIndices.forEach((idx) => {
      const grp = el("div", "form-group");
      const lbl = el("label", "", `Word #${idx + 1}`);
      lbl.setAttribute("for", `quiz-word-${idx}`);
      const inp = document.createElement("input");
      inp.id = `quiz-word-${idx}`;
      inp.type = "text";
      inp.autocomplete = "off";
      inp.spellcheck = false;
      inp.required = true;
      grp.appendChild(lbl);
      grp.appendChild(inp);
      container.appendChild(grp);
    });
  }

  async function handleGenerateSeed() {
    hideAuthAlert();
    try {
      const res = await api("POST", "/api/wallet/generate", {
        network: $("create-network").value,
        passphrase: $("create-passphrase").value,
      });
      state.generatedMnemonic = res.mnemonic;
      state.generatedWords = res.words;
      state.quizIndices = pickThreeQuizIndices();
      state.seedMasked = false;
      $("create-preview-addr").textContent = res.preview_address || res.address || "qod1…";
      renderSeedGrid();
      renderQuizFields();
      $("seed-stage").classList.remove("hidden");
      $("btn-toggle-seed").classList.remove("hidden");
      $("btn-toggle-seed").textContent = "Hide Words";
      $("btn-copy-seed").classList.remove("hidden");
    } catch (err) {
      showAuthAlert(err.message);
    }
  }

  async function handleCreateSubmit(ev) {
    ev.preventDefault();
    hideAuthAlert();
    if (!state.generatedMnemonic) { showAuthAlert("Generate your 24-word phrase first."); return; }
    for (const idx of state.quizIndices) {
      const got = ($(`quiz-word-${idx}`).value || "").trim().toLowerCase();
      if (got !== state.generatedWords[idx]) {
        showAuthAlert(`Word #${idx + 1} does not match. Check your backup and try again.`);
        return;
      }
    }
    const pw = $("create-password").value;
    if (pw.length < 8) { showAuthAlert("Password must be at least 8 characters."); return; }
    if (pw !== $("create-password-confirm").value) { showAuthAlert("Passwords do not match."); return; }
    try {
      const res = await api("POST", "/api/wallet/create", {
        mnemonic: state.generatedMnemonic,
        passphrase: $("create-passphrase").value,
        password: pw,
        label: $("create-label").value.trim() || "Primary Wallet",
        network: $("create-network").value,
        force_overwrite: true,
      });
      wipeSeedDom();
      enterAppShell(res.status, res.balances);
      showToast("Wallet created and encrypted.", true);
    } catch (err) {
      showAuthAlert(err.message);
    }
  }

  async function handleRestoreSubmit(ev) {
    ev.preventDefault();
    hideAuthAlert();
    const mnemonic = $("restore-mnemonic").value.trim().replace(/\s+/g, " ");
    const pw = $("restore-password").value;
    if (pw.length < 8) { showAuthAlert("Password must be at least 8 characters."); return; }
    if (pw !== $("restore-password-confirm").value) { showAuthAlert("Passwords do not match."); return; }
    try {
      const res = await api("POST", "/api/wallet/restore", {
        mnemonic,
        passphrase: $("restore-passphrase").value,
        password: pw,
        label: $("restore-label").value.trim() || "Restored Wallet",
        network: $("restore-network").value,
        force_overwrite: true,
      });
      $("restore-mnemonic").value = "";
      $("restore-passphrase").value = "";
      $("restore-password").value = "";
      $("restore-password-confirm").value = "";
      enterAppShell(res.status, res.balances);
      showToast("Wallet restored.", true);
    } catch (err) {
      showAuthAlert(err.message);
    }
  }

  async function handleUnlockSubmit(ev) {
    ev.preventDefault();
    hideAuthAlert();
    const pw = $("unlock-password").value;
    const rememberKeyring = $("unlock-remember-keyring") ? $("unlock-remember-keyring").checked : true;
    try {
      const res = await api("POST", "/api/wallet/unlock", { password: pw, remember_keyring: rememberKeyring });
      $("unlock-password").value = "";
      enterAppShell(res.status, res.balances);
      showToast("Wallet unlocked.", true);
    } catch (err) {
      showAuthAlert(err.message);
    }
  }

  // =========================================================================
  // Modals (Send / Receive)
  // =========================================================================
  function openModal(id) {
    $(id).classList.remove("hidden");
    if (id === "modal-send") {
      $("send-result").classList.add("hidden");
      $("send-to").focus();
    }
  }
  function closeModal(id) { $(id).classList.add("hidden"); }

  // =========================================================================
  // Workspace Navigation & Rendering
  // =========================================================================
  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    ["wallet", "chat", "provide", "node"].forEach((v) => {
      $("view-" + v).classList.toggle("hidden", v !== viewName);
    });
    if (viewName === "provide" || viewName === "node" || viewName === "chat") {
      refreshExplorer();
    }
    if (viewName === "node") {
      refreshApiKeyInfo();
    }
    if (viewName === "wallet" || viewName === "provide") {
      refreshBalances();
    }
  }

  function enterAppShell(status, balances) {
    state.status = status;
    state.balances = balances;
    $("auth-screen").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    renderTopbar(status);
    renderOverview(balances);
    refreshExplorer();
    refreshApiKeyInfo();
    startAutoRefresh();
    switchView("wallet");
  }

  function isAnyModalOpen() {
    const ms = $("modal-send");
    const mr = $("modal-receive");
    return Boolean((ms && !ms.classList.contains("hidden")) || (mr && !mr.classList.contains("hidden")));
  }

  function stopAutoRefresh() {
    if (state.autoRefreshTimer) {
      clearInterval(state.autoRefreshTimer);
      state.autoRefreshTimer = null;
    }
    state.autoRefreshBusy = false;
  }

  function startAutoRefresh() {
    stopAutoRefresh();
    state.autoRefreshTimer = setInterval(async () => {
      if (state.autoRefreshBusy) return;
      if (!state.balances || $("app-shell").classList.contains("hidden")) return;
      if (isAnyModalOpen()) return;
      state.autoRefreshBusy = true;
      try {
        const [status, bal] = await Promise.all([
          api("GET", "/api/status"),
          api("GET", "/api/wallet/balances"),
        ]);
        state.status = status;
        state.balances = bal;
        renderTopbar(status);
        renderOverview(bal);
        if (state.activeView === "provide" || state.activeView === "node" || state.activeView === "chat") {
          await refreshExplorer(true);
        }
      } catch (_err) {
        // Silent background poll; lock screen handles session lock cleanly
      } finally {
        state.autoRefreshBusy = false;
      }
    }, 5000);
  }

  function renderTopbar(status) {
    if (!status) return;
    const isSandbox = Boolean(status.local_sandbox);
    $("top-mode-badge").textContent = isSandbox
      ? "LOCAL SANDBOX"
      : (status.network || "mainnet").toUpperCase();
    $("sandbox-notice").classList.toggle("hidden", !isSandbox);
    $("top-height-pill").textContent = `Block #${fmtInt(status.height)}`;
    renderAutoProvide(status.auto_provide);
    updateBondUnlockPreview();
  }

  function renderAutoProvide(ap) {
    if (!ap || !$("btn-toggle-auto-provide")) return;
    const enabled = Boolean(ap.enabled);
    const badge = $("ap-badge");
    badge.textContent = enabled ? "Active · Optimal" : "Inactive";
    badge.className = enabled ? "badge badge-emerald" : "badge badge-ink";
    const btn = $("btn-toggle-auto-provide");
    btn.textContent = enabled ? "Stop Auto-Provide" : "Start Auto-Provide";
    btn.className = enabled ? "btn btn-secondary btn-full" : "btn btn-primary btn-full";
    if (ap.model && $("ap-model")) $("ap-model").value = ap.model;
    if (ap.target_pct && $("ap-pct")) $("ap-pct").value = String(ap.target_pct);
    const bar = $("ap-strategy");
    bar.textContent = ap.strategy || (enabled ? "Running optimal serving strategy." : "Inactive — click Start Auto-Provide to begin.");
    bar.className = enabled ? "ap-strategy-bar ap-active" : "ap-strategy-bar";
  }

  async function handleToggleAutoProvide() {
    const curEnabled = Boolean(state.status && state.status.auto_provide && state.status.auto_provide.enabled);
    const wantEnabled = !curEnabled;
    const btn = $("btn-toggle-auto-provide");
    btn.disabled = true;
    try {
      const res = await api("POST", "/api/provide/auto", {
        enabled: wantEnabled,
        model: $("ap-model").value,
      });
      state.status = res.status;
      state.balances = res.balances;
      renderTopbar(res.status);
      renderOverview(res.balances);
      refreshExplorer();
      showToast(wantEnabled ? "Auto-Provide started." : "Auto-Provide stopped.", true);
    } catch (err) {
      showToast(err.message, false);
    } finally {
      btn.disabled = false;
    }
  }

  function renderOverview(bal) {
    if (!bal) return;
    $("ov-wallet-label").textContent = bal.label || "Quod Wallet";
    $("bal-total").textContent = fmtAmount(bal.total);
    $("bal-liquid").textContent = fmtAmount(bal.liquid_unlocked);
    $("bal-locked").textContent = fmtAmount(bal.locked_nonbond);
    $("bal-bonded").textContent = fmtAmount(bal.bonded_active);
    $("sb-liquid-avail").textContent = `${fmtAmount(bal.liquid_unlocked)} quods`;
    $("prov-liquid-avail").textContent = `${fmtAmount(bal.liquid_unlocked)} quods`;

    const pq = bal.pq_identity || {};
    $("ov-deriv-path").textContent = pq.derivation_path || "m/44'/9001'/0'";
    $("ov-address-pill").textContent = bal.address || "—";
    $("node-address").textContent = bal.address || "—";
    $("fp-slh").textContent = pq.slh_dsa_pk_hex || "—";
    $("fp-kem").textContent = pq.ml_kem_pk_fp_hex || "—";
    $("fp-iroh").textContent = pq.iroh_node_id_hex || "—";

    const qrBox = $("qr-container");
    clearNode(qrBox);
    if (bal.address) qrBox.appendChild(QR_V4_L.renderSvg(bal.address));

    const txs = bal.tx_history || bal.recent_transactions || [];
    $("ov-tx-count").textContent = `${txs.length} ${txs.length === 1 ? "entry" : "entries"}`;
    const tbody = $("ov-tx-tbody");
    clearNode(tbody);
    if (txs.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No activity yet.");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    txs.forEach((tx) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono-code", tx.block_height ? `#${fmtInt(tx.block_height)}` : "Mempool"));
      const kindTd = el("td");
      const labelMap = {
        devnet_grant: "Sandbox Grant",
        por_reward: "Block Reward",
        transfer: "Sent",
        receive: "Received",
        self_transfer: "Self Transfer",
        provider_bond: "Provider Bond",
      };
      kindTd.appendChild(el("span", "badge badge-ink", labelMap[tx.kind] || tx.kind));
      tr.appendChild(kindTd);
      tr.appendChild(el("td", "", tx.memo || shortHex(tx.to_address, 14, 8)));
      tr.appendChild(el("td", "num", `${fmtAmount(tx.amount)} quods`));
      tr.appendChild(el("td", "num muted", tx.fee && tx.fee !== "0" ? `${fmtAmount(tx.fee)}` : "—"));
      tr.appendChild(el("td", "mono-code", shortHex(tx.tx_id, 10, 6)));
      tbody.appendChild(tr);
    });
  }

  async function refreshBalances() {
    try {
      const [status, bal] = await Promise.all([
        api("GET", "/api/status"),
        api("GET", "/api/wallet/balances"),
      ]);
      state.status = status;
      state.balances = bal;
      renderTopbar(status);
      renderOverview(bal);
    } catch (err) {
      showToast(err.message, false);
    }
  }

  // =========================================================================
  // Send & Provider Bond
  // =========================================================================
  function scheduleAddressValidation() {
    if (state.addrValidateTimer) clearTimeout(state.addrValidateTimer);
    const val = $("send-to").value.trim();
    const ind = $("send-addr-status");
    if (!val) {
      ind.textContent = "Enter a valid Quod address";
      ind.className = "addr-indicator muted";
      return;
    }
    state.addrValidateTimer = setTimeout(async () => {
      try {
        const res = await api("GET", `/api/address/validate?addr=${encodeURIComponent(val)}`);
        if (res.valid) {
          ind.textContent = `Valid ${(res.network || "").toUpperCase()} address`;
          ind.className = "addr-indicator addr-valid";
        } else {
          ind.textContent = res.error || "Invalid address checksum";
          ind.className = "addr-indicator addr-invalid";
        }
      } catch (_err) {
        ind.textContent = "Could not validate address";
        ind.className = "addr-indicator addr-invalid";
      }
    }, 180);
  }

  function updateBondUnlockPreview() {
    const blocks = parseInt($("bond-lock-blocks").value || "0", 10);
    const curHeight = state.status ? Number(state.status.height || 0) : 0;
    const prev = $("bond-unlock-preview");
    if (Number.isFinite(blocks) && blocks >= 16) {
      prev.textContent = `Unlocks at block #${fmtInt(curHeight + 1 + blocks)} (${blocks} blocks from next block).`;
    } else {
      prev.textContent = "Minimum lock duration is 16 blocks.";
    }
  }

  async function handleSendSubmit(ev) {
    ev.preventDefault();
    const box = $("send-result");
    box.classList.add("hidden");
    try {
      const res = await api("POST", "/api/tx/send", {
        to_address: $("send-to").value.trim(),
        amount: $("send-amount").value.trim(),
        fee: $("send-fee").value.trim(),
        memo: $("send-memo").value.trim(),
      });
      if (res.status) { state.status = res.status; renderTopbar(res.status); }
      state.balances = res.balances;
      renderOverview(res.balances);
      box.textContent = res.pending
        ? `Broadcast to mempool · Tx ${shortHex(res.tx.tx_id, 12, 8)} (confirming in next block)`
        : `Confirmed in block #${res.tx.block_height} · Tx ${shortHex(res.tx.tx_id, 12, 8)}`;
      box.classList.remove("hidden");
      $("send-amount").value = "";
      $("send-memo").value = "";
      showToast(`Sent ${fmtAmount(res.tx.amount)} quods.`, true);
    } catch (err) {
      showToast(err.message, false);
    }
  }

  async function handleBondSubmit(ev) {
    ev.preventDefault();
    const box = $("bond-result");
    box.classList.add("hidden");
    try {
      const res = await api("POST", "/api/tx/bond", {
        amount: $("bond-amount").value.trim(),
        lock_blocks: parseInt($("bond-lock-blocks").value, 10),
        model: $("bond-model").value,
        provider_name: $("bond-name").value.trim(),
      });
      state.status = res.status;
      state.balances = res.balances;
      renderTopbar(res.status);
      renderOverview(res.balances);
      refreshExplorer();
      box.textContent = `Bonded ${fmtAmount(res.tx.amount)} quods until block #${fmtInt(res.tx.unlock_height)} for ${res.bond.model}.`;
      box.classList.remove("hidden");
      showToast("Provider bond confirmed.", true);
    } catch (err) {
      showToast(err.message, false);
    }
  }

  // =========================================================================
  // Private AI Chat
  // =========================================================================
  function setChatMode(mode) {
    state.chatMode = mode;
    document.querySelectorAll(".seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.chatMode === mode);
    });
  }

  function appendChatMessage(role, text, receipt) {
    const feed = $("chat-messages");
    const welcome = feed.querySelector(".chat-welcome");
    if (welcome) welcome.remove();

    const row = el("div", `msg-row msg-${role}`);
    row.appendChild(el("div", "msg-bubble", text));

    if (receipt) {
      const det = document.createElement("details");
      det.className = "receipt-disclosure";
      det.appendChild(el("summary", "", `Verified receipt · ${receipt.plaintext_leaks} wire leaks · ${receipt.model}`));
      const grid = el("div", "receipt-grid");
      const rows = [
        ["Provider", receipt.provider_name || shortHex(receipt.provider_address, 12, 8)],
        ["Encryption", receipt.cipher_suite || "ML-KEM-768 + XChaCha20-Poly1305"],
        ["Signature", `${receipt.sig_scheme || "SLH-DSA"} (${fmtInt(receipt.slh_dsa_sig_bytes)} B)`],
        ["Receipt", shortHex(receipt.receipt_hash, 14, 10)],
        ["Spot-ZK", receipt.spot_zk_eligible ? "Eligible" : "Deterministic (T = 0)"],
      ];
      rows.forEach(([k, v]) => {
        grid.appendChild(el("span", "muted", k));
        grid.appendChild(el("span", "", v));
      });
      det.appendChild(grid);
      row.appendChild(det);
    }

    feed.appendChild(row);
    feed.scrollTop = feed.scrollHeight;
  }

  async function handleChatSubmit(ev) {
    ev.preventDefault();
    const input = $("chat-input");
    const prompt = input.value.trim();
    if (!prompt) return;
    const provAddr = $("chat-provider").value;
    const mode = state.chatMode;
    const temp = mode === "unsubsidized" ? 0 : 0.7;

    appendChatMessage("user", prompt, null);
    input.value = "";
    $("btn-chat-send").disabled = true;

    try {
      const res = await api("POST", "/api/ai/chat", {
        prompt,
        mode,
        temperature: temp,
        provider_address: provAddr,
      });
      appendChatMessage("assistant", res.response, res);
    } catch (err) {
      appendChatMessage("assistant", `Error: ${err.message}`, null);
    } finally {
      $("btn-chat-send").disabled = false;
      input.focus();
    }
  }

  // =========================================================================
  // OpenAI-Compatible API Key Panel (Node Tab)
  // =========================================================================
  function renderApiKeyPanel() {
    if (!state.apiInfo) return;
    const { base_url, api_key, models } = state.apiInfo;
    const defaultModel = (models && models.length > 0) ? models[0] : "Qwen2.5-7B-Instruct-FP8-dynamic";
    $("api-base-url").textContent = base_url;
    $("api-key-display").textContent = state.apiKeyVisible
      ? api_key
      : `${api_key.slice(0, 11)}••••••••••••••••••••••••`;
    $("btn-toggle-api-key").textContent = state.apiKeyVisible ? "Hide" : "Reveal";

    const keyForSnippet = state.apiKeyVisible ? api_key : "<YOUR_QUOD_API_KEY>";
    $("api-snippet").textContent =
`# Any OpenAI-compatible client (OMP, OpenAI SDK, curl)
export OPENAI_BASE_URL="${base_url}"
export OPENAI_API_KEY="${keyForSnippet}"

curl -sS ${base_url}/chat/completions \\
  -H "Authorization: Bearer ${keyForSnippet}" \\
  -H "Content-Type: application/json" \\
  -d '{"model":"${defaultModel}","messages":[{"role":"user","content":"Hello Quod"}]}'`;
  }

  async function refreshApiKeyInfo() {
    try {
      state.apiInfo = await api("GET", "/api/api-key");
      renderApiKeyPanel();
    } catch (_err) {
      // Wallet may be locked
    }
  }

  async function handleRotateApiKey() {
    try {
      state.apiInfo = await api("POST", "/api/api-key/rotate", {});
      state.apiKeyVisible = true;
      renderApiKeyPanel();
      showToast("Rotated local API key.", true);
    } catch (err) {
      showToast(err.message, false);
    }
  }

  // =========================================================================
  // Explorer & Providers
  // =========================================================================
  async function refreshExplorer(silent = false) {
    try {
      const [data, gov] = await Promise.all([
        api("GET", "/api/explorer"),
        api("GET", "/api/gov/workloads").catch(() => ({ workloads: [] })),
      ]);
      state.explorer = data;
      const st = data.status || {};
      renderTopbar(st);
      $("ex-height").textContent = fmtInt(st.height);
      $("ex-epoch").textContent = fmtInt(st.epoch_id);
      if ($("ex-peers")) {
        $("ex-peers").textContent = fmtInt(st.peers_connected || 0);
      }
      const surpBits = ((Number(st.surprisal_millibits_total || 0)) / 1000).toFixed(1);
      if ($("ex-verified-work")) {
        $("ex-verified-work").textContent = `${fmtInt(st.verified_inferences_total || 0)} inf · ${surpBits} bits`;
      }
      if ($("prov-verified-inf")) $("prov-verified-inf").textContent = fmtInt(st.verified_inferences_total || 0);
      if ($("prov-surprisal-bits")) $("prov-surprisal-bits").textContent = surpBits;
      if ($("prov-audits-passed")) $("prov-audits-passed").textContent = fmtInt(st.audits_passed_total || 0);
      if ($("prov-blocks-proposed")) $("prov-blocks-proposed").textContent = fmtInt(st.blocks_proposed_total || 0);
      if ($("ex-backend")) {
        $("ex-backend").textContent = st.backend_connected ? "Live GPU Backend" : (st.local_sandbox ? "Sandbox Stub" : "Not Connected");
      }
      if ($("ex-keyring")) {
        const mins = st.autolock_secs ? Math.round(st.autolock_secs / 60) : 0;
        $("ex-keyring").textContent = st.keyring_active
          ? (mins > 0 ? `Active · ${mins}m auto-lock` : "Active (@u)")
          : (mins > 0 ? `Manual · ${mins}m auto-lock` : "Manual");
      }
      $("ex-state-root").textContent = shortHex(st.state_root, 14, 10);
      $("ex-beacon").textContent = shortHex(st.epoch_beacon, 14, 10);

      const provs = data.providers || [];
      $("ex-prov-count").textContent = `${provs.length} active`;
      const pBody = $("ex-providers-tbody");
      clearNode(pBody);

      const sel = $("chat-provider");
      const prevSel = sel.value;
      clearNode(sel);
      if (provs.length === 0) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No active providers — bond a node in Provide";
        sel.appendChild(opt);
        const tr = el("tr");
        const td = el("td", "empty-cell", "No bonded providers yet. Post a bond on the left or connect to peers.");
        td.colSpan = 5;
        tr.appendChild(td);
        pBody.appendChild(tr);
      } else {
        provs.forEach((p) => {
          const opt = document.createElement("option");
          opt.value = p.address;
          opt.textContent = `${p.model} · ${p.name}`;
          sel.appendChild(opt);

          const tr = el("tr");
          tr.appendChild(el("td", "", p.name));
          tr.appendChild(el("td", "mono-code", p.model));
          tr.appendChild(el("td", "num", `${fmtAmount(p.bond_amount)} quods`));
          tr.appendChild(el("td", "num mono-code", `#${fmtInt(p.unlock_height)}`));
          const sTd = el("td");
          sTd.appendChild(el("span", "badge badge-emerald", p.status || "active"));
          tr.appendChild(sTd);
          pBody.appendChild(tr);
        });
      }
      if (prevSel && Array.from(sel.options).some((o) => o.value === prevSel)) sel.value = prevSel;

      const blocks = data.blocks || [];
      $("ex-block-count").textContent = `${blocks.length}`;
      const bBody = $("ex-blocks-tbody");
      clearNode(bBody);
      blocks.forEach((b) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono-code", `#${fmtInt(b.height)}`));
        tr.appendChild(el("td", "mono-code", shortHex(b.block_hash || b.hash, 12, 8)));
        tr.appendChild(el("td", "num", fmtInt(b.tx_count)));
        bBody.appendChild(tr);
      });

      const utxos = data.utxos || [];
      $("ex-utxo-count").textContent = `${utxos.length}`;
      const uBody = $("ex-utxos-tbody");
      clearNode(uBody);
      utxos.forEach((u) => {
        const tr = el("tr");
        tr.appendChild(el("td", "mono-code", u.utxo_id || `${shortHex(u.tx_id, 8, 4)}:${u.vout || 0}`));
        tr.appendChild(el("td", "num", `${fmtAmount(u.amount)} quods`));
        const stTd = el("td");
        if (u.is_bond) stTd.appendChild(el("span", "badge badge-bronze", `Bond #${fmtInt(u.unlock_height)}`));
        else if (u.unlock_height > (st.height || 0)) stTd.appendChild(el("span", "badge badge-ink", `Locked #${fmtInt(u.unlock_height)}`));
        else stTd.appendChild(el("span", "badge badge-emerald", "Available"));
        tr.appendChild(stTd);
        uBody.appendChild(tr);
      });

      const wls = (gov && gov.workloads) ? gov.workloads : [];
      if ($("ex-workloads-count")) $("ex-workloads-count").textContent = `${wls.length} listed`;
      const wBody = $("ex-workloads-tbody");
      if (wBody) {
        clearNode(wBody);
        if (wls.length === 0) {
          const tr = el("tr");
          const td = el("td", "empty-cell", "No permissionless on-chain workloads listed yet.");
          td.colSpan = 5;
          tr.appendChild(td);
          wBody.appendChild(tr);
        } else {
          wls.forEach((w) => {
            const tr = el("tr");
            tr.appendChild(el("td", "mono-code", shortHex(w.workload_id, 10, 8)));
            tr.appendChild(el("td", "mono-code", shortHex(w.curator_address, 12, 8)));
            tr.appendChild(el("td", "num", `${fmtAmount(w.bond_amount)} quods`));
            tr.appendChild(el("td", "num mono-code", `#${fmtInt(w.listed_height)}`));
            const sTd = el("td");
            const badgeCls = w.status === "active" ? "badge badge-emerald" : "badge badge-ink";
            sTd.appendChild(el("span", badgeCls, w.status || "active"));
            tr.appendChild(sTd);
            wBody.appendChild(tr);
          });
        }
      }
    } catch (err) {
      if (!silent) showToast(err.message, false);
    }
  }

  // =========================================================================
  // Lock & Event Wiring
  // =========================================================================
  async function handleLockWallet() {
    try {
      stopAutoRefresh();
      await api("POST", "/api/wallet/lock", {});
      state.balances = null;
      closeModal("modal-send");
      closeModal("modal-receive");
      wipeSensitiveAppDom();
      const status = await api("GET", "/api/status");
      state.status = status;
      renderAuthScreen(status);
      showAuthAlert("Wallet locked.", "success");
    } catch (err) {
      showToast(err.message, false);
    }
  }

  function bindEvents() {
    document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
      btn.addEventListener("click", () => setAuthTab(btn.dataset.authTab));
    });
    $("btn-generate-seed").addEventListener("click", handleGenerateSeed);
    $("btn-toggle-seed").addEventListener("click", () => {
      state.seedMasked = !state.seedMasked;
      $("btn-toggle-seed").textContent = state.seedMasked ? "Reveal Words" : "Hide Words";
      renderSeedGrid();
    });
    $("btn-copy-seed").addEventListener("click", () => {
      if (state.generatedMnemonic) copyText(state.generatedMnemonic, "24-word phrase");
    });

    $("form-unlock").addEventListener("submit", handleUnlockSubmit);
    $("form-create").addEventListener("submit", handleCreateSubmit);
    $("form-restore").addEventListener("submit", handleRestoreSubmit);

    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    $("btn-open-send").addEventListener("click", () => openModal("modal-send"));
    $("btn-open-receive").addEventListener("click", () => openModal("modal-receive"));
    $("btn-open-api-tab").addEventListener("click", () => switchView("node"));

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
    });
    document.querySelectorAll(".modal-backdrop").forEach((bg) => {
      bg.addEventListener("click", (ev) => { if (ev.target === bg) closeModal(bg.id); });
    });
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") { closeModal("modal-send"); closeModal("modal-receive"); }
    });

    document.querySelectorAll(".seg-btn").forEach((btn) => {
      btn.addEventListener("click", () => setChatMode(btn.dataset.chatMode));
    });

    $("btn-lock-wallet").addEventListener("click", handleLockWallet);
    $("btn-refresh-overview").addEventListener("click", refreshBalances);
    $("btn-refresh-explorer").addEventListener("click", refreshExplorer);
    $("btn-copy-address").addEventListener("click", () => {
      if (state.balances && state.balances.address) copyText(state.balances.address, "Quod address");
    });

    $("btn-copy-api-url").addEventListener("click", () => {
      if (state.apiInfo) copyText(state.apiInfo.base_url, "API base URL");
    });
    $("btn-toggle-api-key").addEventListener("click", () => {
      state.apiKeyVisible = !state.apiKeyVisible;
      renderApiKeyPanel();
    });
    $("btn-copy-api-key").addEventListener("click", () => {
      if (state.apiInfo) copyText(state.apiInfo.api_key, "local API key");
    });
    $("btn-rotate-api-key").addEventListener("click", handleRotateApiKey);
    $("btn-copy-snippet").addEventListener("click", () => {
      copyText($("api-snippet").textContent, "quick-connect snippet");
    });

    $("send-to").addEventListener("input", scheduleAddressValidation);
    $("bond-lock-blocks").addEventListener("input", updateBondUnlockPreview);
    $("form-send").addEventListener("submit", handleSendSubmit);
    $("form-bond").addEventListener("submit", handleBondSubmit);
    $("form-chat").addEventListener("submit", handleChatSubmit);
    if ($("btn-toggle-auto-provide")) {
      $("btn-toggle-auto-provide").addEventListener("click", handleToggleAutoProvide);
    }
  }

  async function bootstrap() {
    bindEvents();
    try {
      const status = await api("GET", "/api/status");
      state.status = status;
      if (status.wallet && status.wallet.unlocked) {
        const bal = await api("GET", "/api/wallet/balances");
        enterAppShell(status, bal);
      } else {
        renderAuthScreen(status);
      }
    } catch (err) {
      showAuthAlert(`Failed to connect to local Quod node: ${err.message}`);
    }
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
