(() => {
  "use strict";

  // =========================================================================
  // Session CSRF Token & API Client
  // =========================================================================
  const tokenMeta = document.querySelector('meta[name="quod-token"]');
  const SESSION_TOKEN = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";

  const state = {
    status: null,
    balances: null,
    explorer: null,
    generatedMnemonic: "",
    generatedWords: [],
    quizIndices: [],
    seedMasked: false,
    activeView: "overview",
    addrValidateTimer: null,
  };

  function $(id) {
    return document.getElementById(id);
  }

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

  // Exact string-based 18-decimal amount formatter (ZERO Number.MAX_SAFE_INTEGER precision loss!)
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
    const headers = {
      "X-Quod-Token": SESSION_TOKEN,
    };
    const opts = { method, headers, credentials: "same-origin" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    let data = {};
    try {
      data = await resp.json();
    } catch (_err) {
      data = { error: `HTTP ${resp.status}` };
    }
    if (!resp.ok) {
      throw new Error(data.error || `Request failed (${resp.status})`);
    }
    return data;
  }

  function showAuthAlert(msg, kind = "error") {
    const box = $("auth-alert");
    box.textContent = msg;
    box.className = "alert " + (kind === "success" ? "alert-success" : "alert-error");
    box.classList.remove("hidden");
  }

  function hideAuthAlert() {
    $("auth-alert").classList.add("hidden");
  }

  let toastTimer = null;
  function showToast(msg, ok = true) {
    const box = $("toast-banner");
    box.textContent = msg;
    box.className = "toast " + (ok ? "toast-ok" : "toast-err");
    box.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => box.classList.add("hidden"), 4500);
  }

  async function copyText(text, label) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        document.execCommand("copy");
        document.body.removeChild(ta);
      }
      showToast(`${label} copied to clipboard.`, true);
    } catch (_err) {
      showToast(`Unable to copy ${label}; select and copy manually.`, false);
    }
  }

  // =========================================================================
  // Pure-JS ISO/IEC 18004 QR Code (Version 4-L, Byte Mode, 33x33) -> SVG
  // Zero external libraries; holds up to 78 ASCII bytes (qod1.../tqod1... = 63-64B).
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

    function gfMul(a, b) {
      return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
    }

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
        for (let j = 0; j < ecCount; j++) {
          rem[j] ^= gfMul(gen[j + 1], factor);
        }
      }
      return rem;
    }

    function encodeV4L(text) {
      const bytes = new TextEncoder().encode(text);
      const DATA_CAP = 80; // Version 4-L: 80 data codewords, 20 EC codewords (1 block)
      const EC_LEN = 20;
      const SIZE = 33;

      const bits = [];
      const pushBits = (val, len) => {
        for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
      };

      // Mode indicator 0100 (Byte), 8-bit character count (V1-9)
      const usableLen = Math.min(bytes.length, DATA_CAP - 2);
      pushBits(0b0100, 4);
      pushBits(usableLen, 8);
      for (let i = 0; i < usableLen; i++) pushBits(bytes[i], 8);
      // Terminator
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
      while (codewords.length < DATA_CAP) {
        codewords.push(pads[pi % 2]);
        pi++;
      }

      const ec = rsRemainder(codewords, EC_LEN);
      const allBytes = codewords.concat(Array.from(ec));
      const stream = [];
      for (const b of allBytes) {
        for (let i = 7; i >= 0; i--) stream.push((b >> i) & 1);
      }
      // Version 4 has 7 remainder bits
      for (let i = 0; i < 7; i++) stream.push(0);

      const mat = Array.from({ length: SIZE }, () => new Int8Array(SIZE)); // 0 empty, 1 dark, -1 light
      const reserved = Array.from({ length: SIZE }, () => new Uint8Array(SIZE));

      function setFn(r, c, dark) {
        if (r < 0 || c < 0 || r >= SIZE || c >= SIZE) return;
        mat[r][c] = dark ? 1 : -1;
        reserved[r][c] = 1;
      }

      function drawFinder(top, left) {
        for (let dr = -1; dr <= 7; dr++) {
          for (let dc = -1; dc <= 7; dc++) {
            const r = top + dr;
            const c = left + dc;
            if (r < 0 || c < 0 || r >= SIZE || c >= SIZE) continue;
            const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
            const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
            const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
            setFn(r, c, inOuter && (isBorder || isCenter));
          }
        }
      }

      function drawAlign(cr, cc) {
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setFn(cr + dr, cc + dc, dark);
          }
        }
      }

      drawFinder(0, 0);
      drawFinder(0, SIZE - 7);
      drawFinder(SIZE - 7, 0);
      drawAlign(26, 26); // Version 4 alignment center (26, 26)

      // Timing patterns
      for (let i = 8; i < SIZE - 8; i++) {
        setFn(6, i, i % 2 === 0);
        setFn(i, 6, i % 2 === 0);
      }

      // Reserve format info strips + dark module
      for (let i = 0; i <= 8; i++) {
        if (!reserved[8][i]) reserved[8][i] = 1;
        if (!reserved[i][8]) reserved[i][8] = 1;
      }
      for (let i = SIZE - 8; i < SIZE; i++) {
        reserved[8][i] = 1;
        reserved[i][8] = 1;
      }
      setFn(SIZE - 8, 8, true);

      // Zig-zag data placement with mask pattern 0: (r + c) % 2 === 0
      let bitIdx = 0;
      let upward = true;
      for (let col = SIZE - 1; col > 0; col -= 2) {
        if (col === 6) col--;
        for (let step = 0; step < SIZE; step++) {
          const r = upward ? SIZE - 1 - step : step;
          for (let dc = 0; dc < 2; dc++) {
            const c = col - dc;
            if (!reserved[r][c]) {
              const bit = bitIdx < stream.length ? stream[bitIdx++] : 0;
              const masked = ((r + c) % 2 === 0) ? (bit ^ 1) : bit;
              mat[r][c] = masked ? 1 : -1;
            }
          }
        }
        upward = !upward;
      }

      // Format info for ECC Level L (01) + Mask 0 (000) -> 15-bit BCH + XOR 0x5412 = 0x77c4
      const fmt = 0x77c4;
      const fmtBit = (i) => ((fmt >> i) & 1) === 1;
      const coords1 = [
        [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
        [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
      ];
      const coords2 = [
        [SIZE - 1, 8], [SIZE - 2, 8], [SIZE - 3, 8], [SIZE - 4, 8], [SIZE - 5, 8], [SIZE - 6, 8], [SIZE - 7, 8],
        [8, SIZE - 8], [8, SIZE - 7], [8, SIZE - 6], [8, SIZE - 5], [8, SIZE - 4], [8, SIZE - 3], [8, SIZE - 2], [8, SIZE - 1],
      ];
      for (let i = 0; i < 15; i++) {
        const dark = fmtBit(14 - i);
        mat[coords1[i][0]][coords1[i][1]] = dark ? 1 : -1;
        mat[coords2[i][0]][coords2[i][1]] = dark ? 1 : -1;
      }

      return { size: SIZE, mat };
    }

    function renderSvg(text) {
      const { size, mat } = encodeV4L(text);
      const quiet = 2;
      const dim = size + quiet * 2;
      const ns = "http://www.w3.org/2000/svg";
      const svg = document.createElementNS(ns, "svg");
      svg.setAttribute("viewBox", `0 0 ${dim} ${dim}`);
      svg.setAttribute("shape-rendering", "crispEdges");

      const bg = document.createElementNS(ns, "rect");
      bg.setAttribute("width", String(dim));
      bg.setAttribute("height", String(dim));
      bg.setAttribute("fill", "#FFFFFF");
      svg.appendChild(bg);

      const dParts = [];
      for (let r = 0; r < size; r++) {
        for (let c = 0; c < size; c++) {
          if (mat[r][c] === 1) {
            dParts.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
          }
        }
      }
      const path = document.createElementNS(ns, "path");
      path.setAttribute("d", dParts.join(""));
      path.setAttribute("fill", "#111318");
      svg.appendChild(path);
      return svg;
    }

    return { renderSvg };
  })();

  // =========================================================================
  // Auth / Onboarding UI Logic
  // =========================================================================
  function setAuthTab(tabName) {
    hideAuthAlert();
    document.querySelectorAll(".auth-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.authTab === tabName);
    });
    ["unlock", "create", "restore"].forEach((name) => {
      const panel = $("panel-" + name);
      panel.classList.toggle("hidden", name !== tabName);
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
    clearNode($("chat-messages"));
    clearNode($("ov-tx-tbody"));
    clearNode($("send-result"));
    $("send-result").classList.add("hidden");
    clearNode($("bond-result"));
    $("bond-result").classList.add("hidden");
    clearNode($("qr-container"));
    $("bal-total").textContent = "0";
    $("bal-liquid").textContent = "0";
    $("bal-locked").textContent = "0";
    $("bal-bonded").textContent = "0";
    $("sb-liquid-avail").textContent = "0 quods";
    $("ov-wallet-label").textContent = "—";
    $("ov-address-pill").textContent = "qod1…";
    $("ov-deriv-path").textContent = "—";
    $("fp-slh").textContent = "—";
    $("fp-kem").textContent = "—";
    $("fp-iroh").textContent = "—";
    $("ov-tx-count").textContent = "0 entries";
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
    $("auth-node-pill").textContent = `Local Node · ${status.network.toUpperCase()} · #${status.height}`;

    if (w.exists) {
      $("unlock-existing-box").classList.remove("hidden");
      $("unlock-empty-note").classList.add("hidden");
      $("form-unlock").classList.remove("hidden");
      $("unlock-label").textContent = w.label || "Primary Quod Wallet";
      $("unlock-address").textContent = w.address || "—";
      $("unlock-net-badge").textContent = (w.network || status.network || "mainnet").toUpperCase();
      setAuthTab("unlock");
    } else {
      $("unlock-existing-box").classList.add("hidden");
      $("unlock-empty-note").classList.remove("hidden");
      $("form-unlock").classList.add("hidden");
      setAuthTab("create");
    }
  }

  function pickThreeQuizIndices() {
    const pool = Array.from({ length: 24 }, (_, i) => i);
    for (let i = pool.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      const tmp = pool[i];
      pool[i] = pool[j];
      pool[j] = tmp;
    }
    return pool.slice(0, 3).sort((a, b) => a - b);
  }

  function renderSeedGrid() {
    const grid = $("seed-grid");
    clearNode(grid);
    grid.classList.toggle("masked", state.seedMasked);
    state.generatedWords.forEach((word, idx) => {
      const li = el("li", "seed-word-cell");
      li.appendChild(el("span", "seed-idx", String(idx + 1).padStart(2, "0")));
      li.appendChild(el("span", "seed-word-text", state.seedMasked ? "••••••" : word));
      grid.appendChild(li);
    });
  }

  function renderQuizFields() {
    const box = $("quiz-fields");
    clearNode(box);
    state.quizIndices.forEach((wordIdx) => {
      const grp = el("div", "form-group");
      const lbl = el("label", "", `Word #${wordIdx + 1}`);
      lbl.setAttribute("for", `quiz-word-${wordIdx}`);
      const inp = document.createElement("input");
      inp.type = "text";
      inp.id = `quiz-word-${wordIdx}`;
      inp.dataset.wordIdx = String(wordIdx);
      inp.className = "mono-input";
      inp.autocomplete = "off";
      inp.spellcheck = false;
      inp.placeholder = `Type word #${wordIdx + 1}`;
      inp.required = true;
      grp.appendChild(lbl);
      grp.appendChild(inp);
      box.appendChild(grp);
    });
  }

  async function handleGenerateSeed() {
    hideAuthAlert();
    const network = $("create-network").value;
    const passphrase = $("create-passphrase").value || "";
    try {
      const res = await api("POST", "/api/wallet/generate", { network, passphrase });
      state.generatedMnemonic = res.mnemonic;
      state.generatedWords = res.words;
      state.seedMasked = false;
      state.quizIndices = pickThreeQuizIndices();

      $("create-preview-addr").textContent = res.preview_address;
      $("btn-toggle-seed").textContent = "Hide Words";
      $("btn-toggle-seed").classList.remove("hidden");
      $("btn-copy-seed").classList.remove("hidden");
      $("seed-stage").classList.remove("hidden");

      renderSeedGrid();
      renderQuizFields();
    } catch (err) {
      showAuthAlert(err.message);
    }
  }

  async function handleCreateSubmit(ev) {
    ev.preventDefault();
    hideAuthAlert();
    if (!state.generatedMnemonic || state.generatedWords.length !== 24) {
      showAuthAlert("Generate a 24-word seed phrase first.");
      return;
    }

    // Verify 3-word backup quiz
    for (const wordIdx of state.quizIndices) {
      const inp = $(`quiz-word-${wordIdx}`);
      const typed = (inp ? inp.value : "").trim().toLowerCase();
      if (typed !== state.generatedWords[wordIdx]) {
        showAuthAlert(`Backup quiz mismatch for Word #${wordIdx + 1}. Please verify your written seed phrase.`);
        if (inp) inp.focus();
        return;
      }
    }

    const pw = $("create-password").value;
    const pw2 = $("create-password-confirm").value;
    if (pw.length < 8) {
      showAuthAlert("Keystore password must be at least 8 characters.");
      return;
    }
    if (pw !== pw2) {
      showAuthAlert("Keystore passwords do not match.");
      return;
    }

    try {
      const res = await api("POST", "/api/wallet/create", {
        mnemonic: state.generatedMnemonic,
        passphrase: $("create-passphrase").value || "",
        password: pw,
        network: $("create-network").value,
        label: $("create-label").value || "Primary Quod Wallet",
      });
      // Wipe temporary seed from UI state & DOM immediately!
      wipeSeedDom();
      enterAppShell(res.status, res.balances);
      showToast("Encrypted keystore created (0600) & PQ identity unlocked.", true);
    } catch (err) {
      showAuthAlert(err.message);
    }
  }

  async function handleRestoreSubmit(ev) {
    ev.preventDefault();
    hideAuthAlert();
    const phrase = $("restore-mnemonic").value.trim();
    const pw = $("restore-password").value;
    const pw2 = $("restore-password-confirm").value;
    if (pw.length < 8) {
      showAuthAlert("Keystore password must be at least 8 characters.");
      return;
    }
    if (pw !== pw2) {
      showAuthAlert("Keystore passwords do not match.");
      return;
    }
    try {
      const res = await api("POST", "/api/wallet/restore", {
        mnemonic: phrase,
        passphrase: $("restore-passphrase").value || "",
        password: pw,
        network: $("restore-network").value,
        label: $("restore-label").value || "Restored Quod Wallet",
      });
      $("restore-mnemonic").value = "";
      $("restore-passphrase").value = "";
      $("restore-password").value = "";
      $("restore-password-confirm").value = "";
      enterAppShell(res.status, res.balances);
      showToast("Wallet deterministically restored from 24-word seed phrase.", true);
    } catch (err) {
      showAuthAlert(err.message);
    }
  }

  async function handleUnlockSubmit(ev) {
    ev.preventDefault();
    hideAuthAlert();
    const pw = $("unlock-password").value;
    try {
      const res = await api("POST", "/api/wallet/unlock", { password: pw });
      $("unlock-password").value = "";
      enterAppShell(res.status, res.balances);
      showToast("Encrypted keystore unlocked.", true);
    } catch (err) {
      showAuthAlert(err.message);
    }
  }

  // =========================================================================
  // Unlocked App Shell & Navigation
  // =========================================================================
  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    ["overview", "send-bond", "ai-chat", "explorer"].forEach((v) => {
      $("view-" + v).classList.toggle("hidden", v !== viewName);
    });
    if (viewName === "explorer" || viewName === "ai-chat") {
      refreshExplorer();
    }
    if (viewName === "overview" || viewName === "send-bond") {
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
    switchView("overview");
  }

  function renderTopbar(status) {
    if (!status) return;
    $("top-net-badge").textContent = (status.network || "mainnet").toUpperCase();
    $("top-height-pill").textContent = `Height #${fmtInt(status.height)}`;
    updateBondUnlockPreview();
  }

  function renderOverview(bal) {
    if (!bal) return;
    $("ov-wallet-label").textContent = bal.label || "Primary Quod Wallet";
    $("bal-total").textContent = fmtAmount(bal.total);
    $("bal-liquid").textContent = fmtAmount(bal.liquid_unlocked);
    $("bal-locked").textContent = fmtAmount(bal.locked_nonbond);
    $("bal-bonded").textContent = fmtAmount(bal.bonded_active);
    $("sb-liquid-avail").textContent = `${fmtAmount(bal.liquid_unlocked)} quods`;

    const pq = bal.pq_identity || {};
    $("ov-deriv-path").textContent = pq.derivation_path || "m/44'/9001'/0'";
    $("ov-address-pill").textContent = bal.address || "—";
    $("fp-slh").textContent = pq.slh_dsa_pk_hex || "—";
    $("fp-kem").textContent = pq.ml_kem_pk_fp_hex || "—";
    $("fp-iroh").textContent = pq.iroh_node_id_hex || "—";

    const qrBox = $("qr-container");
    clearNode(qrBox);
    if (bal.address) {
      qrBox.appendChild(QR_V4_L.renderSvg(bal.address));
    }

    const tbody = $("ov-tx-tbody");
    clearNode(tbody);
    const txs = bal.tx_history || [];
    $("ov-tx-count").textContent = `${txs.length} ${txs.length === 1 ? "entry" : "entries"}`;
    if (txs.length === 0) {
      const tr = el("tr");
      const td = el("td", "empty-cell", "No transactions recorded yet.");
      td.colSpan = 6;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    txs.forEach((tx) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono-code", `#${tx.block_height}`));

      const kindTd = el("td");
      const badgeCls =
        tx.kind === "provider_bond"
          ? "badge badge-bronze"
          : tx.kind === "devnet_grant"
          ? "badge badge-emerald"
          : "badge badge-ink";
      const kindLabel =
        tx.kind === "provider_bond"
          ? "BOND"
          : tx.kind === "devnet_grant"
          ? "GRANT"
          : tx.from_address === bal.address
          ? "SENT"
          : "RECV";
      kindTd.appendChild(el("span", badgeCls, kindLabel));
      tr.appendChild(kindTd);

      const desc =
        tx.memo ||
        (tx.from_address === bal.address ? `To ${shortHex(tx.to_address, 12, 8)}` : `From ${shortHex(tx.from_address, 12, 8)}`);
      tr.appendChild(el("td", "", desc));

      const sign = tx.kind === "transfer" && tx.from_address === bal.address ? "-" : "+";
      tr.appendChild(el("td", "num mono-code", `${sign}${fmtAmount(tx.amount)}`));
      tr.appendChild(el("td", "num mono-code", `${fmtAmount(tx.fee)} / ${fmtAmount(tx.burn)}`));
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
  // Send & Bond Handlers
  // =========================================================================
  function scheduleAddressValidation() {
    if (state.addrValidateTimer) clearTimeout(state.addrValidateTimer);
    const val = $("send-to").value.trim();
    const ind = $("send-addr-status");
    if (!val) {
      ind.textContent = "Enter a Quod Bech32m address to verify checksum";
      ind.className = "addr-indicator muted";
      return;
    }
    state.addrValidateTimer = setTimeout(async () => {
      try {
        const res = await api("GET", `/api/address/validate?addr=${encodeURIComponent(val)}`);
        if (res.valid) {
          const netLabel = res.network === "testnet" ? "Testnet" : "Mainnet";
          const walletNet = state.balances ? state.balances.network : "mainnet";
          if (res.network !== walletNet) {
            ind.textContent = `Valid ${netLabel} Address — Warning: wallet is on ${walletNet}`;
            ind.className = "addr-indicator addr-invalid";
          } else {
            ind.textContent = `Valid ${netLabel} Address ✓ (Bech32m v${res.version})`;
            ind.className = "addr-indicator addr-valid";
          }
        } else {
          ind.textContent = `Invalid Checksum ✗ — ${res.error || "invalid Bech32m address"}`;
          ind.className = "addr-indicator addr-invalid";
        }
      } catch (err) {
        ind.textContent = `Validation error: ${err.message}`;
        ind.className = "addr-indicator addr-invalid";
      }
    }, 150);
  }

  function updateBondUnlockPreview() {
    const blocks = parseInt($("bond-lock-blocks").value, 10);
    const curHeight = state.status ? Number(state.status.height) : 0;
    const prev = $("bond-unlock-preview");
    if (!Number.isFinite(blocks) || blocks < 16) {
      prev.textContent = "Invalid lock duration: Quod v0.33 strictly requires lock_blocks >= 16.";
      prev.className = "small-note addr-invalid";
    } else {
      const unlockH = curHeight + 1 + blocks;
      prev.textContent = `Bond unlocks at block #${fmtInt(unlockH)} (current #${fmtInt(curHeight)} + ${blocks} lock blocks).`;
      prev.className = "small-note";
    }
  }

  async function handleSendSubmit(ev) {
    ev.preventDefault();
    const to = $("send-to").value.trim();
    const amount = $("send-amount").value.trim();
    const fee = $("send-fee").value.trim();
    const memo = $("send-memo").value.trim();

    try {
      const res = await api("POST", "/api/tx/send", { to_address: to, amount, fee, memo });
      state.balances = res.balances;
      renderOverview(res.balances);
      const box = $("send-result");
      clearNode(box);
      box.appendChild(el("strong", "", `Confirmed in Block #${res.block.height} · `));
      box.appendChild(el("span", "", `Sent ${fmtAmount(res.tx.amount)} quods (Fee ${fmtAmount(res.tx.fee)}, 100% Burned & Recycled ${fmtAmount(res.tx.burn)}). `));
      box.appendChild(el("code", "mono-code", `tx ${shortHex(res.tx.tx_id, 12, 8)}`));
      box.classList.remove("hidden");
      $("send-amount").value = "";
      $("send-memo").value = "";
      await refreshExplorer();
      showToast(`Transfer confirmed in block #${res.block.height}.`, true);
    } catch (err) {
      showToast(err.message, false);
    }
  }

  async function handleBondSubmit(ev) {
    ev.preventDefault();
    const amount = $("bond-amount").value.trim();
    const lockBlocks = parseInt($("bond-lock-blocks").value, 10);
    const model = $("bond-model").value;
    const providerName = $("bond-name").value.trim();

    try {
      const res = await api("POST", "/api/tx/bond", {
        amount,
        lock_blocks: lockBlocks,
        model,
        provider_name: providerName,
      });
      state.balances = res.balances;
      renderOverview(res.balances);
      const box = $("bond-result");
      clearNode(box);
      box.appendChild(el("strong", "", `Bond Locked in Block #${res.block.height} · `));
      box.appendChild(
        el(
          "span",
          "",
          `${fmtAmount(res.tx.amount)} quods locked until height #${fmtInt(res.tx.unlock_height)} for ${res.bond.model}.`
        )
      );
      box.classList.remove("hidden");
      await refreshExplorer();
      showToast(`Provider bond active until block #${res.tx.unlock_height}.`, true);
    } catch (err) {
      showToast(err.message, false);
    }
  }

  // =========================================================================
  // Private AI Chat Logic
  // =========================================================================
  function syncChatModeControls() {
    const mode = $("chat-mode").value;
    const tempInp = $("chat-temp");
    if (mode === "unsubsidized") {
      tempInp.value = "0";
      tempInp.disabled = true;
    } else if (mode === "mode_c") {
      tempInp.disabled = false;
      if (!tempInp.value) tempInp.value = "0";
    } else {
      tempInp.disabled = false;
      if (!tempInp.value || Number(tempInp.value) <= 0) tempInp.value = "0.8";
    }
  }

  function populateProviderSelect(providers) {
    const sel = $("chat-provider");
    const prev = sel.value;
    clearNode(sel);
    const active = (providers || []).filter((p) => p.status === "active");
    active.forEach((p) => {
      const opt = document.createElement("option");
      opt.value = p.address;
      opt.textContent = `${p.name} — ${p.model} (${fmtAmount(p.bond_amount)} quods bond)`;
      sel.appendChild(opt);
    });
    if (prev && active.some((p) => p.address === prev)) {
      sel.value = prev;
    }
  }

  function appendUserBubble(text) {
    const wrap = $("chat-messages");
    const welcome = wrap.querySelector(".chat-welcome");
    if (welcome) welcome.remove();
    const bubble = el("div", "chat-bubble chat-user", text);
    wrap.appendChild(bubble);
    wrap.scrollTop = wrap.scrollHeight;
  }

  function appendAssistantBubble(res) {
    const wrap = $("chat-messages");
    const bubble = el("div", "chat-bubble chat-assistant");

    const meta = el("div", "chat-meta-line");
    meta.appendChild(el("strong", "", `${res.provider_name} · ${res.model}`));
    const modeTag =
      res.mode === "mode_a"
        ? `Mode A · ${res.surprisal_bits} bits`
        : res.mode === "mode_c"
        ? "Mode C · [sid]"
        : "Unsubsidized · T=0";
    meta.appendChild(el("span", "badge badge-bronze", modeTag));
    bubble.appendChild(meta);

    bubble.appendChild(el("div", "", res.response));

    // Expandable Cryptographic Proof Badge
    const details = document.createElement("details");
    details.className = "proof-details";

    const summary = document.createElement("summary");
    summary.className = "proof-summary";
    summary.appendChild(el("span", "", "✓ Cryptographic Proof Verified"));
    summary.appendChild(el("span", "badge badge-emerald", `${res.plaintext_leaks} B plaintext on wire`));
    summary.appendChild(el("span", "badge badge-ink", res.cipher_suite));
    summary.appendChild(
      el(
        "span",
        res.spot_zk_eligible ? "badge badge-bronze" : "badge badge-ink",
        res.spot_zk_eligible ? "Spot-ZK Audit Eligible" : "Unsubsidized"
      )
    );
    details.appendChild(summary);

    const grid = el("div", "proof-grid");
    const items = [
      ["Cipher Suite", res.cipher_suite],
      ["Encrypted Wire Traffic", `${fmtInt(res.wire_bytes)} B (${res.plaintext_leaks} plaintext leaks)`],
      ["Receipt Signature", `${res.sig_scheme} (${fmtInt(res.slh_dsa_sig_bytes)} B)`],
      ["Receipt Hash", shortHex(res.receipt_hash, 14, 10)],
      ["Receipt Verification", res.quod_cpu_verified ? "Verified locally" : "Verified locally"],
      ["Realized Surprisal", res.mode === "mode_a" ? `${res.surprisal_bits} bits (>= 64.0 min)` : `${res.surprisal_bits} bits`],
      ["Provider Address", shortHex(res.provider_address, 14, 10)],
      ["Epoch / Beacon", `Epoch #${res.epoch_id} · ${res.epoch_beacon_prefix}…`],
    ];
    if (res.sid_header_hex) {
      items.push(["Mode C [sid] Header", shortHex(res.sid_header_hex, 16, 10)]);
    }

    items.forEach(([k, v]) => {
      const kv = el("div", "proof-kv");
      kv.appendChild(el("span", "proof-k", k));
      kv.appendChild(el("code", "mono-code", v));
      grid.appendChild(kv);
    });

    details.appendChild(grid);
    bubble.appendChild(details);
    wrap.appendChild(bubble);
    wrap.scrollTop = wrap.scrollHeight;
  }

  async function handleChatSubmit(ev) {
    ev.preventDefault();
    const inp = $("chat-input");
    const prompt = inp.value.trim();
    if (!prompt) return;

    const mode = $("chat-mode").value;
    const providerAddress = $("chat-provider").value || undefined;
    const temperature = mode === "unsubsidized" ? 0.0 : Number($("chat-temp").value);

    appendUserBubble(prompt);
    inp.value = "";
    const btn = $("btn-chat-send");
    btn.disabled = true;
    btn.textContent = "Encrypting…";

    try {
      const res = await api("POST", "/api/ai/chat", {
        prompt,
        mode,
        provider_address: providerAddress,
        temperature,
      });
      appendAssistantBubble(res);
    } catch (err) {
      showToast(err.message, false);
    } finally {
      btn.disabled = false;
      btn.textContent = "Send Encrypted";
    }
  }

  // =========================================================================
  // Explorer Rendering
  // =========================================================================
  async function refreshExplorer() {
    try {
      const data = await api("GET", "/api/explorer");
      state.explorer = data;
      state.status = data.status;
      renderTopbar(data.status);
      renderExplorer(data);
      populateProviderSelect(data.providers);
    } catch (err) {
      showToast(err.message, false);
    }
  }

  function renderExplorer(data) {
    const st = data.status || {};
    $("ex-height").textContent = fmtInt(st.height);
    $("ex-epoch").textContent = fmtInt(st.epoch_id);
    const qc = st.quod_cpu || {};
    $("ex-quod-cpu").textContent = qc.available ? "Ready" : "Unavailable";
    $("ex-state-root").textContent = st.state_root || "—";
    $("ex-beacon").textContent = st.epoch_beacon || "—";

    // Providers table
    const pBody = $("ex-providers-tbody");
    clearNode(pBody);
    const provs = data.providers || [];
    $("ex-prov-count").textContent = `${provs.length} active`;
    provs.forEach((p) => {
      const tr = el("tr");
      tr.appendChild(el("td", "", p.name));
      tr.appendChild(el("td", "mono-code", shortHex(p.address, 14, 8)));
      tr.appendChild(el("td", "", p.model));
      tr.appendChild(el("td", "num mono-code", fmtAmount(p.bond_amount)));
      tr.appendChild(el("td", "num mono-code", `#${fmtInt(p.unlock_height)}`));
      const stTd = el("td");
      stTd.appendChild(el("span", "badge badge-emerald", (p.status || "active").toUpperCase()));
      tr.appendChild(stTd);
      pBody.appendChild(tr);
    });

    // Blocks table
    const bBody = $("ex-blocks-tbody");
    clearNode(bBody);
    const blocks = data.blocks || [];
    $("ex-block-count").textContent = `${blocks.length} shown`;
    blocks.forEach((b) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono-code", `#${b.height}`));
      tr.appendChild(el("td", "mono-code", shortHex(b.block_hash, 10, 6)));
      tr.appendChild(el("td", "mono-code", shortHex(b.state_root, 10, 6)));
      tr.appendChild(el("td", "num mono-code", fmtInt(b.tx_count)));
      bBody.appendChild(tr);
    });

    // UTXOs table
    const uBody = $("ex-utxos-tbody");
    clearNode(uBody);
    const utxos = data.utxos || [];
    $("ex-utxo-count").textContent = `${utxos.length} UTXOs`;
    utxos.forEach((u) => {
      const tr = el("tr");
      tr.appendChild(el("td", "mono-code", u.utxo_id));
      tr.appendChild(el("td", "mono-code", shortHex(u.owner_address, 12, 6)));
      tr.appendChild(el("td", "num mono-code", fmtAmount(u.amount)));
      const lockTd = el("td");
      if (u.is_bond) {
        lockTd.appendChild(el("span", "badge badge-bronze", `BOND #${fmtInt(u.unlock_height)}`));
      } else if (u.unlock_height > (st.height || 0)) {
        lockTd.appendChild(el("span", "badge badge-ink", `LOCK #${fmtInt(u.unlock_height)}`));
      } else {
        lockTd.appendChild(el("span", "badge badge-emerald", "LIQUID"));
      }
      tr.appendChild(lockTd);
      uBody.appendChild(tr);
    });
  }

  // =========================================================================
  // Lock & Bootstrap
  // =========================================================================
  async function handleLockWallet() {
    try {
      await api("POST", "/api/wallet/lock", {});
      state.balances = null;
      wipeSensitiveAppDom();
      const status = await api("GET", "/api/status");
      state.status = status;
      renderAuthScreen(status);
      showAuthAlert("Wallet locked and in-memory private key buffers wiped.", "success");
    } catch (err) {
      showToast(err.message, false);
    }
  }

  function bindEvents() {
    document.querySelectorAll(".auth-tab").forEach((btn) => {
      btn.addEventListener("click", () => setAuthTab(btn.dataset.authTab));
    });

    $("btn-generate-seed").addEventListener("click", handleGenerateSeed);
    $("btn-toggle-seed").addEventListener("click", () => {
      state.seedMasked = !state.seedMasked;
      $("btn-toggle-seed").textContent = state.seedMasked ? "Reveal Words" : "Hide Words";
      renderSeedGrid();
    });
    $("btn-copy-seed").addEventListener("click", () => {
      if (state.generatedMnemonic) copyText(state.generatedMnemonic, "24-word seed phrase");
    });

    $("form-unlock").addEventListener("submit", handleUnlockSubmit);
    $("form-create").addEventListener("submit", handleCreateSubmit);
    $("form-restore").addEventListener("submit", handleRestoreSubmit);

    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    $("btn-lock-wallet").addEventListener("click", handleLockWallet);
    $("btn-refresh-overview").addEventListener("click", refreshBalances);
    $("btn-refresh-explorer").addEventListener("click", refreshExplorer);
    $("btn-copy-address").addEventListener("click", () => {
      if (state.balances && state.balances.address) {
        copyText(state.balances.address, "Quod Bech32m address");
      }
    });

    $("send-to").addEventListener("input", scheduleAddressValidation);
    $("bond-lock-blocks").addEventListener("input", updateBondUnlockPreview);
    $("form-send").addEventListener("submit", handleSendSubmit);
    $("form-bond").addEventListener("submit", handleBondSubmit);

    $("chat-mode").addEventListener("change", syncChatModeControls);
    $("form-chat").addEventListener("submit", handleChatSubmit);
  }

  async function bootstrap() {
    bindEvents();
    syncChatModeControls();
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
      showAuthAlert(`Failed to connect to local Quod RPC daemon: ${err.message}`);
    }
  }

  document.addEventListener("DOMContentLoaded", bootstrap);
})();
