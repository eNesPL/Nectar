"use strict";

(() => {
  const TOKEN_KEY = "nectar_ui_token";

  const state = {
    token: sessionStorage.getItem(TOKEN_KEY) || "",
    activeTab: "overview",
    range: "30d",
    events: [],
    eventTotal: 0,
    eventOffset: 0,
    expandedEventIds: {},
    prompts: [],
    promptTotal: 0,
    authAttempts: [],
    authTotal: 0,
    uploads: [],
    uploadTotal: 0,
    report: null,
    campaigns: [],
    sessions: [],
    selectedSessionId: "",
    activePlayer: null,
  };

  // Safe DOM builder using createElement and textContent only.
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") {
          node.className = String(v);
        } else if (k === "text") {
          node.textContent = String(v);
        } else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2), v);
        } else if (v === true) {
          node.setAttribute(k, "");
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    for (const child of children) {
      appendChild(node, child);
    }
    return node;
  }

  function appendChild(parent, child) {
    if (child === null || child === undefined || child === false) return;
    if (Array.isArray(child)) {
      for (const item of child) appendChild(parent, item);
      return;
    }
    if (typeof child === "string" || typeof child === "number") {
      parent.appendChild(document.createTextNode(String(child)));
      return;
    }
    parent.appendChild(child);
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  // Formatters
  function fmtNum(n) {
    const num = Number(n || 0);
    return num.toLocaleString("pl-PL");
  }

  function fmtUSD(v) {
    const num = Number(v || 0);
    if (num >= 1) return "$" + num.toFixed(2);
    return "$" + num.toFixed(4);
  }

  function fmtTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime()) || d.getUTCFullYear() < 1971) return "-";
    return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
  }

  function fmtBytes(bytes) {
    const b = Number(bytes || 0);
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KB";
    return (b / (1024 * 1024)).toFixed(2) + " MB";
  }

  function fmtDuration(ms) {
    const s = Math.max(0, Number(ms || 0) / 1000);
    if (s < 60) return s.toFixed(1) + "s";
    const m = Math.floor(s / 60);
    const rem = Math.round(s % 60);
    return m + "m " + rem + "s";
  }

  function fmtClock(sec) {
    const s = Math.max(0, Number(sec || 0));
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return String(m).padStart(2, "0") + ":" + rem.toFixed(1).padStart(4, "0");
  }

  // Parse simple **bold** and `code` markdown safely into DOM nodes.
  function renderInlineMarkdown(text) {
    const frag = document.createDocumentFragment();
    const src = String(text || "");
    let i = 0;
    let buf = "";

    const flush = () => {
      if (buf) {
        frag.appendChild(document.createTextNode(buf));
        buf = "";
      }
    };

    while (i < src.length) {
      if (src[i] === "`") {
        const end = src.indexOf("`", i + 1);
        if (end > i + 1) {
          flush();
          frag.appendChild(el("code", { text: src.slice(i + 1, end) }));
          i = end + 1;
          continue;
        }
      }
      if (src[i] === "*" && src[i + 1] === "*") {
        const end = src.indexOf("**", i + 2);
        if (end > i + 2) {
          flush();
          frag.appendChild(el("strong", { text: src.slice(i + 2, end) }));
          i = end + 2;
          continue;
        }
      }
      buf += src[i];
      i++;
    }
    flush();
    return frag;
  }

  // Linear-time ANSI escape sequence stripper (no backtracking regexes).
  function stripAnsi(input) {
    const s = String(input || "");
    let out = "";
    let i = 0;
    const len = s.length;

    while (i < len) {
      const ch = s.charCodeAt(i);
      if (ch === 0x1b) {
        i++;
        if (i >= len) break;
        const next = s.charCodeAt(i);
        if (next === 0x5b) { // CSI: ESC [ ... final byte 0x40..0x7e
          i++;
          while (i < len) {
            const c = s.charCodeAt(i);
            i++;
            if (c >= 0x40 && c <= 0x7e) break;
          }
          continue;
        }
        if (next === 0x5d) { // OSC: ESC ] ... BEL or ST (ESC \)
          i++;
          while (i < len) {
            const c = s.charCodeAt(i);
            if (c === 0x07) {
              i++;
              break;
            }
            if (c === 0x1b && i + 1 < len && s.charCodeAt(i + 1) === 0x5c) {
              i += 2;
              break;
            }
            i++;
          }
          continue;
        }
        // Single-char or two-char escape (e.g. ESC ( B)
        if (next === 0x28 || next === 0x29 || next === 0x2a || next === 0x2b) {
          i = Math.min(len, i + 2);
        } else {
          i++;
        }
        continue;
      }
      // Keep printable chars plus \n, \r, \t, \b
      if (ch === 0x0a || ch === 0x0d || ch === 0x09 || ch === 0x08 || ch >= 0x20) {
        out += s[i];
      }
      i++;
    }
    return out;
  }

  function applyTerminalText(lines, chunk) {
    const clean = stripAnsi(chunk);
    for (let i = 0; i < clean.length; i++) {
      const ch = clean[i];
      if (ch === "\n") {
        lines.push("");
      } else if (ch === "\r") {
        if (i + 1 < clean.length && clean[i + 1] === "\n") {
          continue;
        }
        lines[lines.length - 1] = "";
      } else if (ch === "\b") {
        const cur = lines[lines.length - 1];
        if (cur.length > 0) lines[lines.length - 1] = cur.slice(0, -1);
      } else {
        lines[lines.length - 1] += ch;
      }
    }
  }

  // API helpers
  function showStatus(msg) {
    const banner = document.getElementById("status-banner");
    if (!msg) {
      banner.classList.add("hidden");
      banner.textContent = "";
      return;
    }
    banner.textContent = msg;
    banner.classList.remove("hidden");
  }

  function showAuth(msg) {
    const overlay = document.getElementById("auth-overlay");
    const errEl = document.getElementById("auth-error");
    overlay.classList.remove("hidden");
    if (msg) {
      errEl.textContent = msg;
      errEl.classList.remove("hidden");
    } else {
      errEl.textContent = "";
      errEl.classList.add("hidden");
    }
    document.getElementById("token-input").focus();
  }

  function hideAuth() {
    document.getElementById("auth-overlay").classList.add("hidden");
  }

  async function apiFetch(url, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (state.token) {
      headers["Authorization"] = "Bearer " + state.token;
    }
    const resp = await fetch(url, Object.assign({}, opts, { headers }));
    if (resp.status === 401) {
      state.token = "";
      sessionStorage.removeItem(TOKEN_KEY);
      showAuth("Nieprawidłowy lub brakujący token uwierzytelniający (401).");
      throw new Error("unauthorized");
    }
    return resp;
  }

  async function checkHealth() {
    const pill = document.getElementById("health-pill");
    const dbEl = document.getElementById("footer-db-size");
    try {
      const resp = await fetch("/healthz");
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const data = await resp.json();
      pill.textContent = "● ok";
      pill.className = "health-pill ok";
      dbEl.textContent = "SQLite: " + fmtBytes(data.db_size_bytes);
    } catch (_e) {
      pill.textContent = "● offline";
      pill.className = "health-pill err";
    }
  }

  async function loadAll() {
    showStatus("");
    await checkHealth();
    if (!state.token) {
      showAuth("");
      return;
    }
    try {
      const [repRes, campRes, sessRes] = await Promise.all([
        apiFetch("/api/report?last=" + encodeURIComponent(state.range)),
        apiFetch("/api/campaigns?limit=50"),
        apiFetch("/api/sessions?limit=50"),
      ]);

      if (!repRes.ok) throw new Error("Report HTTP " + repRes.status);
      if (!campRes.ok) throw new Error("Campaigns HTTP " + campRes.status);
      if (!sessRes.ok) throw new Error("Sessions HTTP " + sessRes.status);

      state.report = await repRes.json();
      state.campaigns = await campRes.json();
      state.sessions = await sessRes.json();

      hideAuth();
      renderOverview();
      renderCampaigns();
      renderSessionList();

      if (state.activeTab === "history") {
        await loadEvents();
      }

      if (state.selectedSessionId) {
        const stillExists = state.sessions.some((s) => s.session_id === state.selectedSessionId);
        if (!stillExists) {
          state.selectedSessionId = "";
        }
      }
      if (!state.selectedSessionId && state.sessions.length > 0 && state.activeTab === "sessions") {
        await selectSession(state.sessions[0].session_id);
      }
    } catch (err) {
      if (err && err.message === "unauthorized") return;
      showStatus("Błąd ładowania danych: " + (err ? err.message : "nieznany"));
    }
  }


  async function loadEvents() {
    const params = new URLSearchParams();
    params.set("last", state.range);
    params.set("limit", "100");
    params.set("offset", String(state.eventOffset));
    const campaign = document.getElementById("event-campaign-filter").value.trim();
    const search = document.getElementById("event-search").value.trim();
    const proto = document.getElementById("event-protocol").value;
    const type = document.getElementById("event-type").value;
    if (campaign) params.set("campaign_id", campaign);
    if (proto) params.set("protocol", proto);
    if (search) params.set("q", search);
    if (type) params.set("type", type);

    const tbody = document.getElementById("events-body");
    tbody.replaceChildren(el("tr", null, el("td", { colspan: "6", class: "muted", text: "Ładowanie historii..." })));
    try {
      const resp = await apiFetch("/api/events?" + params.toString());
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const data = await resp.json();
      state.events = data.events || [];
      state.eventTotal = Number(data.total || 0);
      renderEventHistory();
    } catch (err) {
      if (err && err.message === "unauthorized") return;
      tbody.replaceChildren(el("tr", null, el("td", { colspan: "6", class: "muted", text: "Nie udało się załadować historii: " + err.message })));
    }
  }

  function openCampaignHistory(campaignID) {
    document.getElementById("event-campaign-filter").value = campaignID || "";
    document.getElementById("event-search").value = "";
    document.getElementById("event-type").value = "";
    state.eventOffset = 0;
    switchTab("history");
  }

  function summarizeEvent(ev) {
    const f = ev.fields || {};
    const method = f.method ? String(f.method) + " " : "";
    const primary =
      f.url ||
      f.path ||
      f.endpoint ||
      f.command ||
      f.cmd ||
      f.prompt ||
      f.sql ||
      f.qname ||
      f.query ||
      f.graphql_operation_name ||
      f.filename ||
      (f.username ? "user: " + f.username + (f.result ? " (" + f.result + ")" : "") : "") ||
      f.kind ||
      f.service ||
      f.topic ||
      f.operation ||
      f.op ||
      ev.template ||
      "-";
    const secondary = [
      f.query && !f.url ? "query: " + f.query : "",
      f.endpoint && f.endpoint !== primary ? "endpoint: " + f.endpoint : "",
      f.model ? "model: " + f.model : "",
      f.rpc_method ? "rpc: " + f.rpc_method : "",
      f.tool ? "tool: " + f.tool : "",
      f.prompt_sha256 ? "hash: " + f.prompt_sha256 : "",
      f.status ? "status: " + f.status : "",
      f.reason ? "reason: " + f.reason : "",
      f.category ? "cat: " + f.category : "",
      f.auth_type ? "auth: " + f.auth_type : "",
      f.result ? "result: " + f.result : "",
      f.key_fingerprint ? "key: " + f.key_fingerprint : "",
      f.client_version ? "client: " + f.client_version : "",
      f.kind ? "probe: " + f.kind : "",
      Array.isArray(f.intents) && f.intents.length ? "intents: " + f.intents.join(",") : "",
      Array.isArray(f.mitre) && f.mitre.length ? "MITRE: " + f.mitre.join(",") : "",
      ev.canary ? "canary: " + ev.canary : "",
      ev.template ? "template: " + ev.template : "",
      ev.session_id ? "session: " + ev.session_id : "",
      f.referer ? "referer: " + f.referer : "",
    ].filter(Boolean).join(" · ");
    return { primary: method + primary, secondary };
  }

  function renderEventHistory() {
    const tbody = document.getElementById("events-body");
    const count = document.getElementById("event-count");
    clear(tbody);
    count.textContent = fmtNum(state.eventTotal) + " zdarzeń";
    const start = state.eventTotal === 0 ? 0 : state.eventOffset + 1;
    const end = Math.min(state.eventOffset + state.events.length, state.eventTotal);
    document.getElementById("event-prev").disabled = state.eventOffset <= 0;
    document.getElementById("event-next").disabled = end >= state.eventTotal;
    if (!state.events.length) {
      tbody.appendChild(el("tr", null, el("td", { colspan: "7", class: "muted", text: "Brak zdarzeń dla wybranych filtrów i zakresu czasu." })));
      return;
    }
    for (const ev of state.events) {
      const fields = ev.fields || {};
      const summary = summarizeEvent(ev);
      const client = fields.user_agent || fields.client_version || ev.actor_class || "-";
      const clientExtra = fields.ja4 ? "JA4 " + fields.ja4 : (fields.ja4h ? "JA4H " + fields.ja4h : "");
      const campaignCell = ev.campaign_id
        ? el("button", { type: "button", class: "link-button mono", text: ev.campaign_id, title: "Pokaż pełną historię tej kampanii", onclick: () => openCampaignHistory(ev.campaign_id) })
        : "-";
      const volume = Number(ev.bytes_sent || 0) > 0
        ? fmtBytes(ev.bytes_sent)
        : (Number(ev.tokens_o200k || 0) > 0 ? fmtNum(ev.tokens_o200k) + " tok." : "-");
      const evKey = String(ev.id || (ev.ts + ":" + ev.type + ":" + ev.protocol));
      const isExpanded = Boolean(state.expandedEventIds[evKey]);
      const toggleBtn = el("button", {
        type: "button",
        class: "btn btn-sm btn-ghost",
        text: isExpanded ? "Ukryj" : "Szczegóły",
        onclick: () => {
          state.expandedEventIds[evKey] = !isExpanded;
          renderEventHistory();
        },
      });
      const row = el(
        "tr",
        null,
        el("td", { class: "mono muted", text: fmtTime(ev.ts) }),
        el("td", null,
          el("span", { class: "badge badge-proto", text: ev.type || "event" }),
          el("div", { class: "muted event-protocol", text: (ev.protocol || ev.module || "-") + (ev.actor_class ? " · " + ev.actor_class : "") })
        ),
        el("td", { class: "event-request-cell" },
          el("div", { class: "mono event-url", text: summary.primary }),
          summary.secondary ? el("div", { class: "muted event-secondary", text: summary.secondary }) : null
        ),
        el("td", { class: "event-client-cell" },
          el("div", { text: client }),
          clientExtra ? el("div", { class: "muted mono", text: clientExtra }) : null
        ),
        el("td", null, campaignCell),
        el("td", { class: "num", text: volume }),
        el("td", { class: "num" }, toggleBtn)
      );
      tbody.appendChild(row);

      if (isExpanded) {
        const kv = el(
          "div",
          { class: "event-detail-kv" },
          metaBox("Event ID", ev.id || "-"),
          metaBox("Campaign ID", ev.campaign_id || "-"),
          metaBox("Session ID", ev.session_id || "-"),
          metaBox("Src IP Hash", ev.src_ip_hash || "-"),
          metaBox("Protocol / Module", (ev.protocol || "-") + " / " + (ev.module || "-")),
          metaBox("Persona", ev.persona || "-"),
          metaBox("Template", ev.template || "-"),
          metaBox("Canary", ev.canary || "-"),
          metaBox("Depth", String(ev.depth || 0)),
          metaBox("Think Time", (Number(ev.think_time_ms || 0) / 1000).toFixed(2) + "s"),
          metaBox("Bytes Sent", fmtBytes(ev.bytes_sent || 0)),
          metaBox("Tokens (o200k / claude / sp)", fmtNum(ev.tokens_o200k) + " / " + fmtNum(ev.tokens_claude) + " / " + fmtNum(ev.tokens_sp))
        );
        const prettyText = JSON.stringify(fields, null, 2);
        const copyJsonBtn = el("button", {
          type: "button",
          class: "btn btn-sm btn-ghost",
          text: "Kopiuj JSON",
          onclick: async () => {
            try {
              await navigator.clipboard.writeText(JSON.stringify(ev, null, 2));
              copyJsonBtn.textContent = "Skopiowano";
              setTimeout(() => { copyJsonBtn.textContent = "Kopiuj JSON"; }, 1200);
            } catch (_e) {
              copyJsonBtn.textContent = "Brak dostępu";
            }
          },
        });
        const prettyJSON = el("pre", { class: "event-detail-json", text: prettyText });
        const detailRow = el(
          "tr",
          { class: "event-detail-row" },
          el("td", { colspan: "7" }, el("div", { class: "event-detail-panel" }, kv, el("div", { style: "display:flex;justify-content:space-between;align-items:center" }, el("div", { class: "meta-key", text: "Pełne pola zdarzenia (fields_json)" }), copyJsonBtn), prettyJSON))
        );
        tbody.appendChild(detailRow);
      }
    }
    tbody.appendChild(el("tr", null, el("td", { colspan: "7", class: "muted event-range-note", text: "Wyświetlono " + fmtNum(start) + "–" + fmtNum(end) + " z " + fmtNum(state.eventTotal) + " zdarzeń." })));
  }

  async function loadPrompts() {
    const params = new URLSearchParams();
    params.set("last", state.range);
    params.set("limit", "100");
    const campaign = document.getElementById("prompt-campaign-filter").value.trim();
    const search = document.getElementById("prompt-search").value.trim();
    if (campaign) params.set("campaign_id", campaign);
    if (search) params.set("q", search);

    const tbody = document.getElementById("prompts-body");
    tbody.replaceChildren(el("tr", null, el("td", { colspan: "4", class: "muted", text: "Ładowanie promptów..." })));
    try {
      const resp = await apiFetch("/api/prompts?" + params.toString());
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const data = await resp.json();
      state.prompts = data.prompts || [];
      state.promptTotal = Number(data.total || 0);
      renderPrompts();
    } catch (err) {
      if (err && err.message === "unauthorized") return;
      tbody.replaceChildren(el("tr", null, el("td", { colspan: "4", class: "muted", text: "Nie udało się załadować promptów: " + err.message })));
    }
  }

  function renderPrompts() {
    const tbody = document.getElementById("prompts-body");
    const count = document.getElementById("prompt-count");
    clear(tbody);
    count.textContent = fmtNum(state.promptTotal) + " promptów";
    if (!state.prompts.length) {
      tbody.appendChild(el("tr", null, el("td", { colspan: "4", class: "muted", text: "Brak przechwyconych promptów LLM w wybranym zakresie." })));
      return;
    }
    for (const p of state.prompts) {
      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", { class: "mono muted", text: fmtTime(p.ts) }),
          el("td", null, el("span", { class: "badge badge-proto", text: p.protocol || "-" }), el("div", { class: "muted mono event-protocol", text: p.model || "-" })),
          el("td", { class: "prompt-text-cell", text: p.prompt_text || "-" }),
          el("td", { class: "mono" },
            p.campaign_id ? el("button", { type: "button", class: "link-button mono", text: p.campaign_id, onclick: () => openCampaignHistory(p.campaign_id) }) : "-",
            p.session_id ? el("div", { class: "muted", style: "font-size:11px", text: p.session_id }) : null
          )
        )
      );
    }
  }

  async function loadAuthAttempts() {
    const params = new URLSearchParams();
    params.set("last", state.range);
    params.set("limit", "100");
    const campaign = document.getElementById("auth-campaign-filter").value.trim();
    const search = document.getElementById("auth-search").value.trim();
    const proto = document.getElementById("auth-protocol-filter").value.trim();
    if (campaign) params.set("campaign_id", campaign);
    if (search) params.set("q", search);
    if (proto) params.set("protocol", proto);

    const tbody = document.getElementById("auth-body");
    tbody.replaceChildren(el("tr", null, el("td", { colspan: "6", class: "muted", text: "Ładowanie prób logowania..." })));
    try {
      const resp = await apiFetch("/api/auth?" + params.toString());
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const data = await resp.json();
      state.authAttempts = data.attempts || [];
      state.authTotal = Number(data.total || 0);
      renderAuthAttempts();
    } catch (err) {
      if (err && err.message === "unauthorized") return;
      tbody.replaceChildren(el("tr", null, el("td", { colspan: "6", class: "muted", text: "Nie udało się załadować prób logowania: " + err.message })));
    }
  }

  function renderAuthAttempts() {
    const tbody = document.getElementById("auth-body");
    const count = document.getElementById("auth-count");
    clear(tbody);
    count.textContent = fmtNum(state.authTotal) + " prób";
    if (!state.authAttempts.length) {
      tbody.appendChild(el("tr", null, el("td", { colspan: "6", class: "muted", text: "Brak prób logowania w wybranym zakresie." })));
      return;
    }
    for (const a of state.authAttempts) {
      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", { class: "mono muted", text: fmtTime(a.ts) }),
          el("td", null, el("span", { class: "badge badge-proto", text: a.protocol || "-" })),
          el("td", { class: "mono", text: a.username || "-" }),
          el("td", { class: "cmd-cell", text: a.password || a.key_fingerprint || "-" }),
          el("td", null,
            el("span", { class: "badge badge-subtle", text: a.auth_type || "-" }),
            a.result ? el("span", { class: a.result === "accepted" ? "badge badge-ok" : "badge badge-warn", style: "margin-left:5px", text: a.result }) : null
          ),
          el("td", { class: "mono" },
            a.campaign_id ? el("button", { type: "button", class: "link-button mono", text: a.campaign_id, onclick: () => openCampaignHistory(a.campaign_id) }) : "-",
            a.session_id ? el("div", { class: "muted", style: "font-size:11px", text: a.session_id }) : null
          )
        )
      );
    }
  }

  // Renderers
  function renderOverview() {
    const rep = state.report;
    const grid = document.getElementById("kpi-grid");
    const winLabel = document.getElementById("report-window-label");
    clear(grid);
    if (!rep) return;

    winLabel.textContent = fmtTime(rep.since) + " → " + fmtTime(rep.until);

    const kpis = [
      { label: "Kampanie", value: fmtNum(rep.total_campaigns), sub: "łącznie zdarzeń: " + fmtNum(rep.total_events) },
      { label: "Cross-Proto", value: fmtNum(rep.cross_proto_campaigns), sub: "kill-chain depth ≥ 2", highlight: rep.cross_proto_campaigns > 0 },
      { label: "Tokeny o200k", value: fmtNum(rep.tokens_o200k), sub: "estimated (OpenAI)" },
      { label: "Tokeny claude", value: fmtNum(rep.tokens_claude), sub: "estimated (Anthropic)" },
      { label: "Tokeny sp", value: fmtNum(rep.tokens_sp), sub: "estimated (SentencePiece)" },
      { label: "Est. USD", value: fmtUSD(rep.est_usd_burned), sub: "estimated cost burned", highlight: true },
      { label: "Sesje", value: fmtNum(rep.total_sessions), sub: "SSH / Telnet / ADB" },
      { label: "Prompty LLM", value: fmtNum(rep.total_prompts), sub: "Ollama / OpenAI trap" },
      { label: "Uploady", value: fmtNum(rep.total_uploads), sub: "kwarantanna SHA-256" },
      {
        label: "Honey-Creds",
        value: fmtNum(rep.creds_issued) + " / " + fmtNum(rep.creds_redeemed),
        sub: "issued / redeemed",
        highlight: rep.creds_redeemed > 0,
      },
    ];

    for (const k of kpis) {
      grid.appendChild(
        el(
          "div",
          { class: k.highlight ? "kpi-card highlight" : "kpi-card" },
          el("div", { class: "kpi-label", text: k.label }),
          el("div", { class: "kpi-value", text: k.value }),
          el("div", { class: "kpi-sub", text: k.sub })
        )
      );
    }

    renderBarList(document.getElementById("chart-protocols"), rep.by_protocol || {}, "");
    renderBarList(document.getElementById("chart-actors"), rep.by_actor_class || {}, "actor");

    const tbody = document.getElementById("overview-campaigns-body");
    clear(tbody);
    const top = rep.top_campaigns || [];
    if (top.length === 0) {
      tbody.appendChild(
        el("tr", null, el("td", { colspan: "7", class: "muted", text: "Brak kampanii w wybranym oknie." }))
      );
      return;
    }
    for (const c of top.slice(0, 8)) {
      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", null, el("button", { type: "button", class: "link-button mono", text: c.campaign_id, title: "Pokaż historię kampanii", onclick: () => openCampaignHistory(c.campaign_id) })),
          el("td", null, el("span", { class: "badge badge-actor", text: c.actor_class || "unknown" })),
          el(
            "td",
            null,
            el(
              "div",
              { class: "badge-list" },
              (c.protocols_touched || []).map((p) => el("span", { class: "badge badge-proto", text: p }))
            )
          ),
          el("td", { class: "num", text: c.kill_chain_depth }),
          el("td", { class: "num", text: fmtNum(c.total_tokens_o200k) }),
          el("td", { class: "num", text: fmtUSD(c.est_usd_burned) }),
          el("td", { class: "mono muted", text: fmtTime(c.last_seen) })
        )
      );
    }
  }

  function renderBarList(container, mapObj, variant) {
    clear(container);
    const entries = Object.entries(mapObj).sort((a, b) => b[1] - a[1]);
    if (entries.length === 0) {
      container.appendChild(el("p", { class: "muted", text: "Brak danych w wybranym oknie." }));
      return;
    }
    const maxVal = Math.max(1, entries[0][1]);
    for (const [label, count] of entries) {
      const pct = Math.max(2, Math.round((count / maxVal) * 100));
      const fill = el("div", { class: variant ? "bar-fill " + variant : "bar-fill" });
      fill.style.width = pct + "%";
      container.appendChild(
        el(
          "div",
          { class: "bar-row" },
          el("div", { class: "bar-label", text: label, title: label }),
          el("div", { class: "bar-track" }, fill),
          el("div", { class: "bar-count", text: fmtNum(count) })
        )
      );
    }
  }

  function renderCampaigns() {
    const tbody = document.getElementById("campaigns-body");
    clear(tbody);
    const q = document.getElementById("campaign-filter").value.trim().toLowerCase();
    const crossOnly = document.getElementById("campaign-cross-only").checked;

    const list = (state.campaigns || []).filter((c) => {
      if (crossOnly && Number(c.kill_chain_depth || 0) < 2) return false;
      if (!q) return true;
      const hay = [
        c.campaign_id,
        c.actor_class,
        (c.protocols_touched || []).join(" "),
      ].join(" ").toLowerCase();
      return hay.includes(q);
    });

    if (list.length === 0) {
      tbody.appendChild(
        el("tr", null, el("td", { colspan: "9", class: "muted", text: "Brak pasujących kampanii." }))
      );
      return;
    }

    for (const c of list) {
      const depthClass = c.kill_chain_depth >= 2 ? "badge badge-warn" : "badge badge-subtle";
      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", null, el("button", { type: "button", class: "link-button mono", text: c.campaign_id, title: "Pokaż historię kampanii", onclick: () => openCampaignHistory(c.campaign_id) })),
          el("td", null, el("span", { class: "badge badge-actor", text: c.actor_class || "unknown" })),
          el(
            "td",
            null,
            el(
              "div",
              { class: "badge-list" },
              (c.protocols_touched || []).map((p) => el("span", { class: "badge badge-proto", text: p }))
            )
          ),
          el("td", { class: "num" }, el("span", { class: depthClass, text: String(c.kill_chain_depth || 0) })),
          el("td", { class: "num", text: fmtNum(c.event_count) }),
          el("td", { class: "num", text: fmtNum(c.total_tokens_o200k) }),
          el("td", { class: "num muted", text: fmtNum(c.total_tokens_claude) + " / " + fmtNum(c.total_tokens_sp) }),
          el("td", { class: "num", text: fmtUSD(c.est_usd_burned) }),
          el("td", { class: "mono muted" }, el("div", { text: fmtTime(c.first_seen) }), el("div", { text: fmtTime(c.last_seen) }))
        )
      );
    }
  }

  function renderSessionList() {
    const container = document.getElementById("session-list");
    const countBadge = document.getElementById("session-count");
    clear(container);

    const q = document.getElementById("session-filter").value.trim().toLowerCase();
    const list = (state.sessions || []).filter((s) => {
      if (!q) return true;
      const hay = [
        s.session_id,
        s.campaign_id,
        s.protocol,
        s.username,
        s.auth_type,
        (s.mitre_tags || []).join(" "),
      ].join(" ").toLowerCase();
      return hay.includes(q);
    });

    countBadge.textContent = String(list.length);
    if (list.length === 0) {
      container.appendChild(el("p", { class: "muted", text: "Brak zapisanych sesji shell (SSH/Telnet/ADB). Sesja pojawia się tutaj po zakończeniu zalogowanego połączenia interaktywnego." }));
      container.appendChild(
        el(
          "div",
          { class: "empty-links" },
          el("button", { type: "button", class: "btn btn-sm btn-ghost", text: "Historia ruchu", onclick: () => switchTab("history") }),
          el("button", { type: "button", class: "btn btn-sm btn-ghost", text: "Auth & Creds", onclick: () => switchTab("auth") }),
          el("button", { type: "button", class: "btn btn-sm btn-ghost", text: "Prompty LLM", onclick: () => switchTab("prompts") })
        )
      );
      return;
    }

    for (const s of list) {
      const btn = el(
        "button",
        {
          type: "button",
          class: s.session_id === state.selectedSessionId ? "session-item active" : "session-item",
          onclick: () => selectSession(s.session_id),
        },
        el(
          "div",
          { class: "session-item-top" },
          el("span", { class: "session-item-id", text: s.session_id, title: s.session_id }),
          el("span", { class: "badge badge-proto", text: (s.protocol || "?").toUpperCase() })
        ),
        el(
          "div",
          { class: "session-item-meta" },
          el("span", { text: "user: " + (s.username || "-") }),
          el("span", { text: "cmd: " + (s.command_count || 0) }),
          el("span", { text: fmtDuration(s.duration_ms) }),
          s.has_replay ? el("span", { class: "badge badge-ok", text: "cast" }) : null
        ),
        el("div", { class: "mono muted", style: "font-size:11px", text: fmtTime(s.started_at) })
      );
      container.appendChild(btn);
    }
  }

  function destroyActivePlayer() {
    if (state.activePlayer) {
      state.activePlayer.destroy();
      state.activePlayer = null;
    }
  }

  async function selectSession(id) {
    destroyActivePlayer();
    state.selectedSessionId = id;
    renderSessionList();

    const pane = document.getElementById("session-detail-pane");
    clear(pane);
    pane.appendChild(el("div", { class: "card empty-state" }, el("p", { class: "muted", text: "Ładowanie szczegółów sesji..." })));

    try {
      const resp = await apiFetch("/api/sessions/" + encodeURIComponent(id));
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const detail = await resp.json();

      let castText = "";
      if (detail.has_replay) {
        const replayRes = await apiFetch("/api/sessions/" + encodeURIComponent(id) + "/replay");
        if (replayRes.ok) {
          castText = await replayRes.text();
        }
      }

      renderSessionDetail(detail, castText);
    } catch (err) {
      if (err && err.message === "unauthorized") return;
      clear(pane);
      pane.appendChild(
        el("div", { class: "card empty-state" }, el("p", { class: "muted", text: "Nie udało się załadować sesji: " + err.message }))
      );
    }
  }

  function renderSessionDetail(d, castText) {
    const pane = document.getElementById("session-detail-pane");
    clear(pane);

    // 1. Executive Summary card
    const summaryEl = el("div", { class: "summary-box" });
    summaryEl.appendChild(renderInlineMarkdown(d.executive_summary || d.summary_text || "Brak podsumowania."));

    const mitreList = d.mitre_tags || [];
    const headerBadges = el(
      "div",
      { class: "badge-list" },
      el("span", { class: "badge badge-proto", text: (d.protocol || "?").toUpperCase() }),
      d.auth_type === "honey_cred" ? el("span", { class: "badge badge-warn", text: "honey_cred" }) : null,
      mitreList.map((tag) => el("span", { class: "badge badge-mitre", text: tag }))
    );

    pane.appendChild(
      el(
        "div",
        { class: "card" },
        el("div", { class: "card-head" }, el("h3", { text: "Executive Summary — " + d.session_id }), headerBadges),
        summaryEl,
        el(
          "div",
          { class: "meta-grid" },
          metaBox("Campaign ID", d.campaign_id || "-"),
          metaBox("Użytkownik", d.username || "-"),
          metaBox("Hasło", d.password || "-"),
          metaBox("Auth Type", d.auth_type || "-"),
          metaBox("Start", fmtTime(d.started_at)),
          metaBox("Czas trwania", fmtDuration(d.duration_ms))
        )
      )
    );

    // 2. Asciicast v2 Replay player
    if (castText && castText.trim()) {
      const playerCard = buildCastPlayer(castText);
      pane.appendChild(playerCard);
    } else {
      pane.appendChild(
        el(
          "div",
          { class: "card" },
          el("div", { class: "card-head" }, el("h3", { text: "Session Replay (asciicast v2)" })),
          el("p", { class: "muted", text: "Brak nagrania asciicast dla tej sesji." })
        )
      );
    }

    // 3. IOCs & Intents
    const iocRows = collectIOCRows(d.iocs || {});
    const iocCard = el("div", { class: "card" }, el("div", { class: "card-head" }, el("h3", { text: "IOCs (" + iocRows.length + ")" })));
    if (iocRows.length === 0) {
      iocCard.appendChild(el("p", { class: "muted", text: "Brak wyekstrahowanych IOCs." }));
    } else {
      const tbody = el("tbody");
      for (const [kind, val] of iocRows) {
        const copyBtn = el("button", {
          type: "button",
          class: "btn btn-sm btn-ghost",
          text: "Kopiuj",
          onclick: async () => {
            try {
              await navigator.clipboard.writeText(val);
              copyBtn.textContent = "Skopiowano";
              setTimeout(() => { copyBtn.textContent = "Kopiuj"; }, 1200);
            } catch (_e) {
              copyBtn.textContent = "Brak dostępu";
            }
          },
        });
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", null, el("span", { class: "badge badge-subtle", text: kind })),
            el("td", { class: "cmd-cell", text: val }),
            el("td", { class: "num" }, copyBtn)
          )
        );
      }
      iocCard.appendChild(
        el(
          "div",
          { class: "table-wrap" },
          el(
            "table",
            { class: "data-table" },
            el("thead", null, el("tr", null, el("th", { text: "Typ" }), el("th", { text: "Wartość" }), el("th", { class: "num", text: "Akcja" }))),
            tbody
          )
        )
      );
    }
    pane.appendChild(iocCard);

    // 4. Intents table
    const intents = d.intents || [];
    const intentCard = el("div", { class: "card" }, el("div", { class: "card-head" }, el("h3", { text: "Wykryte intencje (" + intents.length + ")" })));
    if (intents.length === 0) {
      intentCard.appendChild(el("p", { class: "muted", text: "Brak wykrytych intencji." }));
    } else {
      const tbody = el("tbody");
      for (const it of intents) {
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "mono", text: it.name || "-" }),
            el("td", { class: "muted", text: it.category || "-" }),
            el("td", null, it.mitre ? el("span", { class: "badge badge-mitre", text: it.mitre }) : "-"),
            el("td", { text: it.detail || "-" }),
            el("td", { class: "cmd-cell", text: it.evidence || "-" })
          )
        );
      }
      intentCard.appendChild(
        el(
          "div",
          { class: "table-wrap" },
          el(
            "table",
            { class: "data-table" },
            el(
              "thead",
              null,
              el(
                "tr",
                null,
                el("th", { text: "Intencja" }),
                el("th", { text: "Kategoria" }),
                el("th", { text: "MITRE" }),
                el("th", { text: "Szczegóły" }),
                el("th", { text: "Dowód" })
              )
            ),
            tbody
          )
        )
      );
    }
    pane.appendChild(intentCard);

    // 5. Commands timeline
    const cmds = d.commands || [];
    const cmdCard = el("div", { class: "card" }, el("div", { class: "card-head" }, el("h3", { text: "Oś czasu komend (" + cmds.length + ")" })));
    if (cmds.length === 0) {
      cmdCard.appendChild(el("p", { class: "muted", text: "Brak zarejestrowanych komend." }));
    } else {
      const tbody = el("tbody");
      for (const c of cmds) {
        const tok = (c.tokens && c.tokens.o200k) ? c.tokens.o200k : 0;
        const intentNames = (c.intents || []).map((x) => x.name).filter(Boolean);
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { class: "mono muted", text: fmtTime(c.ts) }),
            el("td", { class: "num", text: (Number(c.think_time_ms || 0) / 1000).toFixed(1) + "s" }),
            el("td", { class: "cmd-cell", text: c.command || "" }),
            el("td", { class: "num", text: fmtNum(tok) }),
            el(
              "td",
              null,
              el(
                "div",
                { class: "badge-list" },
                intentNames.map((n) => el("span", { class: "badge badge-warn", text: n }))
              )
            )
          )
        );
      }
      cmdCard.appendChild(
        el(
          "div",
          { class: "table-wrap" },
          el(
            "table",
            { class: "data-table" },
            el(
              "thead",
              null,
              el(
                "tr",
                null,
                el("th", { text: "Czas" }),
                el("th", { class: "num", text: "Think" }),
                el("th", { text: "Komenda" }),
                el("th", { class: "num", text: "o200k" }),
                el("th", { text: "Intencje" })
              )
            ),
            tbody
          )
        )
      );
    }
    pane.appendChild(cmdCard);
  }

  function metaBox(k, v) {
    return el("div", { class: "meta-item" }, el("div", { class: "meta-key", text: k }), el("div", { class: "meta-val", text: v }));
  }

  function collectIOCRows(iocs) {
    const rows = [];
    const push = (label, arr) => {
      if (!Array.isArray(arr)) return;
      for (const item of arr) {
        if (item) rows.push([label, String(item)]);
      }
    };
    push("URL", iocs.urls);
    push("Domain", iocs.domains);
    push("IP", iocs.ips);
    push("Package", iocs.packages);
    push("SSH Key", iocs.ssh_keys);
    push("Cron", iocs.cron_entries);
    push("Wallet", iocs.wallets);
    push("Decoded", iocs.decoded_base64);
    return rows;
  }

  // Embedded vanilla JS asciicast v2 player (strictly textContent, ANSI-stripped).
  function parseAsciicast(text) {
    const rawLines = String(text || "").split(/\r?\n/);
    let header = { version: 2, width: 80, height: 24, title: "" };
    const events = [];

    for (const line of rawLines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let parsed;
      try {
        parsed = JSON.parse(trimmed);
      } catch (_e) {
        continue;
      }
      if (!Array.isArray(parsed) && parsed && typeof parsed === "object") {
        header = Object.assign(header, parsed);
        continue;
      }
      if (Array.isArray(parsed) && parsed.length >= 3) {
        const ts = Number(parsed[0]);
        const kind = String(parsed[1]);
        const data = String(parsed[2]);
        if (!Number.isNaN(ts) && (kind === "o" || kind === "i")) {
          events.push({ ts, kind, data });
        }
      }
    }

    events.sort((a, b) => a.ts - b.ts);
    const total = events.length > 0 ? events[events.length - 1].ts : 0;
    return { header, events, total };
  }

  function buildCastPlayer(castText) {
    const cast = parseAsciicast(castText);
    const total = Math.max(cast.total, 0);

    let playing = false;
    let speed = 1;
    let currentTime = 0;
    let lastFrameTs = 0;
    let rafId = 0;

    const screen = el("pre", { class: "terminal-screen" });
    const playBtn = el("button", { type: "button", class: "btn btn-sm btn-primary", text: "Play" });
    const resetBtn = el("button", { type: "button", class: "btn btn-sm btn-ghost", text: "Reset" });
    const scrubber = el("input", {
      type: "range",
      class: "player-scrubber",
      min: "0",
      max: String(Math.max(0.1, total)),
      step: "0.05",
      value: "0",
      "aria-label": "Pasek postępu nagrania",
    });
    const timeLabel = el("span", { class: "player-time", text: fmtClock(0) + " / " + fmtClock(total) });

    const speedButtons = [1, 2, 4].map((sp) =>
      el("button", {
        type: "button",
        class: sp === 1 ? "speed-btn active" : "speed-btn",
        text: sp + "×",
        onclick: () => {
          speed = sp;
          for (const b of speedButtons) b.classList.remove("active");
          speedButtons[[1, 2, 4].indexOf(sp)].classList.add("active");
        },
      })
    );

    const renderAt = (t) => {
      const lines = [""];
      for (const ev of cast.events) {
        if (ev.ts > t) break;
        if (ev.kind === "o") {
          applyTerminalText(lines, ev.data);
        }
      }
      screen.textContent = lines.join("\n");
      screen.scrollTop = screen.scrollHeight;
      scrubber.value = String(Math.min(Math.max(0, t), Math.max(0.1, total)));
      timeLabel.textContent = fmtClock(t) + " / " + fmtClock(total);
    };

    const stopLoop = () => {
      playing = false;
      playBtn.textContent = "Play";
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
    };

    const tick = (now) => {
      if (!playing) return;
      const dt = Math.max(0, (now - lastFrameTs) / 1000) * speed;
      lastFrameTs = now;
      currentTime += dt;
      if (currentTime >= total) {
        currentTime = total;
        renderAt(currentTime);
        stopLoop();
        return;
      }
      renderAt(currentTime);
      rafId = requestAnimationFrame(tick);
    };

    playBtn.addEventListener("click", () => {
      if (cast.events.length === 0) return;
      if (playing) {
        stopLoop();
        return;
      }
      if (currentTime >= total) {
        currentTime = 0;
      }
      playing = true;
      playBtn.textContent = "Pause";
      lastFrameTs = performance.now();
      rafId = requestAnimationFrame(tick);
    });

    resetBtn.addEventListener("click", () => {
      stopLoop();
      currentTime = 0;
      renderAt(0);
    });

    scrubber.addEventListener("input", () => {
      currentTime = Number(scrubber.value || 0);
      renderAt(currentTime);
    });

    state.activePlayer = { destroy: stopLoop };

    // Initial render shows full frame at t=0 (or message if empty).
    if (cast.events.length === 0) {
      screen.textContent = "(nagranie nie zawiera zdarzeń wyjściowych)";
    } else {
      currentTime = total;
      renderAt(total);
    }

    const title = cast.header && cast.header.title ? " — " + cast.header.title : "";
    return el(
      "div",
      { class: "player-card" },
      el(
        "div",
        { class: "card-head", style: "padding:10px 14px;margin:0;border-bottom:1px solid var(--border);background:var(--bg-card)" },
        el("h3", { text: "Session Replay (asciicast v2)" + title }),
        el("span", { class: "badge badge-subtle", text: cast.events.length + " zdarzeń" })
      ),
      el(
        "div",
        { class: "player-controls" },
        playBtn,
        resetBtn,
        scrubber,
        timeLabel,
        el("div", { class: "speed-group" }, speedButtons)
      ),
      screen
    );
  }

  async function loadUploads() {
    const params = new URLSearchParams();
    params.set("last", state.range);
    params.set("limit", "100");
    const campaign = document.getElementById("upload-campaign-filter").value.trim();
    const search = document.getElementById("upload-search").value.trim();
    if (campaign) params.set("campaign_id", campaign);
    if (search) params.set("q", search);

    const tbody = document.getElementById("uploads-body");
    tbody.replaceChildren(el("tr", null, el("td", { colspan: "7", class: "muted", text: "Ładowanie uploadów..." })));
    try {
      const resp = await apiFetch("/api/uploads?" + params.toString());
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const data = await resp.json();
      state.uploads = data.uploads || [];
      state.uploadTotal = Number(data.total || 0);
      renderUploads();
    } catch (err) {
      if (err && err.message === "unauthorized") return;
      tbody.replaceChildren(el("tr", null, el("td", { colspan: "7", class: "muted", text: "Nie udało się załadować uploadów: " + err.message })));
    }
  }

  function openUploadInHistory(sha) {
    document.getElementById("event-campaign-filter").value = "";
    document.getElementById("event-protocol").value = "";
    document.getElementById("event-type").value = "upload";
    document.getElementById("event-search").value = sha || "";
    state.eventOffset = 0;
    switchTab("history");
  }

  function renderUploads() {
    const tbody = document.getElementById("uploads-body");
    const count = document.getElementById("upload-count");
    clear(tbody);
    count.textContent = fmtNum(state.uploadTotal) + " plików";
    if (!state.uploads.length) {
      tbody.appendChild(el("tr", null, el("td", { colspan: "7", class: "muted", text: "Brak przechwyconych plików w wybranym zakresie." })));
      return;
    }
    for (const u of state.uploads) {
      const sha = u.sha256 || "";
      const copyBtn = el("button", {
        type: "button",
        class: "btn btn-sm btn-ghost",
        text: "Kopiuj SHA",
        onclick: async () => {
          try {
            await navigator.clipboard.writeText(sha);
            copyBtn.textContent = "OK";
            setTimeout(() => { copyBtn.textContent = "Kopiuj SHA"; }, 1200);
          } catch (_e) {
            copyBtn.textContent = "Błąd";
          }
        },
      });
      const detailBtn = el("button", {
        type: "button",
        class: "btn btn-sm btn-ghost",
        text: "Szczegóły",
        onclick: () => openUploadInHistory(sha),
      });
      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", { class: "mono muted", text: fmtTime(u.ts) }),
          el("td", null, el("span", { class: "badge badge-proto", text: u.protocol || "-" })),
          el("td", { class: "mono", text: u.filename || "-" }),
          el("td", { class: "cmd-cell", text: sha || "-" }),
          el("td", { class: "num", text: fmtBytes(u.size_bytes) }),
          el("td", { class: "mono" },
            u.campaign_id ? el("button", { type: "button", class: "link-button mono", text: u.campaign_id, onclick: () => openCampaignHistory(u.campaign_id) }) : "-",
            u.session_id ? el("div", { class: "muted", style: "font-size:11px", text: u.session_id }) : null
          ),
          el("td", { class: "num" }, el("div", { style: "display:flex;gap:5px;justify-content:flex-end" }, sha ? copyBtn : null, sha ? detailBtn : null))
        )
      );
    }
  }

  function exportEventsJSON() {
    const blob = new Blob([JSON.stringify(state.events || [], null, 2)], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "nectar-events-" + new Date().toISOString().replace(/[:.]/g, "-") + ".json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  // Navigation & bindings
  function switchTab(tab) {
    state.activeTab = tab;
    for (const btn of document.querySelectorAll(".tab")) {
      const active = btn.dataset.tab === tab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    }
    for (const view of document.querySelectorAll(".tab-view")) {
      view.classList.toggle("active", view.id === "view-" + tab);
    }
    if (tab === "sessions" && !state.selectedSessionId && state.sessions.length > 0) {
      selectSession(state.sessions[0].session_id);
    }
    if (tab === "history") {
      loadEvents();
    }
    if (tab === "prompts") {
      loadPrompts();
    }
    if (tab === "auth") {
      loadAuthAttempts();
    }
    if (tab === "uploads") {
      loadUploads();
    }
  }

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("jump-campaigns-btn").addEventListener("click", () => switchTab("campaigns"));

  document.getElementById("range-select").addEventListener("change", (ev) => {
    state.range = ev.target.value;
    loadAll();
  });

  document.getElementById("refresh-btn").addEventListener("click", () => loadAll());

  document.getElementById("logout-btn").addEventListener("click", () => {
    destroyActivePlayer();
    state.token = "";
    state.report = null;
    state.campaigns = [];
    state.sessions = [];
    state.events = [];
    state.eventTotal = 0;
    state.selectedSessionId = "";
    sessionStorage.removeItem(TOKEN_KEY);
    showAuth("");
  });

  document.getElementById("campaign-filter").addEventListener("input", renderCampaigns);
  document.getElementById("campaign-cross-only").addEventListener("change", renderCampaigns);
  document.getElementById("session-filter").addEventListener("input", renderSessionList);
  document.getElementById("event-search-btn").addEventListener("click", () => { state.eventOffset = 0; loadEvents(); });
  document.getElementById("event-clear-btn").addEventListener("click", () => {
    document.getElementById("event-campaign-filter").value = "";
    document.getElementById("event-search").value = "";
    document.getElementById("event-protocol").value = "";
    document.getElementById("event-type").value = "";
    state.eventOffset = 0;
    loadEvents();
  });
  document.getElementById("event-protocol").addEventListener("change", () => { state.eventOffset = 0; loadEvents(); });
  document.getElementById("event-export-json").addEventListener("click", exportEventsJSON);
  document.getElementById("upload-search-btn").addEventListener("click", loadUploads);
  document.getElementById("upload-clear-btn").addEventListener("click", () => {
    document.getElementById("upload-campaign-filter").value = "";
    document.getElementById("upload-search").value = "";
    loadUploads();
  });
  for (const id of ["upload-campaign-filter", "upload-search"]) {
    document.getElementById(id).addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") loadUploads();
    });
  }
  document.getElementById("event-prev").addEventListener("click", () => {
    state.eventOffset = Math.max(0, state.eventOffset - 100);
    loadEvents();
  });
  document.getElementById("event-next").addEventListener("click", () => {
    if (state.eventOffset + 100 < state.eventTotal) {
      state.eventOffset += 100;
      loadEvents();
    }
  });
  for (const id of ["event-campaign-filter", "event-search"]) {
    document.getElementById(id).addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { state.eventOffset = 0; loadEvents(); }
    });
  }
  document.getElementById("event-type").addEventListener("change", () => { state.eventOffset = 0; loadEvents(); });

  document.getElementById("prompt-search-btn").addEventListener("click", loadPrompts);
  document.getElementById("prompt-clear-btn").addEventListener("click", () => {
    document.getElementById("prompt-campaign-filter").value = "";
    document.getElementById("prompt-search").value = "";
    loadPrompts();
  });
  for (const id of ["prompt-campaign-filter", "prompt-search"]) {
    document.getElementById(id).addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") loadPrompts();
    });
  }

  document.getElementById("auth-search-btn").addEventListener("click", loadAuthAttempts);
  document.getElementById("auth-clear-btn").addEventListener("click", () => {
    document.getElementById("auth-campaign-filter").value = "";
    document.getElementById("auth-search").value = "";
    document.getElementById("auth-protocol-filter").value = "";
    loadAuthAttempts();
  });
  for (const id of ["auth-campaign-filter", "auth-search", "auth-protocol-filter"]) {
    document.getElementById(id).addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") loadAuthAttempts();
    });
  }

  document.getElementById("auth-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const val = document.getElementById("token-input").value.trim();
    if (!val) {
      showAuth("Token nie może być pusty.");
      return;
    }
    state.token = val;
    sessionStorage.setItem(TOKEN_KEY, val);
    document.getElementById("token-input").value = "";
    await loadAll();
  });

  // Initial boot
  checkHealth();
  if (state.token) {
    loadAll();
  } else {
    showAuth("");
  }
})();
