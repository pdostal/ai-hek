"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const state = { status: null, targets: [], busy: false, timer: null };

  function readCookie(name) {
    for (const part of document.cookie.split(";")) {
      const [k, ...rest] = part.trim().split("=");
      if (k === name) return decodeURIComponent(rest.join("="));
    }
    return "";
  }

  function showMessage(text, isError) {
    const el = $("global-message");
    if (!text) { el.hidden = true; el.textContent = ""; return; }
    el.hidden = false;
    el.textContent = text;
    el.classList.toggle("error", !!isError);
  }

  async function api(path, options) {
    const opts = Object.assign({ credentials: "same-origin", headers: {} }, options || {});
    const method = (opts.method || "GET").toUpperCase();
    if (opts.body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    if (method !== "GET" && method !== "HEAD") {
      const csrf = readCookie("ai_hek_csrf");
      if (csrf) opts.headers["X-CSRF-Token"] = csrf;
    }
    const resp = await fetch(path, opts);
    if (resp.status === 401) {
      const err = new Error("Not authenticated");
      err.unauthenticated = true;
      throw err;
    }
    let data = null;
    const ct = resp.headers.get("content-type") || "";
    if (ct.includes("application/json")) data = await resp.json();
    if (!resp.ok) {
      const msg = data && data.error && data.error.message ? data.error.message : ("Request failed (" + resp.status + ")");
      const err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function showLogin() {
    $("login-view").hidden = false;
    $("app-view").hidden = true;
    $("logout-button").hidden = true;
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    $("token-input").focus();
  }

  function showApp() {
    $("login-view").hidden = true;
    $("app-view").hidden = false;
    $("logout-button").hidden = false;
    if (!state.timer) state.timer = setInterval(refresh, 5000);
  }

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function formatRemaining(seconds) {
    if (!seconds || seconds <= 0) return "expired";
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    const parts = [];
    if (d) parts.push(d + "d");
    if (h) parts.push(h + "h");
    if (m) parts.push(m + "m");
    if (!d && !h) parts.push(s + "s");
    return parts.join(" ");
  }

  function renderStatus() {
    const st = state.status;
    if (!st) return;
    const box = $("status-summary");
    box.replaceChildren();
    const ready = el("p", "status-line", st.ready ? "READY — enforcement active" : "NOT READY — " + (st.ready_reason || "enforcement unavailable"));
    ready.classList.add(st.ready ? "ok" : "bad");
    box.appendChild(ready);
    const w = st.workload || {};
    box.appendChild(el("p", "", "Workload: " + w.unit + " in slice " + w.slice + (w.unit_in_slice ? " (in slice)" : " (not in slice)")));
    box.appendChild(el("p", "", "Anchor cgroup: " + (w.anchor_cgroup || "unavailable") + " · unit cgroup: " + (w.unit_in_slice ? "present" : "absent")));
    const f = st.firewall || {};
    const fwLine = "Firewall table " + f.table + ": " + (f.table_present ? "present" : "absent") + (f.error ? " — " + f.error : "");
    box.appendChild(el("p", "", fwLine));
    if (st.last_applied_at) box.appendChild(el("p", "muted", "Last applied: " + new Date(st.last_applied_at).toLocaleString()));

    const iv = st.internet || {};
    let text, note = "";
    if (!iv.enabled) {
      text = "DISABLED — internet traffic is blocked";
      note = "Only DNS, ICMP, permanent exceptions and unlocked targets are allowed.";
    } else if (iv.effective) {
      text = "ENABLED — generic internet access is active";
      note = "Protected networks and configured targets remain locked unless unlocked.";
    } else {
      text = "ENABLED BUT BLOCKED — " + (iv.blocked_reason || "waiting for DNS");
      note = "Generic internet access is withheld until protected and target names resolve.";
    }
    $("internet-state").textContent = text;
    $("internet-state").className = "state-text " + (!iv.enabled ? "warn" : (iv.effective ? "ok" : "bad"));
    $("internet-note").textContent = note;
    $("internet-toggle").textContent = iv.enabled ? "Disable internet access" : "Enable internet access";
    $("default-duration").textContent = st.default_duration || "—";
  }

  function makeDurationControl(targetId) {
    const wrap = el("div", "field");
    const label = el("label", "", "Access duration");
    const selectId = "duration-" + targetId;
    label.htmlFor = selectId;
    const select = el("select");
    select.id = selectId;
    [["1h", "1 hour"], ["15m", "15 minutes"], ["4h", "4 hours"], ["24h", "24 hours"], ["custom", "Custom…"]].forEach(([value, txt]) => {
      const opt = el("option", "", txt);
      opt.value = value;
      select.appendChild(opt);
    });
    select.value = "1h";
    const custom = el("input", "custom");
    custom.type = "text";
    custom.placeholder = "e.g. 7d";
    custom.setAttribute("aria-label", "Custom duration");
    custom.hidden = true;
    select.addEventListener("change", () => { custom.hidden = select.value !== "custom"; });
    wrap.appendChild(label);
    wrap.appendChild(select);
    wrap.appendChild(custom);
    return { wrap: wrap, value: () => select.value === "custom" ? custom.value.trim() : select.value };
  }

  function targetCard(t) {
    const card = el("article", "panel target-card" + (t.locked ? "" : " unlocked"));
    const head = el("div", "target-head");
    head.appendChild(el("h3", "", t.name));
    const status = t.locked ? "LOCKED" : "UNLOCKED";
    const badge = el("span", "badge " + (t.locked ? "warn" : "ok"), status);
    head.appendChild(badge);
    card.appendChild(head);
    if (t.description) card.appendChild(el("p", "target-meta", t.description));
    if (!t.locked) {
      card.appendChild(el("p", "ok", "Access granted — expires " + new Date(t.grant_expires_at).toLocaleString() + " (in " + formatRemaining(t.remaining_seconds) + ")"));
    } else {
      card.appendChild(el("p", "muted", "Locked — no temporary grant is active."));
    }
    const dl = el("dl", "kv");
    const row = (k, v) => { dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "", v)); };
    row("ID", t.id);
    const ports = (t.ports && t.ports.length) ? t.ports.join(", ") : "All ports and protocols (ICMP remains globally allowed)";
    row("Ports", ports);
    row("Default duration", t.default_duration);
    row("Configured addresses", (t.addresses && t.addresses.length) ? t.addresses.join(", ") : "—");
    row("Resolved addresses", (t.resolved_ips && t.resolved_ips.length) ? t.resolved_ips.join(", ") : "none currently resolved");
    if (t.dns && t.dns.length) {
      const dnsText = t.dns.map((d) => d.name + ": IPv4 " + d.ipv4.status + (d.ipv4.addresses.length ? " [" + d.ipv4.addresses.join(", ") + "]" : "") + ", IPv6 " + d.ipv6.status + (d.ipv6.addresses.length ? " [" + d.ipv6.addresses.join(", ") + "]" : "")).join("; ");
      row("DNS", dnsText);
    }
    card.appendChild(dl);

    const actions = el("div", "actions");
    if (t.locked) {
      const ctl = makeDurationControl(t.id);
      actions.appendChild(ctl.wrap);
      const btn = el("button", "button primary", "Unlock target");
      btn.type = "button";
      btn.addEventListener("click", async () => {
        const duration = ctl.value();
        if (!duration) { showMessage("Enter a duration such as 1h, 24h or 7d.", true); return; }
        await act("Unlocked " + t.name + " for " + duration + ".", () => api("/api/v1/targets/" + encodeURIComponent(t.id) + "/unlock", { method: "POST", body: { duration: duration } }));
      });
      actions.appendChild(btn);
    } else {
      const btn = el("button", "button danger", "Lock target now");
      btn.type = "button";
      btn.addEventListener("click", async () => {
        await act("Locked " + t.name + ".", () => api("/api/v1/targets/" + encodeURIComponent(t.id) + "/lock", { method: "POST", body: {} }));
      });
      actions.appendChild(btn);
    }
    card.appendChild(actions);
    return card;
  }

  function renderTargets() {
    const list = $("targets-list");
    list.replaceChildren();
    $("no-targets").hidden = state.targets.length !== 0;
    for (const t of state.targets) list.appendChild(targetCard(t));
  }

  function renderDNS() {
    const box = $("dns-list");
    box.replaceChildren();
    const snaps = (state.status && state.status.dns) || [];
    if (!snaps.length) { box.appendChild(el("p", "muted", "No DNS names are configured.")); return; }
    for (const d of snaps) {
      const row = el("div", "dns-row");
      row.appendChild(el("span", "dns-name", d.name));
      for (const [label, fam] of [["IPv4", d.ipv4], ["IPv6", d.ipv6]]) {
        let txt = label + ": " + fam.status;
        if (fam.addresses && fam.addresses.length) txt += " — " + fam.addresses.join(", ");
        if (fam.valid_until) txt += " (valid until " + new Date(fam.valid_until).toLocaleTimeString() + ")";
        if (fam.error) txt += " (" + fam.error + ")";
        row.appendChild(el("span", "family", txt));
      }
      box.appendChild(row);
    }
  }

  function renderEvents(events) {
    const body = $("events-body");
    body.replaceChildren();
    if (!events.length) {
      const tr = el("tr"); const td = el("td", "muted", "No events yet."); td.colSpan = 4; tr.appendChild(td); body.appendChild(tr);
      return;
    }
    for (const e of events) {
      const tr = el("tr");
      tr.appendChild(el("td", "", new Date(e.time).toLocaleString()));
      tr.appendChild(el("td", "", e.type));
      tr.appendChild(el("td", "", e.target || "—"));
      tr.appendChild(el("td", "", e.message || ""));
      body.appendChild(tr);
    }
  }

  async function loadAll() {
    const [status, targets, events] = await Promise.all([
      api("/api/v1/status"),
      api("/api/v1/targets"),
      api("/api/v1/events?limit=50"),
    ]);
    state.status = status;
    state.targets = targets.targets || [];
    renderStatus();
    renderTargets();
    renderDNS();
    renderEvents(events.events || []);
    showApp();
  }

  async function refresh() {
    if (state.busy || document.visibilityState === "hidden") return;
    try {
      await loadAll();
    } catch (err) {
      if (err.unauthenticated) { showLogin(); return; }
      showMessage(err.message, true);
    }
  }

  async function act(successMessage, fn) {
    if (state.busy) return;
    state.busy = true;
    try {
      await fn();
      showMessage(successMessage, false);
      await loadAll();
    } catch (err) {
      if (err.unauthenticated) { showLogin(); return; }
      showMessage(err.message, true);
    } finally {
      state.busy = false;
    }
  }

  async function init() {
    $("login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = $("token-input");
      const token = input.value;
      input.value = "";
      $("login-error").hidden = true;
      try {
        await api("/api/v1/session", { method: "POST", body: { token: token } });
        showMessage("", false);
        await loadAll();
      } catch (err) {
        $("login-error").textContent = err.message || "Sign in failed.";
        $("login-error").hidden = false;
      }
    });
    $("logout-button").addEventListener("click", async () => {
      try { await api("/api/v1/session", { method: "DELETE" }); } catch (_) {}
      showLogin();
    });
    $("internet-toggle").addEventListener("click", async () => {
      if (!state.status) return;
      const enable = !state.status.internet.enabled;
      if (!enable && !window.confirm("Disable generic internet access for the workload?")) return;
      await act("Internet access " + (enable ? "enabled." : "disabled."), () => api("/api/v1/internet", { method: "PUT", body: { enabled: enable } }));
    });
    $("lockdown-button").addEventListener("click", async () => {
      if (!window.confirm("Revoke every active target grant? This cannot be undone.")) return;
      await act("All target grants revoked.", () => api("/api/v1/lockdown", { method: "POST", body: {} }));
    });
    $("refresh-button").addEventListener("click", refresh);
    document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") refresh(); });

    try {
      await loadAll();
    } catch (err) {
      if (err.unauthenticated) showLogin(); else { showLogin(); showMessage(err.message, true); }
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
