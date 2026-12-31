"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const state = { status: null, targets: [], busy: false, timer: null, lastLocked: {} };
  const DURATIONS = [["default", "24h"], ["15m", "15m"], ["1h", "1h"], ["4h", "4h"], ["custom", "Custom"]];
  const LOCKED_ICON = '<svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" focusable="false"><path fill="currentColor" d="M12 2a5 5 0 0 0-5 5v3H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8a2 2 0 0 0-2-2h-1V7a5 5 0 0 0-5-5Zm-3 8V7a3 3 0 1 1 6 0v3H9Zm3 4a1.5 1.5 0 0 1 1 2.62V18a1 1 0 0 1-2 0v-1.38A1.5 1.5 0 0 1 12 14Z"/></svg>';
  const OPEN_ICON = '<svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true" focusable="false"><path fill="currentColor" d="M12 2a5 5 0 0 0-5 5v1h2V7a3 3 0 1 1 6 0v3H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8a2 2 0 0 0-2-2h-1V7a5 5 0 0 0-5-5Zm3 12a1.5 1.5 0 0 1 1 2.62V18a1 1 0 0 1-2 0v-1.38A1.5 1.5 0 0 1 15 14Z"/></svg>';

  function cookie(name) {
    for (const part of document.cookie.split(";")) {
      const [k, ...v] = part.trim().split("=");
      if (k === name) return decodeURIComponent(v.join("="));
    }
    return "";
  }

  function message(text, isError) {
    const el = $("message");
    el.hidden = !text;
    el.textContent = text || "";
    el.className = "message" + (isError ? " error" : "");
  }

  function errorText(err) {
    switch (err.code) {
      case "target_unresolved": return "No resolved address.";
      case "invalid_duration": return "Invalid duration.";
      case "not_ready": return "Not ready.";
      case "csrf_failed": return "Session expired.";
      case "enforcement_failed": return "Firewall update failed.";
      default: return err.message || "Request failed.";
    }
  }

  async function api(path, options) {
    const opts = Object.assign({ credentials: "same-origin", headers: {} }, options || {});
    const method = (opts.method || "GET").toUpperCase();
    if (opts.body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    if (method !== "GET" && method !== "HEAD") {
      const csrf = cookie("ai_hek_csrf");
      if (csrf) opts.headers["X-CSRF-Token"] = csrf;
    }
    const resp = await fetch(path, opts);
    let data = null;
    if ((resp.headers.get("content-type") || "").includes("application/json")) data = await resp.json();
    if (resp.status === 401) {
      const err = new Error("unauthenticated");
      err.unauthenticated = true;
      throw err;
    }
    if (!resp.ok) {
      const apiErr = (data && data.error) || {};
      const err = new Error(apiErr.message || "Request failed.");
      err.code = apiErr.code || "";
      err.status = resp.status;
      throw err;
    }
    return data;
  }

  function showLogin() {
    $("login").hidden = false;
    $("app").hidden = true;
    $("logout").hidden = true;
    if (state.timer) { clearInterval(state.timer); state.timer = null; }
    $("token").focus();
  }

  function showApp() {
    $("login").hidden = true;
    $("app").hidden = false;
    $("logout").hidden = false;
    if (!state.timer) state.timer = setInterval(refresh, 5000);
  }

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function remainingText(seconds) {
    if (!seconds || seconds <= 0) return "expired";
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    if (d) return d + "d " + h + "h";
    if (h) return h + "h " + m + "m";
    if (m) return m + "m " + s + "s";
    return s + "s";
  }

  function renderStatus() {
    const st = state.status;
    const ready = $("ready");
    ready.className = "ready";
    ready.replaceChildren();
    const stateEl = el("strong", "state " + (st.ready ? "ok" : "no"), st.ready ? "Ready" : "Not ready");
    ready.appendChild(stateEl);
    if (!st.ready && st.ready_reason) ready.appendChild(el("span", "reason", " — " + st.ready_reason));
    const iv = st.internet;
    const btn = $("internet-btn");
    btn.textContent = iv.enabled ? "Internet: on" : "Internet: off";
    btn.setAttribute("aria-pressed", iv.enabled ? "true" : "false");
    btn.title = iv.blocked ? (iv.blocked_reason || "Blocked until DNS resolves") : "";
    if (iv.enabled && !iv.effective) btn.textContent = "Internet: on (blocked)";
    const fw = st.firewall || {};
    const wl = st.workload || {};
    const backend = !fw.backend || fw.backend === "auto" ? "nftables" : fw.backend;
    const unit = (wl.unit || "workload").replace(/\.service$/, "");
    const details = el("span", "status-detail");
    details.appendChild(document.createTextNode(" · Firewall: "));
    details.appendChild(el("strong", "", backend));
    details.appendChild(document.createTextNode(" · Container: "));
    details.appendChild(el("strong", "", unit));
    details.appendChild(document.createTextNode(wl.unit_in_slice ? " running" : " not running"));
    ready.appendChild(details);
  }

  function durationControl() {
    const select = el("select");
    select.setAttribute("aria-label", "Duration");
    for (const [value, label] of DURATIONS) {
      const opt = el("option", "", label);
      opt.value = value;
      select.appendChild(opt);
    }
    const custom = el("input", "custom");
    custom.type = "text";
    custom.placeholder = "7d";
    custom.setAttribute("aria-label", "Custom duration");
    custom.hidden = true;
    select.addEventListener("change", () => { custom.hidden = select.value !== "custom"; });
    return { select, custom, value: () => select.value === "custom" ? custom.value.trim() : select.value };
  }

  async function act(okText, fn) {
    if (state.busy) return;
    state.busy = true;
    try {
      await fn();
      message(okText, false);
      await loadAll();
    } catch (err) {
      if (err.unauthenticated) { showLogin(); return; }
      message(errorText(err), true);
    } finally {
      state.busy = false;
    }
  }

  function targetRow(t, animate) {
    const row = el("article", "target" + (t.locked ? "" : " is-open"));
    const head = el("div", "target-row");
    const info = el("div", "target-info");
    info.appendChild(el("h3", "", t.name));

    const ports = (t.ports && t.ports.length) ? t.ports.join(", ") : "all ports";
    const ips = (t.resolved_ips && t.resolved_ips.length) ? t.resolved_ips.join(", ") : "no resolved address";
    let meta = ports + " · " + ips;
    if (!t.locked) meta += " · " + remainingText(t.remaining_seconds) + " left";
    info.appendChild(el("p", "meta", meta));
    if (t.dns && t.dns.length) {
      const dns = t.dns.map((d) => d.name + ": " + d.ipv4.status + "/" + d.ipv6.status).join(" · ");
      info.appendChild(el("p", "meta", "DNS " + dns));
    }
    head.appendChild(info);

    const controls = el("div", "target-controls");
    const dc = durationControl();
    controls.appendChild(dc.select);
    controls.appendChild(dc.custom);
    const remaining = remainingText(t.remaining_seconds);
    controls.appendChild(el("span", "target-time", remaining === "expired" ? "expired" : remaining + " left"));
    const hasIP = !!(t.resolved_ips && t.resolved_ips.length);
    let rockerCls = "rocker " + (t.locked ? "is-locked" : "is-open");
    if (animate) rockerCls += t.locked ? " animate-lock" : " animate-unlock";
    const toggle = el("button", rockerCls);
    toggle.type = "button";
    toggle.disabled = t.locked && !hasIP;
    toggle.setAttribute("aria-pressed", t.locked ? "false" : "true");
    toggle.setAttribute("aria-label", (t.locked ? "Unlock " : "Lock ") + t.name);
    toggle.title = toggle.disabled ? "No resolved address" : (t.locked ? "Unlock" : "Lock");
    const knob = el("span", "rocker-knob");
    knob.innerHTML = t.locked ? LOCKED_ICON : OPEN_ICON;
    toggle.appendChild(knob);
    toggle.addEventListener("click", () => {
      if (!t.locked) {
        act("", () => api("/api/v1/targets/" + encodeURIComponent(t.id) + "/lock", { method: "POST", body: {} }));
        return;
      }
      const value = dc.value();
      if (value === "custom" && !dc.value()) { message("Enter duration.", true); return; }
      const body = (value === "default" || value === "") ? {} : { duration: value };
      act("", () => api("/api/v1/targets/" + encodeURIComponent(t.id) + "/unlock", { method: "POST", body }));
    });
    controls.appendChild(toggle);
    head.appendChild(controls);
    row.appendChild(head);
    return row;
  }

  function renderTargets() {
    const box = $("targets");
    box.replaceChildren();
    $("no-targets").hidden = state.targets.length !== 0;
    for (const t of state.targets) {
      const prev = state.lastLocked[t.id];
      const animate = prev !== undefined && prev !== t.locked;
      state.lastLocked[t.id] = t.locked;
      box.appendChild(targetRow(t, animate));
    }
  }

  function renderEvents(events) {
    const list = $("events");
    list.replaceChildren();
    if (!events.length) { list.appendChild(el("li", "", "None.")); return; }
    for (const e of events) {
      const t = new Date(e.time).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      let text = t + " · ";
      if (e.type === "internet") {
        text += "Internet " + (/disabled/i.test(e.message || "") ? "disabled" : "enabled");
      } else {
        text += e.type;
        if (e.target) text += " " + e.target;
        if (e.duration) text += " (" + e.duration + ")";
      }
      list.appendChild(el("li", "", text));
    }
  }

  async function loadAll() {
    const [status, targets, events] = await Promise.all([
      api("/api/v1/status"),
      api("/api/v1/targets"),
      api("/api/v1/events?limit=20"),
    ]);
    state.status = status;
    state.targets = targets.targets || [];
    renderStatus();
    renderTargets();
    renderEvents(events.events || []);
    showApp();
  }

  async function refresh() {
    if (state.busy || document.visibilityState === "hidden") return;
    try { await loadAll(); }
    catch (err) {
      if (err.unauthenticated) showLogin();
    }
  }

  function init() {
    $("login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = $("token");
      const credential = input.value.trim();
      input.value = "";
      $("login-error").hidden = true;
      try {
        await api("/api/v1/session", { method: "POST", body: { token: credential } });
        message("", false);
        await loadAll();
      } catch (err) {
        $("login-error").textContent = errorText(err);
        $("login-error").hidden = false;
      }
    });
    $("logout").addEventListener("click", async () => {
      try { await api("/api/v1/session", { method: "DELETE" }); } catch (_) {}
      showLogin();
    });
    $("internet-btn").addEventListener("click", async () => {
      if (!state.status) return;
      const enable = !state.status.internet.enabled;
      await act(enable ? "Internet enabled." : "Internet disabled.", () =>
        api("/api/v1/internet", { method: "PUT", body: { enabled: enable } }));
    });
    $("lockall-btn").addEventListener("click", async () => {
      if (!window.confirm("Lock all targets?")) return;
      await act("All locked.", () => api("/api/v1/lockdown", { method: "POST", body: {} }));
    });
    document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") refresh(); });
    loadAll().catch((err) => {
      showLogin();
      if (!err.unauthenticated) message(errorText(err), true);
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
