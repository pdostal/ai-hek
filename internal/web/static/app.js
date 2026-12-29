"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const state = { status: null, targets: [], busy: false, timer: null };
  const DURATIONS = [["default", "Default"], ["15m", "15m"], ["1h", "1h"], ["4h", "4h"], ["24h", "24h"], ["custom", "Custom"]];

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
    ready.replaceChildren();
    if (st.ready) {
      ready.className = "ready ok";
      ready.textContent = "Ready";
    } else {
      ready.className = "ready no";
      ready.appendChild(document.createTextNode("Not ready"));
      if (st.ready_reason) ready.appendChild(el("span", "reason", " — " + st.ready_reason));
    }
    const iv = st.internet;
    const btn = $("internet-btn");
    btn.textContent = iv.enabled ? "Internet: on" : "Internet: off";
    btn.setAttribute("aria-pressed", iv.enabled ? "true" : "false");
    btn.title = iv.blocked ? (iv.blocked_reason || "Blocked until DNS resolves") : "";
    if (iv.enabled && !iv.effective) btn.textContent = "Internet: on (blocked)";
    $("default-duration").textContent = "Default: " + st.default_duration;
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

  function targetRow(t) {
    const row = el("article", "target");
    const head = el("div", "target-row");
    const info = el("div");
    info.appendChild(el("h3", "", t.name));

    const ports = (t.ports && t.ports.length) ? t.ports.join(", ") : "all ports";
    const ips = (t.resolved_ips && t.resolved_ips.length) ? t.resolved_ips.join(", ") : "no resolved address";
    info.appendChild(el("p", "meta", ports + " · " + ips));
    if (t.dns && t.dns.length) {
      const dns = t.dns.map((d) => d.name + ": " + d.ipv4.status + "/" + d.ipv6.status).join(" · ");
      info.appendChild(el("p", "meta", "DNS " + dns));
    }
    head.appendChild(info);

    const controls = el("div", "target-controls");
    if (!t.locked) {
      controls.appendChild(el("span", "badge open", "Unlocked · " + remainingText(t.remaining_seconds)));
      const lock = el("button", "btn", "Lock");
      lock.type = "button";
      lock.addEventListener("click", () => act("Locked " + t.name + ".", () =>
        api("/api/v1/targets/" + encodeURIComponent(t.id) + "/lock", { method: "POST", body: {} })));
      controls.appendChild(lock);
    } else {
      controls.appendChild(el("span", "badge locked", "Locked"));
      const dc = durationControl();
      controls.appendChild(dc.select);
      controls.appendChild(dc.custom);
      const unlock = el("button", "btn primary", "Unlock");
      unlock.type = "button";
      unlock.disabled = !(t.resolved_ips && t.resolved_ips.length);
      if (unlock.disabled) unlock.title = "No resolved address";
      unlock.addEventListener("click", () => {
        const value = dc.value();
        if (value === "custom" && !dc.value()) { message("Enter duration.", true); return; }
        const body = (value === "default" || value === "") ? {} : { duration: value };
        act("Unlocked " + t.name + ".", () =>
          api("/api/v1/targets/" + encodeURIComponent(t.id) + "/unlock", { method: "POST", body }));
      });
      controls.appendChild(unlock);
    }
    head.appendChild(controls);
    row.appendChild(head);
    return row;
  }

  function renderTargets() {
    const box = $("targets");
    box.replaceChildren();
    $("no-targets").hidden = state.targets.length !== 0;
    for (const t of state.targets) box.appendChild(targetRow(t));
  }

  function renderDNS() {
    const box = $("dns");
    box.replaceChildren();
    const snaps = state.status.dns || [];
    if (!snaps.length) { box.appendChild(el("p", "meta", "None.")); return; }
    for (const d of snaps) {
      const row = el("div", "dns-row");
      let text = d.name;
      for (const [label, fam] of [["v4", d.ipv4], ["v6", d.ipv6]]) {
        text += " · " + label + " " + fam.status;
        if (fam.addresses && fam.addresses.length) text += " " + fam.addresses.join(", ");
        if (fam.error) text += " (" + fam.error + ")";
      }
      row.textContent = text;
      box.appendChild(row);
    }
  }

  function renderEvents(events) {
    const list = $("events");
    list.replaceChildren();
    if (!events.length) { list.appendChild(el("li", "", "None.")); return; }
    for (const e of events) {
      const t = new Date(e.time).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      let text = t + " · " + e.type;
      if (e.target) text += " " + e.target;
      if (e.duration) text += " (" + e.duration + ")";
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
    renderDNS();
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
      if (!enable && !window.confirm("Disable internet?")) return;
      await act(enable ? "Internet on." : "Internet off.", () =>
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
