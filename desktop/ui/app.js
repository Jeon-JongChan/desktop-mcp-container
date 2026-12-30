/* The webview owns no profile, container, filesystem or network capability.
 * Every datum about the machine comes from the native manager. File:// is inert.
 */
(() => {
  "use strict";
  const I18n = window.WMCP_I18N;
  const t = (key, vars) => I18n.t(key, vars);
  const $ = (id) => document.getElementById(id);
  const el = (tag, content, css) => {
    const n = document.createElement(tag);
    if (content !== undefined && content !== null) n.textContent = content;
    if (css) n.className = css;
    return n;
  };
  const icon = (name) => {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg"), use = document.createElementNS(ns, "use");
    svg.setAttribute("aria-hidden", "true"); use.setAttribute("href", "#i-" + name);
    svg.append(use); return svg;
  };
  const setText = (id, text) => { if ($(id) && $(id).textContent !== text) $(id).textContent = text; };
  const isObject = (v) => !!v && typeof v === "object" && !Array.isArray(v);
  const num = (v) => Number.isSafeInteger(v) && v >= 0;
  const string = (v) => typeof v === "string";
  const phases = new Set(["stopped", "armed", "running", "starting", "stopping", "error"]);
  const reserved = new Set(["root", "admin", "default", "all", "workspace"]);
  const modeName = (mode) => t(mode === "rw" ? "mode.rw" : "mode.ro");
  const countRw = (rows) => rows.filter((r) => r.mode === "rw").length;
  const same = (a, b) => !!a && !!b && ["id", "path", "alias", "label", "mode", "active"].every((k) => a[k] === b[k]);
  // Expose otherwise invisible directional/control characters in permission views.
  const visible = (v) => v.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/gu,
    (c) => "\\u{" + c.codePointAt(0).toString(16).toUpperCase() + "}");
  const clock = (ms) => {
    const dt = new Date(ms);
    if (!Number.isFinite(dt.getTime())) return t("time.unknown");
    return dt.toLocaleTimeString(I18n.dateLocale(), { hour12: false, hour: "2-digit", minute: "2-digit", second: "2-digit" });
  };
  const timeLabel = (ms) => {
    const dt = new Date(ms);
    if (!Number.isFinite(dt.getTime())) return t("time.unknown");
    return dt.toLocaleDateString(I18n.dateLocale(), { year: "numeric", month: "2-digit", day: "2-digit" }) + " " + clock(ms);
  };
  const eventKeys = new Set([
    "folders_picked", "folder_edited", "folder_toggled", "folder_removed", "draft_discarded",
    "profile_applied", "profile_armed", "profile_disarmed", "stop_unverified",
    "apply_blocked", "arm_blocked",
  ]);
  const mcpKindKey = (kind) => ({
    connect: "log.mcpConnect",
    disconnect: "log.mcpDisconnect",
    auth_denied: "log.mcpAuthDenied",
    write: "log.mcpWrite",
    patch: "log.mcpPatch",
    mkdir: "log.mcpMkdir",
    move: "log.mcpMove",
    trash: "log.mcpTrash",
    download: "log.mcpDownload",
    upload: "log.mcpUpload",
    batch: "log.mcpBatch",
    rollback: "log.mcpRollback",
    lock: "log.mcpLock",
    error: "log.mcpError",
  }[kind] || "log.mcpError");
  const safeEvents = (s) => s ? s.events.slice(0, 128).map((e) => ({
    time: e.time,
    category: "manager",
    ok: true,
    action: eventKeys.has(e.action) ? t("ev." + e.action) : t("ev.fallback"),
    detail: "",
  })) : [];
  const safeMcpEvents = (s) => s && Array.isArray(s.mcpEvents) ? s.mcpEvents.slice(0, 128).map((e) => ({
    time: e.time,
    category: "mcp",
    ok: e.ok !== false,
    action: t(mcpKindKey(e.kind)),
    detail: string(e.summary) ? visible(e.summary) : "",
  })) : [];

  function snapshot(value) {
    const folder = (r) => isObject(r) && ["id", "alias", "label", "path"].every((k) => string(r[k]))
      && r.id.length > 0 && r.path.length > 0 && (r.mode === "ro" || r.mode === "rw")
      && (r.active === undefined || typeof r.active === "boolean");
    const list = (l) => Array.isArray(l) && l.length <= 8 && l.every(folder) && new Set(l.map((r) => r.id)).size === l.length;
    if (!isObject(value) || !num(value.draftVersion) || !num(value.revision) || typeof value.dirty !== "boolean"
      || !list(value.folders) || !list(value.applied) || (value.draftWarning != null && !string(value.draftWarning)) || !isObject(value.runtime)
      || !phases.has(value.runtime.phase) || typeof value.runtime.enabled !== "boolean"
      || !string(value.runtime.detail) || !(value.runtime.revision === null || num(value.runtime.revision))
      || !(value.clientConfig === null || (isObject(value.clientConfig) && string(value.clientConfig.command)
        && value.clientConfig.command.length > 0 && Array.isArray(value.clientConfig.args) && value.clientConfig.args.every(string)))
      || !Array.isArray(value.events) || !value.events.every((e) => isObject(e) && num(e.time) && string(e.action))
      || (value.mcpEvents !== undefined && (!Array.isArray(value.mcpEvents) || !value.mcpEvents.every((e) => isObject(e) && num(e.time) && string(e.kind) && string(e.summary) && typeof e.ok === "boolean")))) {
      throw new Error(t("err.invalidSnapshot"));
    }
    return value;
  }

  let s = null, tState = null, lastSuccess = 0, readError = "", busy = "", busySince = 0, tunnelBusy = false;
  let epoch = 0, readToken = null, timer = null, editing = null, activeTab = "workspaces", logFilter = "all";
  let rowsKey = null, mountsKey = null, logsKey = null;
  const bridge = () => window.__TAURI__ && window.__TAURI__.core && typeof window.__TAURI__.core.invoke === "function"
    ? window.__TAURI__.core : null;
  const isFresh = () => !!s && !readError && Date.now() - lastSuccess < 16000;
  const available = () => !!bridge() && isFresh() && !busy;
  const changesRuntime = () => ["apply_profile", "start_session", "stop_session"].includes(busy);
  function accessKind() {
    if (!isFresh() || changesRuntime()) return "unknown";
    if (s.runtime.phase === "running") return s.runtime.revision === s.revision && s.applied.length ? "active" : "unknown";
    return (s.runtime.phase === "stopped" || s.runtime.phase === "armed") ? "inactive" : "unknown";
  }
  function allowReview(kind) {
    if (!available()) return false;
    if (kind === "discard") return s.dirty || !!s.draftWarning;
    if (s.draftWarning) return false;
    if (kind === "apply") return s.dirty;
    return kind === "start" && !s.dirty && s.applied.some((r) => r.active !== false)
      && s.runtime.phase === "stopped" && !s.runtime.enabled;
  }
  function clientConfig() {
    const c = isFresh() && s.clientConfig;
    if (!c || c.args.length !== 2 || c.args[0] !== "--profile-id" || c.args[1] !== "default"
      || visible(c.command) !== c.command || !(c.command.startsWith("/") || /^[A-Za-z]:[\\/]/.test(c.command) || c.command.startsWith("\\\\"))) return null;
    return c;
  }
  function allowStop() {
    return !!bridge() && !busy && (!isFresh() || s.runtime.enabled || s.runtime.phase !== "stopped");
  }
  function errorMessage(err) {
    const raw = typeof err === "string" ? err : (err instanceof Error ? err.message : "");
    if (!raw) return t("err.generic");
    return visible(raw).replace(/(?:https?:\/\/|file:\/\/)[^\s]+/giu, "[URL]")
      .replace(/\bBearer\s+\S+/giu, "Bearer [REDACTED]").replace(/\b(?:sk-|gh[oprsu]_)[A-Za-z0-9_-]{8,}/gu, "[REDACTED]").slice(0, 650);
  }
  function message(text, style = "") {
    setText("notice", text); $("notice").className = "message" + (style ? " " + style : ""); $("notice").hidden = !text;
  }
  function inline(id, text = "") { setText(id, text); $(id).hidden = !text; }
  const badges = (mode, text = modeName(mode)) => el("span", text, "badge " + mode);
  const names = (f) => f.label ? visible(f.label) + " · " + visible(f.alias) : visible(f.alias);
  function rowButton(text, id, kind, disabled, ariaName) {
    const b = el("button", text, "btn small secondary");
    b.type = "button"; b.disabled = disabled;
    b.dataset.rowId = id; b.dataset.action = kind; b.setAttribute("aria-label", ariaName); return b;
  }
  function focusRow(id) {
    const b = Array.from($("rows").querySelectorAll("button[data-action='edit']")).find((n) => n.dataset.rowId === id);
    const target = b && !b.disabled ? b : (!$("add-folder").disabled ? $("add-folder") : $("refresh"));
    if (target && !target.disabled) target.focus();
  }
  function renderRows() {
    const active = accessKind(), editOk = available() && !s.draftWarning, lang = I18n.activeLang();
    const key = JSON.stringify([lang, s?.folders, s?.applied, s?.draftWarning, active, editOk, !!bridge()]);
    if (rowsKey === key) return;
    rowsKey = key;
    const list = $("rows"), oldFocus = list.contains(document.activeElement) ? document.activeElement.dataset : null, frag = document.createDocumentFragment();
    const empty = !s || (!s.folders.length && !s.applied.length);
    if (empty) {
      const tr = el("tr"), td = el("td", null, "empty"), mark = el("span", null, "empty-icon"); td.colSpan = 4; mark.append(icon("folder"));
      const known = !!s && isFresh() && !s.draftWarning;
      td.append(mark, el("strong", known ? t("empty.addTitle") : t("empty.unknownTitle")),
        el("small", known ? t("empty.addSub") : t("empty.unknownSub")));
      tr.append(td); frag.append(tr);
    } else {
      const draftMap = new Map(s.folders.map((f) => [f.id, f])), appliedMap = new Map(s.applied.map((f) => [f.id, f]));
      const ordered = [...s.folders, ...s.applied.filter((f) => !draftMap.has(f.id))];
      for (const f of ordered) {
        const d = draftMap.get(f.id), a = appliedMap.get(f.id);
        const tr = el("tr"), info = el("td"), next = el("td"), current = el("td"), controls = el("td");
        next.dataset.title = t("ws.colPerm"); current.dataset.title = t("ws.colAccess"); tr.dataset.wid = f.id;
        const title = el("span", null, "folder-name"); title.append(icon("folder"), el("bdi", names(f)));
        info.append(title, el("code", visible(f.path), "path"), el("code", "ID: " + visible(f.id), "wid"));
        if (s.draftWarning) next.append(badges("amber", t("badge.draftUnknown")));
        else if (d) {
          const isOn = d.active !== false;
          // 3단계 순환: 읽기·쓰기(rw, active) -> 읽기 전용(ro, active) -> 비활성(off) -> 읽기·쓰기
          const nextMode = !isOn ? "rw" : "ro";
          const nextActive = !isOn ? true : (d.mode === "rw");
          const label = isOn ? "● " + modeName(d.mode) : "○ " + t("mode.disabled");
          const tipKey = !isOn ? "btn.toggleToRw" : (d.mode === "rw" ? "btn.toggleToRo" : "btn.toggleDisable");
          const toggleBtn = el("button", label, "perm-toggle " + (isOn ? d.mode : "off"));
          toggleBtn.type = "button";
          toggleBtn.disabled = !editOk;
          toggleBtn.dataset.rowId = f.id;
          toggleBtn.dataset.action = "toggle";
          toggleBtn.dataset.nextMode = nextMode;
          toggleBtn.dataset.nextActive = nextActive ? "true" : "false";
          toggleBtn.title = t(tipKey);
          toggleBtn.setAttribute("aria-pressed", isOn ? "true" : "false");
          next.append(toggleBtn);
          if (!a || !same(d, a)) next.append(el("span", a ? t("badge.pendingEdit") : t("badge.pendingAdd"), "assist"));
        } else next.append(badges("amber", t("badge.pendingRemove")));
        if (active === "unknown") current.append(badges("amber", t("badge.unknown")));
        else if (active !== "active" || !a || a.active === false) current.append(badges("gray", a && a.active === false ? t("mode.disabled") : t("badge.noAccess")));
        else current.append(badges(a.mode));
        if (d) {
          const actions = el("div", null, "row-actions");
          actions.append(
            rowButton(t("btn.trash"), f.id, "trash", !editOk, visible(f.alias) + " " + t("btn.trash")),
            rowButton(t("btn.edit"), f.id, "edit", !editOk, visible(f.alias) + " " + t("btn.edit")),
            rowButton(t("btn.remove"), f.id, "remove", !editOk, visible(f.alias) + " " + t("btn.remove")),
          );
          controls.append(actions);
        } else controls.append(el("small", t("badge.removeOnApply"), "assist"));
        tr.append(info, next, current, controls); frag.append(tr);
      }
    }
    list.replaceChildren(frag);
    if (oldFocus) {
      const restored = Array.from(list.querySelectorAll("button")).find((b) => b.dataset.rowId === oldFocus.rowId && b.dataset.action === oldFocus.action);
      if (restored && !restored.disabled) restored.focus({ preventScroll: true });
    }
  }
  function renderMounts(kind) {
    if (!$("mount-list")) return;
    const key = JSON.stringify([I18n.activeLang(), kind, kind === "active" ? s.applied : [], s?.revision]);
    if (mountsKey === key) return;
    mountsKey = key;
    const frag = document.createDocumentFragment();
    if (kind === "active") {
      for (const a of s.applied.filter((x) => x.active !== false)) {
        const li = el("li", null, "mount"), details = el("div");
        details.append(el("strong", names(a)), el("code", "/workspaces/" + visible(a.id), "wid"));
        li.append(details, badges(a.mode)); frag.append(li);
      }
    } else frag.append(el("li", kind === "inactive" ? t("mount.none") : t("mount.unknown"), "muted-line"));
    $("mount-list").replaceChildren(frag);
    setText("mount-tag", kind === "active" ? t("mount.tagActive", { n: s.applied.length, rev: s.revision }) : (kind === "inactive" ? t("mount.tagNone") : t("badge.unknown")));
  }
  function renderLog() {
    const mgr = safeEvents(s);
    const mcp = safeMcpEvents(s);
    const events = logFilter === "mcp" ? mcp
      : logFilter === "manager" ? mgr
      : [...mcp, ...mgr].sort((a, b) => b.time - a.time);
    const key = JSON.stringify([I18n.activeLang(), !!s, logFilter, events, isFresh()]);
    if (logsKey === key) return;
    logsKey = key;
    document.querySelectorAll("[data-log-filter]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.logFilter === logFilter);
    });
    const frag = document.createDocumentFragment();
    for (const e of events) {
      const li = el("li", null, "log-row"), time = el("time", timeLabel(e.time));
      const date = new Date(e.time); if (Number.isFinite(date.getTime())) time.dateTime = date.toISOString();
      const main = el("div", null, "log-row-main");
      const catCss = e.category === "mcp" ? (e.ok ? "log-cat mcp-ok" : "log-cat mcp-err") : "log-cat mgr";
      const catLabel = e.category === "mcp" ? t("log.catMcp") : t("log.catManager");
      main.append(el("span", catLabel, catCss), el("strong", e.action));
      if (e.detail) main.append(el("span", e.detail, "log-detail"));
      li.append(time, main); frag.append(li);
    }
    if (!events.length) frag.append(el("li", s ? t("log.none") : t("log.unknown"), "empty"));
    $("log").replaceChildren(frag);
    setText("event-count", s ? t("log.count", { prefix: isFresh() ? "" : t("log.lastPrefix"), n: events.length }) : t("badge.unknown"));
  }
  function renderTunnel() {
    const phase = tState?.phase || "stopped";
    const active = phase === "starting" || phase === "running" || phase === "warning";
    const armed = isFresh() && !!s?.runtime?.enabled && !s?.dirty;
    const badgeCss = { stopped: "gray", starting: "amber", running: "rw", warning: "amber", error: "amber" }[phase] || "gray";
    $("tunnel-badge").className = "badge " + badgeCss;
    setText("tunnel-badge", t("tun." + phase));
    setText("tunnel-detail", tState?.detail || t("conn.remoteDefaultDetail"));
    $("tunnel-mode").disabled = active || tunnelBusy;
    $("tunnel-named-fields").hidden = $("tunnel-mode").value !== "named";
    $("tunnel-token").disabled = active || tunnelBusy;
    $("tunnel-hostname").disabled = active || tunnelBusy;
    $("tunnel-start").disabled = !bridge() || tunnelBusy || !!busy || active || !armed;
    $("tunnel-stop").disabled = !bridge() || tunnelBusy || !active;
    $("tunnel-info").hidden = !active;
    const pubUrl = tState?.publicUrl || (phase === "starting" ? t("conn.urlWait") : t("conn.urlNamedHint"));
    setText("tunnel-url", pubUrl);
    $("copy-tunnel-url").disabled = !tState?.publicUrl;
    setText("tunnel-bearer", tState?.bearerToken ? "Bearer " + tState.bearerToken : "-");
    $("copy-tunnel-bearer").disabled = !tState?.bearerToken;
    setText("tunnel-local", tState?.localUrl || "-");
  }
  function render() {
    const fresh = isFresh(), kind = accessKind(), gate = available(), phase = s?.runtime.phase;
    const reaching = !!bridge(), reported = fresh && !changesRuntime();
    setText("current-page", t("nav." + activeTab));
    $("refresh").disabled = !reaching || !!busy || !!readToken;
    $("add-folder").disabled = !gate || s.folders.length >= 8 || !!s.draftWarning;
    $("add-folder").title = s && s.folders.length >= 8 ? t("ws.addLimit") : t("ws.addTip");
    $("apply").disabled = !allowReview("apply"); $("discard").disabled = !allowReview("discard");
    $("change-bar").hidden = !(s && (s.dirty || s.draftWarning));
    const canStart = allowReview("start");
    $("start-server").disabled = !canStart; $("start-server").hidden = !canStart;
    $("stop-server").disabled = !allowStop(); $("stop-server").hidden = canStart;
    setText("last-sync", busy ? (Date.now() - busySince >= 8000 ? t("sync.waiting") : t("sync.working"))
      : (lastSuccess ? t("sync.last", { time: clock(lastSuccess) }) : t("toolbar.syncBefore")));
    const status = !reaching ? t("err.noBridge")
      : readError ? t("err.readFailed", { err: readError })
      : s && !fresh ? t("err.stale")
      : phase === "error" ? t("err.runtimeError", { detail: errorMessage(s.runtime.detail) })
      : phase === "running" && kind === "unknown" && !busy ? t("err.mismatch")
      : "";
    inline("health-warning", status);
    inline("draft-warning", s?.draftWarning ? t("err.draftWarn", { detail: errorMessage(s.draftWarning) }) : "");
    setText("discard", s?.draftWarning ? t("ws.btnRestore") : t("ws.btnDiscard"));

    setText("draft-count", s && !s.draftWarning ? t("metric.folders", { n: s.folders.length }) : t("badge.unknown"));
    setText("draft-note", s && !s.draftWarning ? t("metric.rwRo", {
      prefix: fresh ? "" : t("metric.lastQuery"),
      rw: countRw(s.folders),
      ro: s.folders.length - countRw(s.folders),
    }) : t("ws.waitingList"));
    setText("access-state", !reported ? t("badge.unknown") : s.runtime.enabled ? t("metric.accessAllowed") : t("metric.accessBlocked"));
    setText("access-note", !reported ? t("metric.accessUnknownNote") : s.runtime.enabled ? t("metric.accessAllowedNote") : t("metric.accessBlockedNote"));
    setText("server-status", changesRuntime() ? t("phase.changing") : fresh ? t("phase." + phase) : t("badge.unknown"));
    const dotColor = !reported ? "" : phase === "running" && kind === "active" ? "green" : phase === "error" ? "red" : phase !== "stopped" ? "amber" : "";
    $("runtime-dot").className = "state-dot" + (dotColor ? " " + dotColor : "");
    const detail = reported && s.runtime.detail ? errorMessage(s.runtime.detail) : t("ws.waitingNative");
    setText("server-note", detail);
    setText("arm-hint", !fresh ? t("ws.connSub") : phase === "error" ? t("arm.hintError")
      : s.runtime.enabled ? t("arm.hintAllowed")
      : s.applied.length ? t("arm.hintReady", { n: s.applied.length }) : t("arm.hintEmpty"));

    setText("connection-state", !reported ? t("conn.stateUnknown") : s.runtime.enabled ? t("conn.stateAllowed") : t("conn.stateBlocked"));
    const cfg = clientConfig();
    setText("client-json", cfg ? JSON.stringify({ mcpServers: { "desktop-workspace-mcp": { command: cfg.command, args: [...cfg.args] } } }, null, 2)
      : fresh ? t("conn.noExe") : t("conn.jsonWait"));
    $("copy-config").disabled = !cfg || !!busy;
    setText("config-note", t("conn.configNote"));
    renderTunnel(); renderRows(); renderMounts(kind); renderLog(); syncDialogs();
  }

  function planNextRead(delay = 2500) {
    clearTimeout(timer);
    if (!bridge() || document.hidden || busy) return;
    timer = setTimeout(() => { void readState(); }, delay);
  }
  async function readState() {
    if (!bridge() || busy || readToken) { render(); return; }
    clearTimeout(timer);
    const token = {}, before = epoch;
    readToken = token; render();
    try {
      const [next, nextTunnel] = await Promise.all([
        bridge().invoke("manager_state"),
        bridge().invoke("tunnel_status").catch(() => null),
      ]);
      const parsed = snapshot(next);
      if (before === epoch && readToken === token) {
        s = parsed;
        if (nextTunnel && isObject(nextTunnel)) tState = nextTunnel;
        lastSuccess = Date.now(); readError = "";
      }
    } catch (e) {
      if (before === epoch && readToken === token) readError = errorMessage(e);
    } finally {
      if (readToken === token) { readToken = null; render(); planNextRead(readError ? 4500 : 2500); }
    }
  }
  async function perform(command, args, after, onError) {
    const native = bridge();
    if (!native || busy || (command === "stop_session" ? !allowStop() : !available())) return;
    const before = s;
    clearTimeout(timer); epoch += 1; readToken = null; busy = command; busySince = Date.now(); render();
    let next = null, err = null;
    try { next = snapshot(await native.invoke(command, args)); }
    catch (e) { err = errorMessage(e); }
    finally { busy = ""; }
    if (next) {
      s = next; lastSuccess = Date.now(); readError = "";
      after(before, next); render(); planNextRead();
    } else {
      readError = t("err.rechecking");
      render();
      message(err, "error"); if (onError) onError(err);
      await readState();
    }
  }

  function openEdit(id) {
    if (!available() || s.draftWarning || editing) return;
    const f = s.folders.find((r) => r.id === id); if (!f) return;
    editing = { id, draftVersion: s.draftVersion, lastError: "" };
    setText("edit-path", visible(f.path)); setText("edit-id", "ID: " + visible(f.id));
    $("alias").value = f.alias; $("label").value = f.label; $("access").value = f.mode;
    inline("folder-error"); syncDialogs();
    $("folder-dialog").showModal(); $("alias").focus();
  }
  function editAllowed() { return editing && available() && !s.draftWarning && s.draftVersion === editing.draftVersion && s.folders.some((r) => r.id === editing.id); }
  function closeEdit() { $("folder-dialog").close(); }
  function syncDialogs() {
    if (editing) {
      const stale = s && editing.draftVersion !== s.draftVersion;
      $("save-folder").disabled = !editAllowed(); $("cancel-folder").disabled = !!busy;
      for (const id of ["alias", "label", "access"]) $(id).disabled = !!busy || stale;
      inline("folder-error", stale ? t("err.stale") : editing.lastError || (!isFresh() ? t("err.stale") : ""));
    }
  }
  $("folder-dialog").addEventListener("cancel", (e) => { if (busy) e.preventDefault(); });
  $("folder-dialog").addEventListener("close", () => {
    const id = editing?.id; editing = null; if (id && activeTab === "workspaces") focusRow(id);
  });
  $("cancel-folder").addEventListener("click", closeEdit);
  $("folder-form").addEventListener("input", () => { if (editing) { editing.lastError = ""; syncDialogs(); } });
  $("folder-form").addEventListener("submit", (e) => {
    e.preventDefault(); if (!editAllowed()) return;
    const id = editing.id, alias = $("alias").value.trim(), label = $("label").value.trim(), mode = $("access").value;
    let problem = "";
    if (!/^[a-z][a-z0-9-]{0,31}$/.test(alias) || alias.endsWith("-") || reserved.has(alias)) problem = t("val.alias");
    else if (s.folders.some((f) => f.id !== id && f.alias === alias)) problem = t("val.aliasDup");
    else if ([...label].length > 60 || /[\p{Cc}\p{Cf}]/u.test(label)) problem = t("val.label");
    else if (!["rw", "ro"].includes(mode)) problem = t("val.mode");
    if (problem) { editing.lastError = problem; syncDialogs(); return; }
    void perform("edit_folder", { id, alias, label, mode }, (_, next) => {
      const saved = next.folders.find((r) => r.id === id);
      closeEdit();
      if (saved && saved.alias === alias && saved.label === label && saved.mode === mode)
        message(t("msg.editOk"), "success");
      else message(t("msg.editMismatch"), "error");
    }, (err) => { if (editing) { editing.lastError = err; syncDialogs(); } });
  });
  $("rows").addEventListener("click", (e) => {
    const btn = e.target instanceof Element ? e.target.closest("button[data-action]") : null;
    if (!btn || !available() || s.draftWarning) return;
    const id = btn.dataset.rowId;
    if (btn.dataset.action === "trash") void openTrash(id);
    else if (btn.dataset.action === "edit") openEdit(id);
    else if (btn.dataset.action === "toggle") {
      const nextMode = btn.dataset.nextMode || "rw";
      const nextActive = btn.dataset.nextActive === "true";
      void perform("toggle_folder", { id, mode: nextMode, active: nextActive }, () => {
        const msgKey = !nextActive ? "msg.toggledOff" : (nextMode === "ro" ? "msg.toggledRo" : "msg.toggledRw");
        message(t(msgKey), "success");
      });
    }
    else if (btn.dataset.action === "remove" && s.folders.some((r) => r.id === id)) {
      void perform("remove_folder", { id }, (_, next) => {
        if (next.folders.some((r) => r.id === id)) message(t("msg.removeFail"), "error");
        else message(t("msg.removeOk"), "success");
        requestAnimationFrame(() => focusRow(null));
      });
    }
  });
  $("add-folder").addEventListener("click", () => {
    if (!available() || s.draftWarning || s.folders.length >= 8) return;
    void perform("pick_folders", {}, (prev, next) => {
      const added = next.folders.filter((f) => !prev.folders.some((a) => a.id === f.id));
      if (!added.length) message(t("msg.addNone"));
      else {
        message(t("msg.addOk", { n: added.length }), "success");
        requestAnimationFrame(() => focusRow(added[0].id));
      }
    });
  });
  $("discard").addEventListener("click", () => {
    if (!allowReview("discard")) return;
    void perform("discard_draft", {}, () => { message(t("ev.draft_discarded"), "success"); });
  });
  $("start-server").addEventListener("click", () => {
    if (!allowReview("start")) return;
    void perform("start_session", { revision: s.revision }, (_, next) => {
      if (next.runtime.enabled && (next.runtime.phase === "armed" || next.runtime.phase === "running"))
        message(t("msg.reallowOk"), "success");
      else message(t("msg.reallowFail"), "error");
    });
  });
  $("stop-server").addEventListener("click", () => {
    if (!allowStop()) return;
    void perform("stop_session", {}, (_, next) => {
      if (!next.runtime.enabled && next.runtime.phase === "stopped") message(t("msg.stopOk"), "success");
      else if (!next.runtime.enabled) message(t("msg.stopPartial"), "error");
      else message(t("msg.stopFail"), "error");
    });
  });

  function nav(id) {
    if (!["workspaces", "connection", "activity"].includes(id)) return;
    activeTab = id; setText("current-page", t("nav." + id));
    for (const b of document.querySelectorAll("button[data-tab]")) {
      if (b.dataset.tab === id) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
    }
    for (const section of document.querySelectorAll(".view")) section.hidden = section.id !== id;
    $(id).querySelector("h1").focus({ preventScroll: true }); window.scrollTo(0, 0);
  }
  for (const b of document.querySelectorAll("button[data-tab]")) b.addEventListener("click", () => nav(b.dataset.tab));
  $("to-connection").addEventListener("click", () => nav("connection"));
  $("refresh").addEventListener("click", () => { void readState(); });
  $("copy-config").addEventListener("click", async () => {
    if (!available() || !clientConfig()) return;
    try {
      await navigator.clipboard.writeText($("client-json").textContent);
      message(t("msg.copyJsonOk"), "success");
    } catch {
      const range = document.createRange(); range.selectNodeContents($("client-json"));
      const selection = window.getSelection(); selection?.removeAllRanges(); selection?.addRange(range);
      message(t("msg.copyManual"));
    }
  });
  $("tunnel-mode").addEventListener("change", renderTunnel);
  $("tunnel-start").addEventListener("click", async () => {
    const native = bridge();
    if (!native || tunnelBusy) return;
    const mode = $("tunnel-mode").value;
    const namedToken = mode === "named" ? $("tunnel-token").value.trim() : null;
    const namedHostname = mode === "named" ? ($("tunnel-hostname").value.trim() || null) : null;
    if (mode === "named" && !namedToken) { message(t("msg.needToken"), "error"); return; }
    tunnelBusy = true; renderTunnel();
    try {
      tState = await native.invoke("start_tunnel", { mode, namedToken, namedHostname });
      message(mode === "quick" ? t("msg.tunStartQuick") : t("msg.tunStartNamed"), "success");
    } catch (e) {
      message(errorMessage(e), "error");
    } finally {
      tunnelBusy = false; renderTunnel();
      setTimeout(() => { void readState(); }, 1200);
    }
  });
  $("tunnel-stop").addEventListener("click", async () => {
    const native = bridge();
    if (!native || tunnelBusy) return;
    tunnelBusy = true; renderTunnel();
    try {
      tState = await native.invoke("stop_tunnel", {});
      message(t("msg.tunStopped"), "success");
    } catch (e) {
      message(errorMessage(e), "error");
    } finally {
      tunnelBusy = false; renderTunnel();
    }
  });
  $("copy-tunnel-url").addEventListener("click", async () => {
    if (!tState?.publicUrl) return;
    try { await navigator.clipboard.writeText(tState.publicUrl); message(t("msg.copyUrlOk"), "success"); }
    catch { message(t("msg.copyFail")); }
  });
  $("copy-tunnel-bearer").addEventListener("click", async () => {
    if (!tState?.bearerToken) return;
    try { await navigator.clipboard.writeText("Bearer " + tState.bearerToken); message(t("msg.copyBearerOk"), "success"); }
    catch { message(t("msg.copyFail")); }
  });

  document.querySelectorAll("[data-log-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      logFilter = btn.dataset.logFilter || "all";
      logsKey = null;
      renderLog();
    });
  });

  let trashFolderId = null;
  async function loadTrashList() {
    const native = bridge();
    if (!native || !trashFolderId) return;
    inline("trash-error", "");
    try {
      const items = await native.invoke("list_trash", { id: trashFolderId });
      const frag = document.createDocumentFragment();
      if (!items.length) {
        frag.append(el("li", t("trash.empty"), "empty"));
        $("trash-empty").disabled = true;
      } else {
        $("trash-empty").disabled = false;
        for (const it of items) {
          const li = el("li", null, "trash-row");
          const meta = el("div", null, "trash-meta");
          meta.append(
            el("strong", visible(it.originalHint)),
            el("small", `${it.size} B · ${timeLabel(it.modified)}`),
          );
          const btn = el("button", t("trash.restoreBtn"), "btn small secondary");
          btn.type = "button";
          btn.dataset.trashName = it.name;
          li.append(meta, btn);
          frag.append(li);
        }
      }
      $("trash-list").replaceChildren(frag);
    } catch (e) {
      inline("trash-error", errorMessage(e));
    }
  }
  async function openTrash(id) {
    trashFolderId = id;
    const dlg = $("trash-dialog");
    if (!dlg.open) dlg.showModal();
    await loadTrashList();
  }
  $("trash-close").addEventListener("click", () => { $("trash-dialog").close(); });
  $("trash-list").addEventListener("click", async (e) => {
    const btn = e.target instanceof Element ? e.target.closest("button[data-trash-name]") : null;
    const native = bridge();
    if (!btn || !native || !trashFolderId) return;
    try {
      const restored = await native.invoke("restore_trash", { id: trashFolderId, name: btn.dataset.trashName });
      message(t("trash.restored", { path: restored }), "success");
      await loadTrashList();
    } catch (err) {
      inline("trash-error", errorMessage(err));
    }
  });
  $("trash-empty").addEventListener("click", async () => {
    const native = bridge();
    if (!native || !trashFolderId) return;
    try {
      const count = await native.invoke("empty_trash", { id: trashFolderId });
      message(t("trash.emptied", { n: count }), "success");
      await loadTrashList();
    } catch (err) {
      inline("trash-error", errorMessage(err));
    }
  });

  // 원격 터널 설정(절전 방지·자동 시작·모드·호스트명) 로드 및 저장
  async function loadTunnelPrefs() {
    const native = bridge();
    if (!native) return;
    try {
      const p = await native.invoke("get_tunnel_prefs", {});
      if (p) {
        $("pref-keep-awake").checked = p.keepAwake !== false;
        $("pref-auto-start").checked = !!p.autoStart;
        if (p.mode === "quick" || p.mode === "localhostrun" || p.mode === "named") $("tunnel-mode").value = p.mode;
        if (typeof p.namedHostname === "string") $("tunnel-hostname").value = p.namedHostname;
        renderTunnel();
      }
    } catch {}
  }
  async function saveTunnelPrefs() {
    const native = bridge();
    if (!native) return;
    try {
      await native.invoke("set_tunnel_prefs", {
        prefs: {
          autoStart: $("pref-auto-start").checked,
          keepAwake: $("pref-keep-awake").checked,
          mode: ["quick", "localhostrun", "named"].includes($("tunnel-mode").value) ? $("tunnel-mode").value : "quick",
          namedHostname: $("tunnel-hostname").value.trim(),
        },
      });
    } catch {}
  }
  $("pref-keep-awake").addEventListener("change", () => { void saveTunnelPrefs(); });
  $("pref-auto-start").addEventListener("change", () => { void saveTunnelPrefs(); });
  $("tunnel-hostname").addEventListener("change", () => { void saveTunnelPrefs(); });
  $("tunnel-mode").addEventListener("change", () => { renderTunnel(); void saveTunnelPrefs(); });

  // 언어 선택 드롭다운과 네이티브 백엔드(트레이·에러·다이얼로그·번역 사전)를 동기화합니다.
  async function syncLocaleWithBackend(pref) {
    const native = bridge();
    if (!native) return;
    try {
      const info = await native.invoke("set_locale", { locale: pref });
      if (info) I18n.applyBackendStatus(info);
    } catch {}
  }
  $("lang-select").value = I18n.getPref();
  $("lang-select").addEventListener("change", async () => {
    const nextPref = I18n.setPref($("lang-select").value);
    await syncLocaleWithBackend(nextPref);
    rowsKey = null; mountsKey = null; logsKey = null;
    render();
    void readState();
  });

  document.addEventListener("visibilitychange", () => {
    clearTimeout(timer);
    if (!document.hidden && !busy) { render(); void readState(); }
  });
  window.addEventListener("focus", () => { if (!document.hidden && !busy && Date.now() - lastSuccess > 1000) void readState(); });
  setInterval(() => { if (!document.hidden && ((lastSuccess && !isFresh()) || busy)) render(); }, 2000);

  void syncLocaleWithBackend(I18n.getPref()).then(() => {
    rowsKey = null; mountsKey = null; logsKey = null;
    render();
    if (bridge()) { void loadTunnelPrefs(); void readState(); }
  });
})();
