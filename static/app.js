"use strict";

/* ---------------------------------------------------------------- helpers */

// Text always goes in as text nodes, never as HTML.
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k in el && k !== "list" && k !== "form") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(Infinity).filter((k) => k !== null && k !== undefined && k !== false && k !== ""));
  return el;
}
function svg(tag, attrs, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.append(...kids.flat());
  return el;
}
const ICONS = {
  key: "M8 11a4 4 0 1 1 0 8 4 4 0 0 1 0-8zM10.8 12.2 20 3M16.5 6.5l3 3",
  shield: "M12 3l7 3v5c0 4.6-2.9 8.2-7 10-4.1-1.8-7-5.4-7-10V6z",
  token: "M4 7h16v3.5a1.5 1.5 0 0 0 0 3V17H4v-3.5a1.5 1.5 0 0 0 0-3zM14 7.5v9",
  server: "M4 5h16v6H4zM4 13h16v6H4zM7.5 8h.01M7.5 16h.01",
  all: "M12 4l8 4-8 4-8-4zM4 12l8 4 8-4M4 16l8 4 8-4",
  search: "M10.5 4a6.5 6.5 0 1 1 0 13 6.5 6.5 0 0 1 0-13zM15.5 15.5 20 20",
  copy: "M9 9h11v11H9zM5.500 15H4V4h11v1.500", check: "M5 12.500l4.500 4.500L19 7.500", plus: "M12 5v14M5 12h14", close: "M6 6l12 12M18 6 6 18",
  eye: "M2.500 12S6 5.500 12 5.500 21.500 12 21.500 12 18 18.500 12 18.500 2.500 12 2.500 12zM12 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6z",
  down: "M12 4v11M7.500 11 12 15.500 16.500 11M5 20h14", up: "M12 16V5M7.500 9 12 4.500 16.500 9M5 20h14",
  edit: "M4 20l1-4.500L16 4.500l3.500 3.500L8.500 19z", trash: "M5 7h14M10 7V4.500h4V7M7 7l1 13h8l1-13",
  refresh: "M19.500 9A8 8 0 1 0 20 13M20 4v5h-5", out: "M14 4h5v16h-5M10 8l-4 4 4 4M6 12h9", next: "M9 6l6 6-6 6",
  file: "M6 3h8l4 4v14H6zM14 3v4h4", log: "M12 3.500a8.500 8.500 0 1 1 0 17 8.500 8.500 0 0 1 0-17zM12 7.500V12l3 2", alert: "M12 4 2.500 20h19zM12 10v4M12 17h.01",
  dial: "M12 2.500a9.500 9.500 0 1 1 0 19 9.500 9.500 0 0 1 0-19zM12 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6zM12 5.500V9M12 15v3.500M5.500 12H9M15 12h3.500",
};
const icon = (name) => svg("svg", { class: "i", viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: ICONS[name] }));
const iconButton = (name, label, onclick, props) => h("button", { type: "button", class: "icon", title: label, "aria-label": label, onclick, ...props }, icon(name));

const $ = (sel, el = document) => el.querySelector(sel);
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const last = (path) => path.split("/").pop();
const when = (t) => new Date(t).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
function relative(t) {
  const s = (new Date(t) - Date.now()) / 1000, a = Math.abs(s);
  const [n, unit] = a < 60 ? [0, "minute"] : a < 5400 ? [s / 60, "minute"] : a < 129600 ? [s / 3600, "hour"] : a < 5184000 ? [s / 86400, "day"] : [s / 2629800, "month"];
  return a < 60 ? (s < 0 ? "just now" : "in under a minute") : new Intl.RelativeTimeFormat("en").format(Math.round(n), unit);
}
// Lets a long location wrap after a slash instead of in the middle of a name.
const wrapPath = (path) => path.split(/(?<=\/)/).flatMap((part) => [part, h("wbr")]);

const ALL = "*";
const state = {
  session: sessionStorage.getItem("session") || "", status: null, me: null, data: null, tokens: null, activity: null, show: "all", rows: 200,
  tab: "secrets", server: null, open: null, filter: "", policy: null, draft: null, hideRoot: false,
  shell: localStorage.getItem("shell") || (navigator.platform.startsWith("Win") ? "powershell" : "bash"),
};

// The page is read fresh from disk, but the program behind it keeps running until it's started again.
const oldCopy = () => `The app was updated, but an older copy is still running. Run ${(state.status && state.status.starter) || "start.cmd or start.sh"} again and use the page it opens.`;

let pending = 0;
function busy(step) {
  pending += step;
  setTimeout(() => { $("#busy").hidden = pending === 0; }, pending ? 180 : 0);
}

async function api(path, body) {
  let res;
  const opts = { headers: { "X-Session": state.session } };
  if (body !== undefined) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  busy(1);
  try {
    res = await fetch(path, opts);
  } catch {
    throw new Error("The app's server isn't answering. Is its window still open?");
  } finally {
    busy(-1);
  }
  lastCall = Date.now();
  const out = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && state.session) lock("You were signed out.");
    if (res.status === 404 && out.error === "Not found") throw new Error(oldCopy());
    throw Object.assign(new Error(out.error || "The request failed."), { status: res.status });
  }
  return out;
}

function toast(text, error) {
  const el = h("div", { class: "toast" + (error ? " error" : "") }, icon(error ? "alert" : "check"), text);
  const box = $("#toasts");
  box.append(el);
  while (box.children.length > 3) box.firstChild.remove();
  if (box.matches(":popover-open")) box.hidePopover();
  box.showPopover(); // shown last, so it sits above any open dialog
  setTimeout(() => el.remove(), error ? 9000 : 3000);
}
const fail = (e) => toast(e.message, true);

async function copy(text, what) {
  try {
    await navigator.clipboard.writeText(text);
    if (what) toast(`${what} copied`);
    return true;
  } catch {
    toast("The browser blocked copying. Select the text and copy it by hand.", true);
    return false;
  }
}

/* A small copy button that turns into a tick. */
function copyButton(text, label) {
  const b = iconButton("copy", `Copy ${label}`, async () => {
    if (!(await copy(text))) return;
    b.replaceChildren(icon("check"));
    b.classList.add("done");
    b.title = "Copied";
    setTimeout(() => { b.replaceChildren(icon("copy")); b.classList.remove("done"); b.title = `Copy ${label}`; }, 1400);
  });
  return b;
}

function download(name, value, binary) {
  const bytes = binary ? Uint8Array.from(atob(value.replace(/\s/g, "")), (c) => c.charCodeAt(0)) : value;
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function fileBase64(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(r.result.slice(r.result.indexOf(",") + 1));
    r.onerror = () => reject(new Error("That file couldn't be read."));
    r.readAsDataURL(file);
  });
}

/* A dialog with one form. `submit` runs on the main button; an error stays in the dialog. */
function dialog({ title, body, action, submit, danger, wide, cancel = "Cancel", onclose, sticky }) {
  const error = h("p", { class: "bad", role: "alert", hidden: true });
  const main = action && h("button", { class: "primary" + (danger ? " danger" : ""), type: "submit" }, action);
  const form = h("form", { method: "dialog", autocomplete: "off" },
    h("header", {}, h("h2", {}, title), !sticky && iconButton("close", "Close", () => dlg.close())),
    h("div", { class: "content" }, body),
    h("footer", {}, error, cancel && h("button", { type: "button", onclick: () => dlg.close() }, cancel), main));
  const dlg = h("dialog", { class: wide === true ? "wide" : wide || "" }, form);
  form.addEventListener("change", () => { error.hidden = true; });
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!submit) return dlg.close();
    main.disabled = true;
    error.hidden = true;
    try {
      if ((await submit()) !== false) dlg.close();
    } catch (err) {
      error.textContent = err.message;
      error.hidden = false;
    }
    main.disabled = false;
  });
  if (sticky) dlg.addEventListener("cancel", (e) => e.preventDefault());
  dlg.addEventListener("close", () => { dlg.remove(); if (onclose) onclose(); });
  document.body.append(dlg);
  dlg.showModal();
  return dlg;
}

const field = (label, control, hint) => h("label", { class: "field" }, h("span", { class: "label" }, label), control, hint && h("span", { class: "soft small" }, hint));
const NAME = { pattern: "[A-Za-z0-9_][A-Za-z0-9._\\-]*", title: "Letters, digits, . _ -", spellcheck: false };

let segments = 0;
function segmented(options, value, onchange, label, loose, name = "seg" + ++segments) {
  return h("div", { class: "seg" + (loose ? " loose" : ""), role: "radiogroup", "aria-label": label }, options.map(([v, text]) =>
    h("label", { class: v }, h("input", { type: "radio", name, value: v, checked: v === value, onchange: () => onchange(v) }), text)));
}

const shellSwitch = (onchange) => segmented([["powershell", "PowerShell"], ["bash", "bash"]],
  state.shell, (v) => { state.shell = v; localStorage.setItem("shell", v); onchange(); }, "Command style");

/* ----------------------------------------------------- session and loading */

let lastCall = 0, lastActive = Date.now();
for (const ev of ["pointerdown", "keydown", "wheel"]) addEventListener(ev, () => { lastActive = Date.now(); }, { passive: true });
setInterval(() => {
  if (!state.session || !state.status) return;
  if (Date.now() - lastActive > state.status.idle * 1000) {
    api("/api/logout", {}).catch(() => {});
    lock("You were signed out after 15 idle minutes.");
  } else if (lastActive > lastCall && Date.now() - lastCall > 60000) {
    api("/api/touch", {}).catch(() => {});
  }
}, 5000);

function lock(message) {
  sessionStorage.removeItem("session");
  history.replaceState(null, "");
  Object.assign(state, { session: "", me: null, data: null, tokens: null, draft: null, policy: null, server: null, open: null, filter: "", tab: "secrets", hideRoot: false });
  document.querySelectorAll("dialog").forEach((d) => d.remove());
  signIn(message);
}

async function getStatus() {
  const s = await api("/api/status").catch((e) => ({ ok: false, state: "down", problem: e.message, idle: 900, addr: "", port: 8200, outdated: false }));
  state.status = { ...state.status, ...s };
}

async function start() {
  await getStatus();
  if (!state.session) return signIn();
  try {
    state.me = await api("/api/me");
    if (history.state && history.state.tab) Object.assign(state, history.state);
    await reload();
  } catch (e) {
    if (state.session) lock(e.message);
  }
}

/* Commands that point the vault program at this Vault. Unsealing is only ever done there, never on this page. */
const terminal = (addr, ...lines) => [state.shell === "bash" ? `export VAULT_ADDR='${addr}'` : `$env:VAULT_ADDR = "${addr}"`, ...lines].join("\n");

function signIn(message) {
  const token = h("input", { type: "password", autocomplete: "off", required: true, spellcheck: false, placeholder: "hvs.…" });
  const error = h("p", { class: "bad", role: "alert" }, message || "");
  const button = h("button", { class: "primary" }, "Sign in");
  const saved = "vault port for " + state.status.addr; // only the number is kept in the browser
  const port = h("input", { type: "number", class: "mono", min: 1, max: 65535, step: 1, required: true, value: localStorage.getItem(saved) || state.status.port, oninput: () => { clearTimeout(timer); timer = setTimeout(check, 350); } });
  const where = h("div", { class: "stack", role: "status" }), ready = h("div", { class: "stack" }, field("Vault token", token, "Kept in memory only, and dropped after 15 idle minutes."), error, button);
  let timer = 0, turn = 0, shown = "";
  const draw = (s) => {
    const key = [s.state, s.problem, s.entered, s.vault, s.version, s.outdated, state.shell].join("|");
    if (key === shown) return; // leave the page alone while nothing changes
    shown = key;
    const steps = { sealed: ["vault operator unseal"], new: ["vault operator init"] }[s.state];
    const code = steps && terminal(s.vault, ...steps);
    where.replaceChildren(...[
      s.outdated !== false && s.problem !== oldCopy() && h("p", { class: "bad" }, oldCopy()),
      s.ok ? h("p", { class: "soft live" }, `Vault ${s.version} is unsealed and ready`) : h("p", { class: "bad" }, s.problem),
      s.state === "down" && h("p", { class: "soft small" }, "Check the port, or start Vault. The README shows how."),
      steps && h("div", { class: "stack" }, h("p", {}, s.state === "new" ? "Set it up in a terminal. This prints your unseal keys and root token once, so have a safe place ready."
        : `Unseal it in a terminal. Run the last line ${s.needed > 1 ? `${s.needed} times, with a different key each time` : "and type your key"}. It hides what you type.`),
      h("div", {}, shellSwitch(() => draw(s))), h("div", { class: "line term" }, h("code", {}, code), copyButton(code, "the commands")),
      s.entered > 0 && h("p", { class: "soft" }, `${s.entered} of ${s.needed} keys entered.`),
      h("p", { class: "soft small" }, "This page never asks for an unseal key. Don't type one into a web page or give one to an AI agent."))].filter(Boolean));
    ready.hidden = !s.ok;
    if (s.ok && document.activeElement !== port) token.focus();
  };
  const check = async () => {
    clearTimeout(timer);
    const mine = ++turn;
    if (!port.isConnected) return; // signed in, or the page was drawn again
    if (port.checkValidity()) {
      const s = await api("/api/check", { port: Number(port.value) }).then((x) => ({ ...state.status, ...x }), (e) => ({ ...state.status, ok: false, state: "", problem: e.message }));
      if (mine !== turn) return;
      state.status = s;
      draw(s);
    } else draw({ ...state.status, ok: false, state: "", problem: "Type a port from 1 to 65535." });
    if (!state.status.ok) timer = setTimeout(check, 3000); // notice by itself when Vault is started or unsealed
  };
  const ring = (n, from, to) => Array.from({ length: n }, (_, i) => {
    const a = (i / n) * 2 * Math.PI, p = (r) => `${(100 + r * Math.sin(a)).toFixed(2)} ${(100 - r * Math.cos(a)).toFixed(2)}`;
    return `M${p(i % 5 ? from + 3 : from)}L${p(to)}`;
  }).join("");
  const circle = (r, c) => svg("circle", { cx: 100, cy: 100, r, class: c });
  $("#app").replaceChildren(h("div", { class: "signin" },
    h("div", { class: "door", "aria-hidden": "true" }, svg("svg", { viewBox: "0 0 200 200" },
      circle(98, "d1"), circle(98, "edge"), circle(84, "d2"), svg("path", { d: ring(60, 70, 79), class: "ticks" }), circle(64, "d3"), circle(64, "edge"), circle(50, "d1"),
      svg("path", { d: ring(5, 0, 41).replace(/M\S+ \S+L/g, "M100 100L"), class: "spokes" }), circle(15, "d4"), circle(8, "d5"))),
    h("form", {
      onsubmit: async (e) => {
        e.preventDefault();
        button.disabled = true;
        error.textContent = "";
        try {
          const out = await api("/api/login", { token: token.value, port: Number(port.value) });
          token.value = "";
          localStorage.setItem(saved, port.value);
          Object.assign(state, { session: out.session, me: out.me });
          sessionStorage.setItem("session", out.session);
          await reload();
        } catch (err) {
          error.textContent = err.message;
          button.disabled = false;
          check();
        }
      },
    }, h("div", { class: "stack" }, h("h1", {}, "Vault Manager"), h("p", { class: "soft" }, "An AI guardrail for your keys and passwords. Give an AI agent only the secrets it needs, for as long as it needs them.")),
    field("Vault port", port, `On ${state.status.host || "this computer"}. Vault normally uses 8200.`), where, ready)));
  ready.hidden = true;
  check();
}

async function reload() {
  state.data = await api("/api/data");
  const { servers, policies } = state.data;
  if (!servers.length) state.server = null;
  else if (state.server !== ALL && !servers.some((s) => s.mount === state.server)) state.server = ALL;
  if (state.open && !findSecret(state.open)) state.open = null;
  if (state.policy && !policies.some((p) => p.name === state.policy)) state.policy = null;
  if (!state.policy) state.policy = (policies.find((p) => !p.builtin && !p.made) || policies.find((p) => !p.builtin) || {}).name || null;
  state.tokens = null;
  await loadTab();
  render();
}

/* What a page needs besides /api/data. */
async function loadTab() {
  if (state.tab === "activity") await loadActivity();
  else if (state.tab !== "secrets") await loadTokens();
}

async function loadTokens() {
  try {
    state.tokens = await api("/api/tokens");
  } catch (e) {
    state.tokens = { tokens: [], problem: e.message };
  }
}

/* Run a change, then show Vault's real state again. */
async function change(path, body, done) {
  const out = await api(path, body);
  if (out.warning) toast(out.warning, true);
  else if (done) toast(done);
  await reload();
  return out;
}

/* ------------------------------------------------------- moving around */

const place = () => ({ tab: state.tab, server: state.server, policy: state.policy, open: state.open });

function go(patch) {
  leaveDraft(async () => {
    Object.assign(state, { filter: "", open: null, show: "all", rows: 200 }, patch);
    history.pushState(place(), "");
    if (state.tab !== "policies" || !state.tokens) await loadTab();
    render();
  });
}
addEventListener("popstate", (e) => {
  if (!state.data || !e.state) return;
  const to = e.state;
  if (state.draft && draftChanges().length) history.pushState(place(), "");
  leaveDraft(async () => {
    Object.assign(state, { filter: "", show: "all", rows: 200 }, to);
    await loadTab();
    render();
  });
});
addEventListener("keydown", (e) => {
  if (!state.data || $("dialog")) return;
  const typing = e.target.closest("input, textarea, select");
  if ((e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !typing)) {
    e.preventDefault();
    finder();
  } else if (e.key === "Escape" && state.open) openSecret(null);
});

function leaveDraft(next) {
  if (!state.draft || !draftChanges().length) { state.draft = null; return next(); }
  dialog({ title: "Discard your policy changes?", body: h("p", {}, "The changes you made to this policy haven't been saved."),
    action: "Discard changes", danger: true, cancel: "Keep editing", submit: () => { state.draft = null; next(); } });
}

/* Search every server, secret and policy from one box. */
function finder() {
  const items = [
    ...state.data.servers.flatMap((s) => s.secrets.filter((x) => !x.deleted).map((x) => ({
      icon: "key", title: last(x.path), sub: x.location + (x.note ? ` · ${x.note}` : ""), text: [x.location, x.note, ...x.fields.map((f) => f.name)],
      run: () => go({ tab: "secrets", server: s.mount, open: x.location }) }))),
    ...state.data.servers.map((s) => ({ icon: "server", title: s.name, sub: s.description || s.mount, text: [s.mount, s.description], run: () => go({ tab: "secrets", server: s.mount }) })),
    ...state.data.policies.map((p) => ({ icon: "shield", title: p.name, sub: "Policy", text: [p.name, "policy"], run: () => go({ tab: "policies", policy: p.name }) })),
  ].map((x) => ({ ...x, text: x.text.join(" ").toLowerCase() }));
  let hits = [], at = 0;
  const list = h("div", { class: "hits" });
  const mark = () => [...list.children].forEach((b, i) => { b.classList.toggle("at", i === at); if (i === at) b.scrollIntoView({ block: "nearest" }); });
  const pick = (x) => { dlg.close(); x.run(); };
  const fill = () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    hits = items.filter((x) => words.every((w) => x.text.includes(w))).slice(0, 60);
    at = 0;
    list.replaceChildren(...(hits.length ? hits.map((x, i) => h("button", { type: "button", tabIndex: -1, onclick: () => pick(x), onpointermove: () => { if (at !== i) { at = i; mark(); } } },
      icon(x.icon), h("span", { class: "grow" }, h("span", { class: "name cut" }, x.title), h("span", { class: "soft small cut" }, x.sub)))) : [h("p", { class: "empty" }, "Nothing found.")]));
    if (hits.length) mark();
  };
  const input = h("input", { placeholder: "Find a secret, server or policy", "aria-label": "Find a secret, server or policy", spellcheck: false, oninput: fill, onkeydown: (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); at = (at + (e.key === "ArrowDown" ? 1 : -1) + hits.length) % (hits.length || 1); mark(); }
    else if (e.key === "Enter" && hits[at]) { e.preventDefault(); pick(hits[at]); }
  } });
  const dlg = h("dialog", { class: "finder", onclose: () => dlg.remove(), onclick: (e) => { if (e.target === dlg) dlg.close(); } },
    h("div", { class: "grow" }, h("div", { class: "search" }, icon("search"), input), list));
  document.body.append(dlg);
  dlg.showModal();
  fill();
  input.focus();
}

/* ------------------------------------------------------------------ frame */

function render() {
  if (!state.data) return;
  const tabs = { secrets: ["key", "Secrets"], policies: ["shield", "Policies"], tokens: ["token", "Tokens"], activity: ["log", "Activity"] };
  const { list, main, detail } = { secrets: secretsView, policies: policiesView, tokens: tokensView, activity: activityView }[state.tab]();
  const showing = [state.tab, state.server, state.policy, state.draft && state.draft.isNew].join("|");
  const keep = showing === state.showing; // keep the scroll position only on the same page
  const scroll = keep && $("main") ? $("main").scrollTop : 0, focus = document.activeElement && document.activeElement.dataset.key;
  state.showing = showing;
  history.replaceState(place(), "");
  $("#app").replaceChildren(h("div", { class: "app" + (detail ? " open" : "") },
    h("div", { class: "rail" },
      h("div", { class: "brand" }, icon("dial"), "Vault Manager"),
      h("button", { class: "find", onclick: finder, title: "Find anything (Ctrl+K or /)" }, icon("search"), h("span", { class: "grow" }, "Find"), h("kbd", {}, "Ctrl K")),
      h("nav", { "aria-label": "Sections" }, Object.entries(tabs).map(([t, [i, name]]) =>
        h("button", { "data-key": "tab:" + t, "aria-current": t === state.tab && "page", onclick: () => go({ tab: t }) }, icon(i), name))),
      h("div", { class: "list" }, list),
      h("footer", {}, h("span", { class: "grow cut live", title: `Vault at ${state.data.addr}, signed in as ${state.me.name}` }, state.data.addr.replace(/^https?:\/\//, "")),
        iconButton("refresh", "Reload from Vault", () => leaveDraft(() => reload().catch((e) => { fail(e); render(); }))),
        iconButton("out", "Sign out", () => { api("/api/logout", {}).catch(() => {}); lock("You're signed out."); }))),
    h("main", {}, notices(), main), detail));
  $("main").scrollTop = scroll;
  if (state.open && $(".secret.on")) $(".secret.on").scrollIntoView({ block: "nearest" });
  if (focus) { const el = [...document.querySelectorAll("[data-key]")].find((x) => x.dataset.key === focus); if (el) el.focus({ preventScroll: true }); }
}

function notices() {
  const out = [state.status.outdated !== false && oldCopy(), ...state.data.problems].filter(Boolean)
    .map((p) => h("div", { class: "notice error" }, icon("alert"), h("span", { class: "grow" }, p)));
  const { name, text } = state.data.admin;
  if (state.me.root && !state.hideRoot && !state.data.policies.some((p) => p.name === name)) {
    out.push(h("div", { class: "notice" }, icon("shield"),
      h("span", { class: "grow" }, "You're signed in with a root token. A limited admin token is safer for daily use."),
      h("button", { class: "slim", onclick: () => reviewPolicy(name, null, text, () => createToken([name], [], "program")) }, "Set up limited admin"),
      iconButton("close", "Hide this for now", () => { state.hideRoot = true; render(); })));
  }
  return out;
}

const filterBox = (placeholder, apply) => h("div", { class: "search" }, icon("search"), h("input", {
  type: "search", placeholder, "aria-label": placeholder, value: state.filter, "data-key": "filter",
  oninput: (e) => { state.filter = e.target.value; apply(); },
}));
const hit = (...texts) => texts.join("\n").toLowerCase().includes(state.filter.trim().toLowerCase());
const empty = (name, text, button) => h("div", { class: "empty" }, icon(name), h("p", {}, text), button);
const live = (server) => server.secrets.filter((s) => !s.deleted);

/* ---------------------------------------------------------------- secrets */

function findSecret(location) {
  for (const server of state.data.servers) for (const secret of live(server)) if (secret.location === location) return { server, secret };
  return null;
}
function openSecret(location) {
  state.open = location;
  render();
}

function grouped(servers) {
  const groups = new Map();
  for (const s of servers) groups.set(s.group, [...(groups.get(s.group) || []), s]);
  return [...groups].sort(([a], [b]) => (a === "") - (b === "") || a.localeCompare(b));
}

function secretsView() {
  const { servers } = state.data;
  const all = state.server === ALL, server = servers.find((s) => s.mount === state.server);
  const item = (mount, name, count, i, title) => h("button", { class: "item", title, "data-key": "srv:" + mount, "aria-current": mount === state.server && "true", onclick: () => go({ server: mount }) },
    icon(i), h("span", { class: "grow cut" }, name), h("span", { class: "n" }, count));
  const list = [
    servers.length > 0 && item(ALL, "All servers", servers.reduce((n, s) => n + live(s).length, 0), "all"),
    grouped(servers).map(([group, members]) => [h("h3", {}, group || "Other"), members.map((s) => item(s.mount, s.name, live(s).length, "server", s.description || s.mount))]),
    h("button", { class: "add", onclick: addServer }, icon("plus"), "Add server"),
  ];
  if (!servers.length) {
    return { list, main: empty("server", "No servers yet. Add one for each PC, database or host you keep secrets for.",
      h("button", { class: "primary", onclick: addServer }, icon("plus"), "Add server")) };
  }
  const shown = all ? servers : [server];
  const holder = h("div", {});
  const fill = () => holder.replaceChildren(...secretsTable(shown, all));
  fill();
  const canAdd = shown.some((s) => s.supported);
  const main = [
    h("div", { class: "head" }, h("div", { class: "grow" }, h("h1", {}, all ? "All servers" : server.name),
      h("p", { class: "soft" }, all ? `${plural(servers.reduce((n, s) => n + live(s).length, 0), "secret")} on ${plural(servers.length, "server")}`
        : [h("code", {}, server.mount), server.description && ` · ${server.description}`])),
    canAdd && h("button", { class: "primary", onclick: () => addSecret(all ? null : server) }, icon("plus"), "Add secret")),
    !all && server.problem && h("div", { class: "notice" }, icon("alert"), h("span", { class: "grow" }, server.problem)),
    h("div", { class: "tools" }, filterBox("Filter by name, location, field or note", fill), shellSwitch(() => render())),
    holder, deletedList(shown)];
  const found = state.open && findSecret(state.open);
  return { list, main, detail: found && detailPanel(found.server, found.secret) };
}

function secretsTable(servers, all) {
  const parts = servers.map((s) => [s, live(s).filter((x) => hit(x.location, x.note, ...x.fields.map((f) => f.name)))]).filter(([s, l]) => l.length || (all && !state.filter));
  if (!parts.some(([, l]) => l.length)) {
    const one = !all && servers[0];
    if (state.filter) return [empty("search", "Nothing matches that filter.")];
    if (one && one.problem) return [empty("alert", "The secrets here can't be listed.")];
    if (one) return [empty("key", `Nothing is stored for ${one.name} yet.`, one.supported && h("button", { class: "primary", onclick: () => addSecret(one) }, icon("plus"), "Add the first secret"))];
  }
  const cols = [["Value", "name"], ["Location", "loc"], ["Field", "field"], ["Put-Command", "put"], ["Get-Command", "get"], ["Policies", "pol"]];
  return [h("table", { class: "fixed" }, h("thead", {}, h("tr", {}, cols.map(([t, c]) => h("th", { scope: "col", class: `c-${c} x-${c}` }, t.split("-")[0], t.includes("-") && h("span", { class: "long" }, "-Command"))))),
    parts.map(([server, secrets]) => [
      all && h("tbody", { class: "group" }, h("tr", {}, h("th", { colSpan: 6, scope: "rowgroup" }, h("div", { class: "row" },
        h("button", { class: "text", onclick: () => go({ server: server.mount }) }, server.name),
        h("span", { class: "soft small grow cut" }, server.description || server.mount),
        server.supported && iconButton("plus", `Add a secret to ${server.name}`, () => addSecret(server)))))),
      all && !secrets.length && h("tbody", {}, h("tr", {}, h("td", { colSpan: 6, class: "soft" }, server.problem || "Nothing stored yet."))),
      secrets.map((s) => secretRows(server, s))])) ];
}

function secretRows(server, s) {
  const span = { rowSpan: Math.max(1, s.fields.length) };
  const used = policiesFor(s.location);
  return h("tbody", { class: "secret" + (state.open === s.location ? " on" : ""),
    onclick: (e) => { if (!e.target.closest("button") && !String(getSelection())) openSecret(state.open === s.location ? null : s.location); } },
  (s.fields.length ? s.fields : [null]).map((f, i) => h("tr", {},
    i === 0 && [
      h("td", span, h("button", { class: "text name", "data-key": "sec:" + s.location, title: "Show details", onclick: () => openSecret(s.location) }, h("span", { class: "cut" }, last(s.path))),
        s.note && h("div", { class: "soft small cut", title: s.note }, s.note)),
      h("td", { ...span, class: "x-loc" }, h("code", { class: "break" }, wrapPath(s.location)))],
    f ? [h("td", {}, h("div", { class: "row" }, h("code", { class: "cut", title: f.name }, f.name), f.binary && h("span", { class: "tag", title: "A binary file, stored as base64" }, "file"))),
      h("td", {}, command("Put", f, () => putDialog(server, s, f))),
      h("td", {}, command("Get", f, () => getDialog(server, s, f)))]
      : h("td", { colSpan: 3, class: "soft" }, s.problem || "This secret has no fields."),
    i === 0 && h("td", { ...span, class: "x-pol" }, used.length ? h("div", { class: "tags", title: used.map((p) => p.name).join("\n") }, accessTag(used[0], s.location),
      used.length > 1 && h("button", { class: "tag", onclick: () => openSecret(s.location) }, `+${used.length - 1}`)) : h("span", { class: "soft small" }, "None")))));
}

function command(label, f, run) {
  const text = f.commands[state.shell][label.toLowerCase()];
  return h("div", { class: "cmd" }, h("button", { class: "slim", onclick: run }, label), h("code", { class: "cut", title: text }, text), copyButton(text, `the ${label.toLowerCase()} command`));
}

const canWrite = (caps) => ["create", "update", "patch"].some((c) => caps.includes(c));
const accessText = (caps) => caps.includes("read") ? (canWrite(caps) ? "read + write" : "read") : canWrite(caps) ? "write only" : caps.join(", ");
const policiesFor = (location) => state.data.policies.filter((p) => p.covers[location] && p.name !== state.data.admin.name);
const accessTag = (p, location) => h("button", { class: "tag" + (canWrite(p.covers[location]) ? " write" : ""), title: `${p.name}: ${accessText(p.covers[location])}. Open this policy.`,
  onclick: () => go({ tab: "policies", policy: p.name }) }, h("span", { class: "cut" }, p.name));

function detailPanel(server, s) {
  const used = policiesFor(s.location);
  const line = (text, label) => h("div", { class: "line" }, h("code", {}, text), copyButton(text, label));
  return h("aside", { class: "detail", "aria-label": `Details of ${last(s.path)}` },
    h("div", { class: "stack" },
      h("div", { class: "line" }, h("h1", { class: "grow" }, last(s.path)), iconButton("close", "Close details", () => openSecret(null))),
      line(s.location, "the location"), s.note && h("p", {}, s.note),
      s.updated && h("p", { class: "soft small", title: when(s.updated) }, `Version ${s.version} · changed ${relative(s.updated)}`),
      h("div", {}, h("button", { class: "text link", onclick: () => go({ tab: "activity", filter: s.location }) }, "See who used it")),
      h("div", { class: "row wrap" }, h("button", { class: "slim", onclick: () => editDialog(server, s) }, icon("edit"), "Edit details"),
        s.version > 0 && h("button", { class: "slim", onclick: () => addField(server, s) }, icon("plus"), "Add field"),
        h("button", { class: "slim danger", onclick: () => deleteDialog(server, s) }, icon("trash"), "Delete"))),
    s.fields.map((f) => h("section", { class: "fieldcard" },
      h("div", { class: "row" }, h("h2", { class: "grow break" }, f.name), f.binary && h("span", { class: "tag" }, "file"),
        iconButton("edit", `Rename the field ${f.name}`, () => renameField(server, s, f))),
      h("div", { class: "row wrap" }, h("button", { class: "slim primary", onclick: () => copyValue(server, s, f) }, icon("copy"), "Copy value"),
        h("button", { class: "slim", onclick: () => getDialog(server, s, f) }, icon("eye"), "Get"),
        h("button", { class: "slim", onclick: () => putDialog(server, s, f) }, icon("up"), "Put")),
      f.source && h("p", { class: "soft small break" }, "Source file: ", h("code", {}, f.source)),
      line(f.commands[state.shell].put, "the put command"), line(f.commands[state.shell].get, "the get command"))),
    s.problem && h("div", { class: "notice error" }, s.problem),
    h("section", { class: "stack" }, h("div", { class: "row" }, h("h2", { class: "grow" }, "Who can use it"),
      h("button", { class: "slim", title: "Create a token that opens only this secret, for an AI agent or an app", onclick: () => createToken([], [s.location]) }, icon("token"), "Create token")),
      used.length ? h("div", { class: "stack" }, used.map((p) => h("div", { class: "row" }, h("button", { class: "text grow cut", onclick: () => go({ tab: "policies", policy: p.name }) }, p.name),
        h("span", { class: "tag" + (canWrite(p.covers[s.location]) ? " write" : "") }, accessText(p.covers[s.location]))))) : h("p", { class: "soft" }, "No policy gives access to this secret.")));
}

function deletedList(servers) {
  const gone = servers.flatMap((server) => server.secrets.filter((s) => s.deleted).map((s) => [server, s]));
  if (!gone.length) return "";
  return h("details", { class: "deleted" }, h("summary", {}, plural(gone.length, "deleted secret")), h("table", {}, h("tbody", {}, gone.map(([server, s]) => h("tr", {}, h("td", {}, h("code", { class: "break" }, s.location)),
    h("td", { class: "fit" }, s.destroyed ? h("span", { class: "soft" }, "Destroyed, can't be restored")
      : h("button", { class: "slim", onclick: () => change("/api/secret/undelete", { mount: server.mount, path: s.path, version: s.version }, "Restored").catch(fail) }, "Restore")))))));
}

function addServer() {
  const groups = [...new Set(state.data.servers.map((s) => s.group).filter(Boolean).concat("local", "cloud"))];
  const group = h("input", { value: groups[0], spellcheck: false, oninput: () => draw() });
  group.setAttribute("list", "groups");
  const name = h("input", { ...NAME, required: true, placeholder: "my-app", oninput: () => draw() });
  const description = h("input", { placeholder: "What it is, such as Database or Web hosting" });
  const path = h("code", {});
  const draw = () => { path.textContent = `${group.value.trim() ? group.value.trim() + "/" : ""}${name.value.trim() || "…"}/`; };
  draw();
  dialog({
    title: "Add server", action: "Add server",
    body: [h("datalist", { id: "groups" }, groups.map((g) => h("option", { value: g }))),
      field("Name", name), field("Group", group, "Such as local for your own machines and cloud for hosted services. It can be empty."),
      field("Description (optional)", description),
      h("p", { class: "soft" }, "Its secrets will be stored in Vault under ", path)],
    submit: async () => {
      const out = await api("/api/server/add", { group: group.value.trim(), name: name.value.trim(), description: description.value });
      Object.assign(state, { server: out.mount, tab: "secrets", open: null, filter: "" });
      history.pushState(place(), "");
      toast("Server added");
      await reload();
    },
  });
  name.focus();
}

/* A value typed in or read from a file. */
function valueInput(getName, source = "", fileFirst = false) {
  let picked = null, mode = fileFirst ? "file" : "type";
  const text = h("textarea", { class: "mono masked", spellcheck: false, autocomplete: "off", rows: 4, "aria-label": "Value", placeholder: "Type or paste the value" });
  const eye = iconButton("eye", "Show or hide what you type", () => text.classList.toggle("masked"));
  const src = h("input", { class: "mono", value: source, placeholder: "$HOME/.ssh/id_ed25519", spellcheck: false });
  const label = h("span", {}, h("strong", {}, "Choose a file"), " or drop it here");
  const setFile = (f) => {
    if (!f) return;
    picked = f;
    label.replaceChildren(h("strong", {}, f.name), ` · ${f.size < 1024 ? f.size + " bytes" : Math.round(f.size / 1024) + " KB"}`);
    if (!src.value) { const name = getName(); src.value = `$HOME/${name.startsWith(".") && last(name) === f.name ? name : f.name}`; }
  };
  const file = h("input", { type: "file", class: "sr", onchange: () => setFile(file.files[0]) });
  const drop = h("label", { class: "drop",
    ondragover: (e) => { e.preventDefault(); drop.classList.add("over"); }, ondragleave: () => drop.classList.remove("over"),
    ondrop: (e) => { e.preventDefault(); drop.classList.remove("over"); setFile(e.dataTransfer.files[0]); } }, icon("up"), label, h("span", { class: "soft small" }, "Stored exactly as it is. Best for keys and keystores."), file);
  const typePane = h("div", { class: "reveal" }, text, eye);
  const filePane = h("div", { class: "stack" }, drop, field("Where the file is on your PC (optional)", src, "Used in the Put-Command."));
  const draw = () => { typePane.hidden = mode !== "type"; filePane.hidden = mode !== "file"; };
  draw();
  return {
    nodes: [h("div", {}, segmented([["type", "Type it"], ["file", "From a file"]], mode, (v) => { mode = v; draw(); }, "Where the value comes from")), typePane, filePane],
    focus: () => { if (mode === "type") text.focus(); },
    read: async () => {
      if (mode === "file") {
        if (!picked) throw new Error("Choose a file first.");
        return { file: await fileBase64(picked), source: src.value };
      }
      if (!text.value) throw new Error("Type a value, or choose a file.");
      return { value: text.value };
    },
  };
}

function addSecret(preset) {
  const targets = state.data.servers.filter((s) => s.supported);
  let server = preset || targets[0];
  const select = !preset && h("select", { onchange: () => { server = targets.find((s) => s.mount === select.value); draw(); } }, targets.map((s) => h("option", { value: s.mount }, s.mount.replace(/\/$/, ""))));
  const path = h("input", { class: "mono", required: true, placeholder: ".ssh/id_ed25519", spellcheck: false, oninput: () => draw() });
  const where = h("code", { class: "break" });
  const draw = () => where.replaceChildren(...wrapPath(server.mount + (path.value.trim() || "…")));
  draw();
  const note = h("input", { placeholder: "What it's for" });
  const list = h("div", { class: "stack" }), rows = [];
  const addRow = (name) => {
    const input = h("input", { class: "mono", value: name, required: true, ...NAME });
    const value = valueInput(() => path.value), row = { input, value };
    row.el = h("fieldset", {}, h("div", { class: "row" }, h("div", { class: "grow" }, field("Field name", input)),
      rows.length > 0 && iconButton("trash", "Remove this field", () => { rows.splice(rows.indexOf(row), 1); row.el.remove(); })), value.nodes);
    rows.push(row);
    list.append(row.el);
    return input;
  };
  addRow("key");
  dialog({
    title: preset ? `Add secret to ${server.name}` : "Add secret", action: "Save to Vault",
    body: [select && field("Server", select), field("Name", path, "Use / for folders."), h("p", { class: "soft small" }, "Location: ", where), field("Note (optional)", note), list,
      h("div", {}, h("button", { type: "button", onclick: () => addRow(rows.length === 1 ? "password" : "").focus() }, icon("plus"), "Add another field"))],
    submit: async () => {
      const fields = {};
      for (const r of rows) {
        if (fields[r.input.value]) throw new Error(`There are two fields called ${r.input.value}.`);
        fields[r.input.value] = await r.value.read();
      }
      const name = path.value.trim();
      await api("/api/secret/put", { mount: server.mount, path: name, fields, note: note.value }).then((out) => toast(out.warning || "Saved to Vault", !!out.warning));
      state.open = server.mount + name;
      await reload();
    },
  });
  path.focus();
}

function putDialog(server, s, f) {
  const value = valueInput(() => s.path, f.source, !!f.source);
  dialog({
    title: `Put a new value in ${f.name}`, action: "Save to Vault",
    body: [h("code", { class: "soft break" }, s.location), value.nodes,
      s.fields.length > 1 && h("p", { class: "soft small" }, "The secret's other fields stay as they are.")],
    submit: async () => {
      await change("/api/secret/put", { mount: server.mount, path: s.path, version: s.version, fields: { [f.name]: await value.read() } }, "Saved to Vault");
    },
  });
  value.focus();
}

const fetchValue = (server, s, f) => api("/api/secret/get", { mount: server.mount, path: s.path, field: f.name });
const copyValue = (server, s, f) => fetchValue(server, s, f).then(async (out) => {
  if (await copy(out.value)) toast(`${f.binary ? "Base64 text" : "Value"} copied. Is it for an AI agent? Create a token instead.`);
}).catch(fail);

function hiddenText(value) {
  const box = h("pre", { class: "value hidden" }, value);
  const label = h("span", {}, "Show");
  return { box, button: h("button", { type: "button", onclick: () => { label.textContent = box.classList.toggle("hidden") ? "Show" : "Hide"; } }, icon("eye"), label) };
}

async function getDialog(server, s, f) {
  let out;
  try {
    out = await fetchValue(server, s, f);
  } catch (e) {
    return fail(e);
  }
  const name = f.source ? f.source.split(/[/\\]/).pop() : s.fields.length > 1 ? `${last(s.path)}.${f.name}` : last(s.path);
  const { box, button } = hiddenText(out.value);
  const main = h("button", { type: "button", class: "primary", onclick: () => copy(out.value, "Value") }, icon("copy"), "Copy");
  const dlg = dialog({
    title: s.fields.length > 1 ? `${last(s.path)}: ${f.name}` : last(s.path), cancel: "Close", onclose: () => clearTimeout(timer),
    body: [h("code", { class: "soft break" }, s.location), box, out.binary && h("p", { class: "soft small" }, "This is a binary file. Download gives you the original. Copy gives you the base64 text."),
      h("div", { class: "row wrap" }, main, button, h("button", { type: "button", onclick: () => {
        try { download(name, out.value, out.binary); } catch { toast("This value isn't valid base64, so it can't be saved as a file.", true); }
      } }, icon("down"), "Download")),
      h("p", { class: "soft small" }, "Is this for an AI agent? Don't paste it into a chat. ",
        h("button", { type: "button", class: "text link", onclick: () => { dlg.close(); createToken([], [s.location]); } }, "Create a token for it instead"))],
  });
  const timer = setTimeout(() => dlg.close(), 60000);
  main.focus();
}

function editDialog(server, s) {
  const note = h("input", { value: s.note });
  const rows = s.fields.map((f) => ({ f, src: h("input", { class: "mono", value: f.source, placeholder: "$HOME/.ssh/id_ed25519", spellcheck: false }), binary: h("input", { type: "checkbox", checked: f.binary }) }));
  const at = { mount: server.mount, path: s.path };
  const dlg = dialog({
    title: `Edit ${last(s.path)}`, action: "Save",
    body: [h("code", { class: "soft break" }, s.location), field("Note", note), rows.map((r) => h("fieldset", {}, h("div", { class: "row" }, h("h2", { class: "grow break" }, r.f.name),
      iconButton("edit", `Rename the field ${r.f.name}`, () => { dlg.close(); renameField(server, s, r.f); }),
      s.fields.length > 1 && iconButton("trash", `Remove the field ${r.f.name}`, () => {
        dlg.close();
        dialog({ title: `Remove the field ${r.f.name}?`, action: "Remove field", danger: true, body: h("p", {}, `The other fields in ${s.location} stay. Vault keeps the old version of the secret.`),
          submit: () => change("/api/secret/remove-field", { ...at, field: r.f.name, version: s.version }, "Field removed") });
      })),
    field("Source file", r.src, "Used in the Put-Command."), h("label", { class: "check" }, r.binary, "The value is a binary file stored as base64")))],
    submit: () => change("/api/secret/details", { ...at, note: note.value,
      fields: Object.fromEntries(rows.map((r) => [r.f.name, { source: r.src.value, binary: r.binary.checked }])) }, "Saved"),
  });
}

function addField(server, s) {
  const name = h("input", { class: "mono", required: true, ...NAME });
  const value = valueInput(() => s.path);
  dialog({
    title: `Add a field to ${last(s.path)}`, action: "Save to Vault", body: [h("code", { class: "soft break" }, s.location), field("Field name", name), value.nodes],
    submit: async () => {
      if (s.fields.some((f) => f.name === name.value)) throw new Error("This secret already has that field. Use Put to change it.");
      await change("/api/secret/put", { mount: server.mount, path: s.path, version: s.version, fields: { [name.value]: await value.read() } }, "Field added");
    },
  });
  name.focus();
}

function renameField(server, s, f) {
  const name = h("input", { class: "mono", required: true, value: f.name, ...NAME });
  dialog({
    title: `Rename the field ${f.name}`, action: "Rename",
    body: [h("code", { class: "soft break" }, s.location), field("New name", name),
      h("p", { class: "soft" }, "The value stays the same, and the commands shown here change to the new name. Any script or app that reads ", h("code", {}, f.name), " by name has to be changed too.")],
    submit: async () => {
      if (name.value === f.name) throw new Error("Type a different name.");
      if (s.fields.some((x) => x.name === name.value)) throw new Error(`This secret already has a field called ${name.value}.`);
      await change("/api/secret/rename-field", { mount: server.mount, path: s.path, field: f.name, name: name.value, version: s.version }, "Field renamed");
    },
  });
  name.select();
}

function deleteDialog(server, s) {
  const users = state.data.policies.filter((p) => p.grants.some((g) => g.location === s.location)).map((p) => p.name);
  dialog({
    title: `Delete ${last(s.path)}?`, action: "Delete", danger: true,
    body: [h("code", { class: "soft break" }, s.location), h("p", {}, "You can restore it later from the deleted list on this page."),
      users.length > 0 && h("p", {}, `It's listed in ${plural(users.length, "policy", "policies")}: ${users.join(", ")}. Programs using ${users.length === 1 ? "it" : "them"} won't be able to read it.`)],
    submit: () => change("/api/secret/delete", { mount: server.mount, path: s.path }, "Deleted"),
  });
}

/* --------------------------------------------------------------- policies */

const LEVELS = [["none", "None"], ["read", "Read"], ["write", "Read + write"]];

/* A draft holds the picker's choices: location -> read | write | keep. "keep" is an unusual set of permissions left alone. */
function openDraft(policy) {
  const start = {};
  for (const g of policy ? policy.grants : []) if (!g.locked) start[g.location] = g.level === "custom" ? "keep" : g.level;
  const has = policy && (policy.grants.length || Object.keys(policy.covers).length);
  return { name: policy ? policy.name : "", isNew: !policy, base: policy ? policy.text : "", start, picks: { ...start }, scope: has ? "in" : "all" };
}
function draftChanges() {
  const d = state.draft;
  return [...new Set([...Object.keys(d.start), ...Object.keys(d.picks)])].filter((k) => d.start[k] !== d.picks[k]);
}
const startPolicy = () => leaveDraft(() => { Object.assign(state, { tab: "policies", draft: openDraft(null), filter: "", open: null }); render(); if ($(".pname")) $(".pname").focus(); });

function policiesView() {
  const { policies } = state.data;
  const policy = policies.find((p) => p.name === state.policy);
  if (!state.draft || (!state.draft.isNew && (!policy || state.draft.name !== policy.name || state.draft.base !== policy.text))) state.draft = openDraft(policy);
  const isNew = state.draft.isNew;
  const item = (p) => h("button", { class: "item", title: p.name, "data-key": "pol:" + p.name, "aria-current": !isNew && p.name === state.policy && "true", onclick: () => go({ policy: p.name }) },
    icon("shield"), h("span", { class: "grow cut" }, p.name), !p.builtin && h("span", { class: "n" }, Object.keys(p.covers).length));
  const mine = policies.filter((p) => !p.builtin && !p.made), made = policies.filter((p) => p.made);
  return {
    list: [h("h3", {}, "Your policies"), mine.map(item), h("button", { class: "add", onclick: startPolicy }, icon("plus"), "New policy"),
      made.length > 0 && h("h3", {}, "Made for tokens"), made.map(item),
      policies.some((p) => p.builtin) && h("h3", {}, "Built into Vault"), policies.filter((p) => p.builtin).map(item)],
    main: isNew ? newPolicy() : showPolicy(policy),
  };
}

function newPolicy() {
  const name = h("input", { class: "mono pname", value: state.draft.name, placeholder: "my-app-read", spellcheck: false, "data-key": "pname",
    oninput: (e) => { state.draft.name = e.target.value.trim().toLowerCase(); } });
  return [h("div", { class: "head" }, h("div", { class: "grow" }, h("h1", {}, "New policy"), h("p", { class: "soft" }, "Name it, then choose what it can read or change.")),
    h("button", { onclick: () => textEditor(null) }, "Write as text")), field("Policy name", name, "Lowercase letters, digits, . _ -"), picker(null)];
}

function showPolicy(p) {
  const reads = Object.values(p.covers), writes = reads.filter(canWrite).length;
  const users = ((state.tokens || {}).tokens || []).filter((t) => t.policies.includes(p.name));
  const sum = p.name === "root" ? "Full access to everything in Vault."
    : reads.length ? `Opens ${plural(reads.length, "secret")}${writes ? `, and can change ${writes === reads.length ? (writes === 1 ? "it" : "them all") : writes}` : ", read only"}.` : "Opens none of your secrets.";
  const head = h("div", { class: "head" }, h("div", { class: "grow" }, h("h1", {}, p.name), h("p", { class: "soft" }, sum, " ",
    p.made && "Made for a token created from chosen secrets. ", unusedPolicies().includes(p) && "No token uses it now.",
    users.length > 0 && h("button", { class: "text", title: users.map((t) => t.name).join("\n"), onclick: () => go({ tab: "tokens", filter: p.name }) }, `Used by ${plural(users.length, "token")}.`))),
  h("div", { class: "row wrap" },
    p.name !== "root" && h("button", { class: "primary", onclick: () => createToken([p.name]) }, icon("token"), "Create token"),
    p.text && h("button", { onclick: () => copyPolicyCommand(p) }, icon("copy"), "Copy as command"),
    !p.builtin && h("button", { onclick: () => leaveDraft(() => { render(); textEditor(p); }) }, icon("edit"), "Edit as text"),
    !p.builtin && iconButton("trash", "Delete this policy", () => deletePolicy(p, users))));
  if (p.builtin || !p.editable) {
    return [head, h("div", { class: "notice" }, icon("alert"), h("span", { class: "grow" }, p.builtin ? "This policy is built into Vault, so it's shown here but not changed."
      : `The picker can't edit this policy because ${p.problem}. You can still edit it as text.`)), p.text && h("pre", {}, p.text)];
  }
  return [head, picker(p)];
}

function picker(policy) {
  const d = state.draft, grants = policy ? policy.grants : [], covers = policy ? policy.covers : {};
  const locked = new Map(grants.filter((g) => g.locked).map((g) => [g.location, g]));
  const custom = new Map(grants.filter((g) => g.level === "custom").map((g) => [g.location, g]));
  const exact = new Set(grants.map((g) => g.location));
  const servers = state.data.servers.filter((s) => s.supported), known = new Set(servers.flatMap((s) => live(s).map((x) => x.location)));
  const total = known.size, inside = (loc) => exact.has(loc) || covers[loc] || d.picks[loc];
  const list = h("div", { class: "stack" }), tools = h("div", { class: "tools" }), bar = h("div", { class: "savebar" });

  const setPick = (loc, v) => { if (v === "none") delete d.picks[loc]; else d.picks[loc] = v; };
  const line = (loc, label, note) => {
    const g = locked.get(loc), wide = !exact.has(loc) && covers[loc], options = [...LEVELS];
    if (custom.has(loc) && !g) options.push(["keep", `Custom: ${custom.get(loc).caps.join(", ") || "nothing"}`]);
    return h("div", { class: "pick" }, h("div", { class: "grow" }, h("div", {}, h("span", { class: "name" }, label), note && h("span", { class: "soft small" }, "  " + note)),
      h("code", { class: "soft break" }, loc), wide && h("div", { class: "small" }, `A wider rule below already allows ${accessText(wide)}.`)),
    g ? h("span", { class: "soft" }, `Set by a hand-written rule: ${g.caps.join(", ")}`)
      : segmented(options, d.picks[loc] || "none", (v) => { setPick(loc, v); drawBar(); }, `Access to ${loc}`, false, "pick:" + loc));
  };
  const draw = () => {
    const show = (loc) => d.scope === "all" || inside(loc);
    const parts = servers.map((s) => [s, live(s).filter((x) => show(x.location) && hit(x.location, x.note))]).filter(([, l]) => l.length);
    const missing = [...exact].filter((l) => !known.has(l) && hit(l));
    const nothing = !parts.length && !missing.length;
    list.replaceChildren(...parts.map(([s, secrets]) => {
      const setAll = (v) => { secrets.forEach((x) => { if (!locked.has(x.location)) setPick(x.location, v); }); draw(); drawBar(); };
      return h("section", { class: "srv" }, h("header", {}, h("h2", {}, s.name), h("span", { class: "soft small grow cut" }, s.description || s.mount),
        secrets.length > 1 && [h("span", { class: "soft small" }, "Set all to"), LEVELS.map(([v, t]) => h("button", { onclick: () => setAll(v) }, t))]),
      secrets.map((x) => line(x.location, last(x.path), x.note)));
    }), missing.length ? h("section", { class: "srv" }, h("header", {}, h("h2", {}, "Listed, but not in Vault now")), missing.map((l) => line(l, last(l), "Deleted, or never created"))) : "",
    nothing ? empty("key", state.filter ? "Nothing matches that filter." : total ? "This policy doesn't open any secrets." : "There are no secrets to pick yet.") : "");
  };
  const drawTools = () => tools.replaceChildren(filterBox("Filter secrets", draw), !d.isNew ? segmented([["in", "In this policy"], ["all", `All secrets (${total})`]], d.scope, (v) => { d.scope = v; draw(); }, "Which secrets to list") : "");
  const drawBar = () => {
    const n = draftChanges().length;
    bar.hidden = !n && !d.isNew;
    bar.replaceChildren(h("strong", { class: "grow" }, d.isNew ? `${plural(Object.keys(d.picks).length, "secret")} picked` : plural(n, "unsaved change")),
      !d.isNew ? h("button", { onclick: () => { state.draft = null; render(); } }, "Discard") : "",
      h("button", { class: "primary", disabled: d.isNew && !n, onclick: review }, "Review and save"));
  };
  const review = async () => {
    if (!d.name) { toast("Give the policy a name first.", true); return $(".pname").focus(); }
    try {
      const { text } = await api("/api/policy/preview", { text: d.base, grants: d.picks });
      reviewPolicy(d.name, d.isNew ? null : d.base, text);
    } catch (e) { fail(e); }
  };
  draw();
  drawTools();
  drawBar();
  return [tools, list, policy && policy.other.length > 0 && h("section", { class: "stack" }, h("div", {}, h("h2", {}, "Other rules"),
    h("p", { class: "soft" }, "Kept exactly as they are. Use Edit as text to change them.")), h("pre", {}, policy.other.map((r) => r.text).join("\n\n"))), bar];
}

function textEditor(policy) {
  const name = !policy && h("input", { class: "mono", value: state.draft.name, required: true, placeholder: "my-app-read", spellcheck: false });
  const text = h("textarea", { class: "mono", rows: 18, spellcheck: false, required: true, value: policy ? policy.text : "", placeholder: 'path "local/my-app/data/signing-key" {\n  capabilities = ["read"]\n}' });
  dialog({
    title: policy ? `Edit ${policy.name} as text` : "Write a policy as text", wide: true, action: "Review", body: [name && field("Policy name", name), field("Policy", text)],
    submit: () => { reviewPolicy(policy ? policy.name : name.value.trim().toLowerCase(), policy ? policy.text : null, text.value); return false; },
  });
}

/* Show what will change, then save. `base` is null for a new policy. */
function reviewPolicy(name, base, text, then) {
  if (base === text) return toast("Nothing has changed");
  dialog({
    title: base === null ? `Create the policy ${name}?` : `Save changes to ${name}?`, wide: true, action: base === null ? "Create policy" : "Save changes",
    body: [base !== null && h("p", {}, "Tokens that already use this policy get the new access straight away."),
      h("pre", { class: "diff" }, diff(base || "", text).map(([kind, line]) => h("div", { class: kind }, { add: "+ ", del: "- ", same: "  " }[kind] + line)))],
    submit: async () => {
      await api("/api/policy/save", { name, text, expected: base });
      document.querySelectorAll("dialog").forEach((d) => d.close());
      Object.assign(state, { policy: name, draft: null });
      toast(base === null ? "Policy created" : "Policy saved");
      await reload();
      if (then) then();
    },
  });
}

function diff(a, b) {
  const x = a.replace(/\n$/, "").split("\n"), y = b.replace(/\n$/, "").split("\n");
  if (!a) return y.map((l) => ["add", l]);
  const t = Array.from({ length: x.length + 1 }, () => new Uint32Array(y.length + 1));
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) t[i][j] = x[i] === y[j] ? t[i + 1][j + 1] + 1 : Math.max(t[i + 1][j], t[i][j + 1]);
  const out = [];
  let i = 0, j = 0;
  while (i < x.length || j < y.length) {
    if (i < x.length && j < y.length && x[i] === y[j]) { out.push(["same", x[i]]); i++; j++; }
    else if (i < x.length && (j >= y.length || t[i + 1][j] >= t[i][j + 1])) out.push(["del", x[i++]]);
    else out.push(["add", y[j++]]);
  }
  return out;
}

function copyPolicyCommand(p) {
  const text = p.text.trim();
  if (/^('@|POLICY$)/m.test(text)) return toast("This policy's text can't be put in a command safely. Use Edit as text and copy it.", true);
  copy(state.shell === "bash" ? `vault policy write ${p.name} - <<'POLICY'\n${text}\nPOLICY\n` : `@'\n${text}\n'@ | vault policy write ${p.name} -\n`,
    `${state.shell === "bash" ? "bash" : "PowerShell"} command`);
}

function deletePolicy(p, users) {
  dialog({
    title: `Delete the policy ${p.name}?`, action: "Delete policy", danger: true,
    body: [h("p", {}, "This can't be undone. Tokens that use this policy lose the access it gave them straight away."),
      users.length > 0 && h("p", {}, `${plural(users.length, "token")} ${users.length === 1 ? "uses" : "use"} it now: ${users.map((t) => t.name).join(", ")}.`)],
    submit: async () => { state.draft = null; await change("/api/policy/delete", { name: p.name, expected: p.text }, "Policy deleted"); },
  });
}

/* ----------------------------------------------------------------- tokens */

/* Policies the app made for tokens that have since expired or been revoked. Empty when we can't be sure. */
function unusedPolicies() {
  const { tokens, problem, unreadable } = state.tokens || {};
  if (!tokens || problem || unreadable) return [];
  const used = new Set(tokens.flatMap((t) => t.policies));
  return state.data.policies.filter((p) => p.made && !used.has(p.name));
}

function tokensView() {
  const { tokens, problem } = state.tokens || { tokens: [] }, unused = unusedPolicies();
  const holder = h("div", {});
  const fill = () => holder.replaceChildren(tokenTable(tokens.filter((t) => hit(t.name, ...t.policies, t.agent ? "AI agent" : "")), tokens.length));
  fill();
  return { list: null, main: [
    h("div", { class: "head" }, h("div", { class: "grow" }, h("h1", {}, "Tokens"), h("p", { class: "soft" }, "Give an AI agent or an app one of these instead of the keys themselves. Each one opens only what its policies allow, until it expires or you revoke it.")),
      h("button", { class: "primary", onclick: () => createToken([]) }, icon("plus"), "Create token")),
    problem ? h("div", { class: "notice error" }, icon("alert"), h("span", { class: "grow" }, "Tokens couldn't be listed. ", problem))
      : [h("div", { class: "tools" }, filterBox("Filter by name or policy", fill)), holder],
    unused.length > 0 && h("div", { class: "notice" }, icon("shield"),
      h("span", { class: "grow" }, `${plural(unused.length, "policy", "policies")} made for a token ${unused.length === 1 ? "is" : "are"} no longer used.`),
      h("button", { class: "slim", onclick: () => cleanUp(unused) }, "Review and delete"))] };
}

function tokenTable(tokens, total) {
  if (!tokens.length) return empty("token", total ? "Nothing matches that filter." : "No tokens.");
  const tag = (p) => state.data.policies.some((x) => x.name === p) ? h("button", { class: "tag", onclick: () => go({ tab: "policies", policy: p }) }, p) : h("span", { class: "tag bad", title: "This policy doesn't exist" }, p);
  const expiry = (t) => {
    if (!t.expires) return h("span", { class: "tag bad" }, "Never");
    const soon = new Date(t.expires) - Date.now() < 3600000;
    return h("span", { class: soon ? "bad" : "", title: when(t.expires) }, relative(t.expires));
  };
  return h("table", {}, h("thead", {}, h("tr", {}, [["Name"], ["Policies"], ["Created", "x-made"], ["Expires"], [""]].map(([t, c]) => h("th", { scope: "col", class: c || "" }, t)))),
    h("tbody", {}, tokens.map((t) => h("tr", {},
      h("td", {}, h("span", { class: "name" }, t.name), t.mine && [" ", h("span", { class: "tag" }, "You")], t.agent && [" ", h("span", { class: "tag agent" }, "AI agent")]),
      h("td", {}, h("div", { class: "tags" }, t.policies.filter((p) => p !== "default" || t.policies.length === 1).map(tag))),
      h("td", { class: "soft x-made", title: when(t.created * 1000) }, relative(t.created * 1000)),
      h("td", {}, expiry(t), t.uses > 0 && h("div", { class: "soft small" }, plural(t.uses, "use") + " left")),
      h("td", { class: "fit" }, h("div", { class: "row" }, iconButton("log", `See what ${t.name} did`, () => go({ tab: "activity", filter: t.name })),
        !t.mine && h("button", { class: "slim danger", onclick: () => revoke(t) }, "Revoke")))))));
}

/* --------------------------------------------------------------- activity */

async function loadActivity() {
  try {
    state.activity = await api("/api/activity");
  } catch (e) {
    state.activity = { state: "error", problem: e.message };
  }
}

const DID = { read: "Read", empty: "Nothing there", created: "Added", changed: "Changed", deleted: "Deleted", restored: "Restored", erased: "Erased", failed: "Failed" };
const TRIED = { read: "read it", asked: "open it", looked: "list it", created: "change it", changed: "change it", deleted: "delete it", restored: "restore it", erased: "erase it", vault: "use this part of Vault" };
const REFUSED = { expired: "expired token", revoked: "revoked token", ended: "token no longer works", policy: "not allowed", unknown: "unknown token", none: "no token" };
const stamp = (t) => new Date(t).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" });

function eventText(e) {
  if (!e.refused) return { tag: DID[e.action] || e.action, more: e.action === "empty" ? "The secret or this version doesn't exist" : e.action === "failed" ? `Tried to ${TRIED[e.why] || "use it"}` : "" };
  const ended = { expired: "Expired", revoked: "Revoked" }[e.why];
  return { tag: `Refused: ${REFUSED[e.why]}`, more: `Tried to ${TRIED[e.action] || "use it"}` + (ended && e.ended ? `. ${ended} ${stamp(e.ended)}` : "") };
}

function activityTable(events) {
  return h("table", { class: "log" }, h("thead", {}, h("tr", {}, ["When", "Token", "What happened", "Secret", "From"].map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, events.map((e) => {
      const { tag, more } = eventText(e), kind = e.refused || e.action === "failed" ? " bad" : ["read", "empty"].includes(e.action) ? "" : " write";
      return h("tr", {},
        h("td", { class: "soft at", title: relative(e.time) }, stamp(e.time)),
        h("td", {}, h("div", { class: "tags" }, e.token ? h("span", { class: "name break" }, e.token) : h("span", { class: "soft" }, e.why === "none" ? "None" : "Unknown"), e.agent && h("span", { class: "tag agent" }, "AI agent"))),
        h("td", {}, h("span", { class: "tag" + kind }, tag), more && h("div", { class: "soft small" }, more)),
        h("td", { class: "break" }, findSecret(e.location) ? h("button", { class: "text", onclick: () => go({ tab: "secrets", server: findSecret(e.location).server.mount, open: e.location }) }, wrapPath(e.location)) : wrapPath(e.location)),
        h("td", {}, h("code", {}, e.ip), e.program && h("div", { class: "soft small", title: "What the program calls itself" }, e.program)));
    })));
}

/* Why there is nothing to show, and how to fix it. */
function activityHelp(a) {
  const { admin, policies, addr } = state.data, mine = policies.find((p) => p.name === admin.name);
  const steps = (code) => h("div", { class: "line term" }, h("code", {}, code), copyButton(code, "the commands"));
  const card = (title, ...body) => h("section", { class: "stack help" }, h("h2", {}, title), body);
  if (a.state === "off") {
    const line = state.shell === "bash"
      ? 'read -rsp "Root token: " VAULT_TOKEN && export VAULT_TOKEN && echo && vault audit enable file file_path=/opt/vault/audit.log mode=0640; unset VAULT_TOKEN'
      : '$env:VAULT_TOKEN = [Net.NetworkCredential]::new("", (Read-Host "Root token" -AsSecureString)).Password; vault audit enable file "file_path=$HOME\\vault\\audit.log" mode=0640; Remove-Item Env:VAULT_TOKEN';
    return card("Vault isn't keeping a log yet", h("p", {}, "Turn it on once, in a terminal on the computer Vault runs on. It asks for your root token and hides what you type. Only what happens after that is recorded."),
      h("div", {}, shellSwitch(() => render())), steps(terminal(addr, line)),
      h("p", { class: "soft" }, "You can use another path, as long as the folder exists. Vault scrambles the values in the log, but names, times and addresses are readable. If Vault can't write to the log, for example because the disk is full, it stops answering."),
      state.shell === "bash" && h("p", { class: "soft" }, "On Debian, let your own account read the log with ", h("code", {}, 'sudo usermod -aG vault "$USER"'), ", then sign out of Debian and in again."));
  }
  if (a.state === "denied") {
    const missing = mine && !mine.text.includes('"sys/audit"');
    return card("Your token can't see where Vault keeps its log", h("p", {}, missing ? `The policy ${admin.name} was made before this page existed. Add the missing permission, and every token with that policy can open this page.`
      : "Sign in with your limited admin token or your root token."),
    missing && h("div", {}, h("button", { class: "primary", onclick: () => reviewPolicy(admin.name, mine.text, mine.text.trimEnd() + "\n\n" + admin.activity) }, "Add the permission")));
  }
  if (a.state === "unreadable") return card("The app isn't allowed to read Vault's log", h("p", { class: "break" }, "The log is ", h("code", {}, a.path), "."),
    a.group ? [h("p", {}, "Let your own account read it, then sign out of the computer and in again:"), steps(`sudo usermod -aG ${a.group} "$USER"`)]
      : h("p", {}, "Vault keeps it for its own account only. Turn the log off and on again with ", h("code", {}, "mode=0640"), ", as the README shows."));
  if (a.state === "elsewhere" || a.state === "relative") return card("The app can't find Vault's log here", h("p", { class: "break" }, "Vault keeps it at ", h("code", {}, a.path), a.state === "relative" ? ", in the folder Vault was started from." : "."),
    h("p", {}, a.state === "relative" ? "" : "If Vault runs on another computer, run the app there. ", "You can also start the app with ", h("code", {}, "--audit-log"), " and the path to the file."));
  if (a.state === "other") return card("Vault's log isn't in a file", h("p", {}, "This page needs a log of the type ", h("code", {}, "file"), " in JSON format. Vault can keep one next to the log it has now."));
  return h("div", { class: "notice error" }, icon("alert"), h("span", { class: "grow" }, "The activity couldn't be loaded. ", a.problem));
}

function activityView() {
  const a = state.activity || { state: "ok", events: [] }, ok = a.state === "ok";
  const holder = h("div", { class: "stack" });
  const fill = () => {
    const found = a.events.filter((e) => (state.show === "all" || (state.show === "agents" ? e.agent : e.refused)) && hit(e.location, e.token, e.ip, e.program, eventText(e).tag, e.agent ? "AI agent" : ""));
    holder.replaceChildren(found.length ? activityTable(found.slice(0, state.rows)) : empty("log", a.events.length ? "Nothing matches." : "Nothing yet. Reads and changes show up here."),
      found.length > state.rows ? h("div", {}, h("button", { onclick: () => { state.rows += 500; fill(); } }, `Show more (${found.length - state.rows} left)`)) : "");
  };
  if (ok) fill();
  return { list: null, main: [
    h("div", { class: "head" }, h("div", { class: "grow" }, h("h1", {}, "Activity"), h("p", { class: "soft" }, "Which token used which secret, when and from where. It comes from Vault's own log.")),
      h("button", { onclick: async () => { await loadActivity(); render(); } }, icon("refresh"), "Refresh")),
    ok ? [h("div", { class: "tools" }, filterBox("Filter by token, secret or IP address", () => { state.rows = 200; fill(); }),
      segmented([["all", "Everything"], ["agents", "AI agents"], ["refused", "Refused"]], state.show, (v) => { state.show = v; state.rows = 200; fill(); }, "What to show")), holder,
    h("details", { class: "soft" }, h("summary", {}, "How to read this"), h("ul", {},
      h("li", {}, "AI agent means the request used a token you made for an AI agent. Vault sees tokens, not who holds them, so an agent that uses another token isn't marked. Never give an agent your own token."),
      h("li", {}, "Under the IP address is what the program calls itself. That's a hint, not proof."),
      h("li", {}, "127.0.0.1 is the computer Vault runs on. Requests through an SSH tunnel or a proxy can show that address too."),
      h("li", {}, "A token is unknown if this log never saw it work: it's older than the log, or made up."),
      a.since && h("li", {}, a.cut ? "The log is long, so only its latest part is shown here." : `The log starts ${when(a.since)}.`)))] : activityHelp(a)] };
}

function revoke(t) {
  dialog({
    title: `Revoke the token ${t.name}?`, action: "Revoke", danger: true,
    body: [h("p", {}, "It stops working straight away, and so does any token that was created from it. This can't be undone."),
      t.policies.includes("root") && h("p", { class: "bad" }, "This is a root token. Make sure you have another way to sign in first.")],
    submit: async () => { await api("/api/token/revoke", { accessor: t.accessor }); toast("Token revoked"); await loadTokens(); render(); },
  });
}

function cleanUp(unused) {
  const one = unused.length === 1;
  dialog({
    title: one ? "Delete this unused policy?" : `Delete ${unused.length} unused policies?`, action: one ? "Delete policy" : "Delete policies", danger: true,
    body: [h("ul", {}, unused.map((p) => h("li", {}, h("code", { class: "break" }, p.name)))),
      h("p", {}, `The app made ${one ? "it for a token that has" : "them for tokens that have"} since expired or been revoked. Your secrets aren't touched.`),
      h("p", {}, `If you gave ${one ? "it" : "one of them"} to something else yourself, such as an AppRole or a batch token, that loses its access too. This can't be undone.`)],
    submit: async () => {
      const out = await api("/api/policy/cleanup", { policies: Object.fromEntries(unused.map((p) => [p.name, p.text])) });
      toast(out.kept.length ? `${plural(out.deleted.length, "policy", "policies")} deleted. ${out.kept.length} kept, because a token uses ${out.kept.length === 1 ? "it" : "them"}.` : one ? "Policy deleted" : "Policies deleted");
      await reload();
    },
  });
}

/* Tick secrets and choose what each one allows. `picks` maps a location to read or write. */
function secretChoices(picks) {
  const servers = state.data.servers.filter((s) => s.supported && live(s).length);
  if (!servers.length) return h("p", { class: "soft" }, "There are no secrets to pick yet.");
  const count = h("p", { class: "small", "aria-live": "polite" }), nothing = h("p", { class: "soft", hidden: true }, "Nothing matches that filter.");
  const tally = () => {
    const n = picks.size, w = [...picks.values()].filter((v) => v === "write").length;
    count.textContent = !n ? "Nothing picked yet." : `${plural(n, "secret")} picked, ${!w ? "read only" : w === n ? "read + write" : `${w} with write access`}.`;
  };
  const parts = servers.map((server) => ({ head: h("h3", {}, server.name), rows: live(server).map((s) => {
    let level = picks.get(s.location) || "read";
    const levels = segmented(LEVELS.slice(1), level, (v) => { level = v; picks.set(s.location, v); tally(); }, `Access to ${s.location}`);
    levels.hidden = !picks.has(s.location);
    const box = h("input", { type: "checkbox", value: s.location, checked: picks.has(s.location), onchange: () => {
      if (box.checked) picks.set(s.location, level); else picks.delete(s.location);
      levels.hidden = !box.checked;
      tally();
    } });
    return { text: [s.location, s.note, server.name].join("\n").toLowerCase(), el: h("div", { class: "choice" }, h("label", { class: "check grow" }, box,
      h("span", { class: "grow" }, h("span", { class: "name break" }, last(s.path)), h("code", { class: "soft break" }, wrapPath(s.location)),
        s.fields.length > 1 && h("span", { class: "soft small" }, `Opens all ${s.fields.length} fields: ${s.fields.map((f) => f.name).join(", ")}`))), levels) };
  }) }));
  const filter = h("input", { type: "search", placeholder: "Filter secrets", "aria-label": "Filter secrets", spellcheck: false,
    onkeydown: (e) => { if (e.key === "Enter") e.preventDefault(); }, // Enter would submit the form
    oninput: () => {
      const want = filter.value.trim().toLowerCase();
      for (const { head, rows } of parts) {
        for (const r of rows) r.el.hidden = !r.text.includes(want);
        head.hidden = rows.every((r) => r.el.hidden);
      }
      nothing.hidden = parts.some((p) => !p.head.hidden);
    } });
  tally();
  return [h("div", { class: "search" }, icon("search"), filter), h("div", { class: "choices tall" }, parts.map((p) => [p.head, p.rows.map((r) => r.el)]), nothing), count];
}

const LIFETIMES = [["30m", "30 min"], ["2h", "2 hours"], ["8h", "8 hours"], ["1d", "1 day"], ["7d", "7 days"], ["30d", "30 days"], ["other", "Other"]];

/* Create a token from policies, or straight from secrets. `secrets` lists locations to tick.
   The limits for an AI agent are shown here and enforced by the server. */
function createToken(picked, secrets = [], who = "agent") {
  const policies = state.data.policies.filter((p) => !p.builtin && (!p.made || picked.includes(p.name)));
  const picks = new Map(secrets.map((l) => [l, "read"]));
  if (policies.some((p) => picked.includes(p.name) && p.not_for_agents)) who = "program";
  let by = picked.length || (policies.length && !state.data.servers.some((s) => live(s).length)) ? "policies" : "secrets";
  const name = h("input", { required: true, pattern: "[A-Za-z0-9._\\-]+", title: "Letters, digits, . _ -", placeholder: "coding-agent", spellcheck: false });
  let ttl = "2h";
  const other = h("input", { placeholder: "90m, 12h or 14d", pattern: "([0-9]{1,6}[smhd])+", title: "For example 90m, 12h or 14d", hidden: true, "aria-label": "Other lifetime" });
  const uses = h("input", { type: "number", min: 0, step: 1, value: 0 }), renewable = h("input", { type: "checkbox" });
  const boxes = policies.map((p) => {
    const reads = Object.values(p.covers), writes = reads.filter(canWrite).length;
    return [p.name, h("input", { type: "checkbox", value: p.name, checked: picked.includes(p.name) }), h("span", { class: "soft small" }),
      `${plural(reads.length, "secret")}${!reads.length ? "" : writes ? `, can change ${writes === reads.length ? (writes === 1 ? "it" : "them") : writes}` : ", read only"}`, p.not_for_agents];
  });
  const byPolicy = h("div", { class: "choices", role: "group", "aria-label": "Policies" }, boxes.length
    ? boxes.map(([p, box, note]) => h("label", { class: "check" }, box, h("span", { class: "grow break" }, p), note))
    : h("p", { class: "soft" }, state.data.problems.length ? "Policies couldn't be loaded." : "You have no policies yet. Choose Secrets instead."));
  const bySecret = h("div", { class: "field", role: "group", "aria-label": "Secrets" }, secretChoices(picks));
  const whoHint = h("span", { class: "soft small" }), lifetime = h("div", {}), renew = h("label", { class: "check" }, renewable, "Let the holder renew it");
  const dlg = dialog({
    title: "Create token", action: "Create token", wide: "mid",
    body: [h("div", { class: "field" }, h("span", { class: "label" }, "Who is it for?"),
      h("div", {}, segmented([["agent", "AI agent"], ["program", "App, script or person"]], who, (v) => { who = v; show(); }, "Who is it for?")), whoHint),
      field("Name", name, "What will use it, so you can recognise it later."),
      h("div", { class: "field" }, h("span", { class: "label" }, "Give access to"),
        h("div", {}, segmented([["secrets", "Secrets"], ["policies", "Policies"]], by, (v) => { by = v; show(); }, "Give access to")), byPolicy, bySecret),
      h("div", { class: "field" }, h("span", { class: "label" }, "Lifetime"),
        lifetime, other),
      h("details", {}, h("summary", {}, "More options"), h("div", { class: "stack" }, field("Maximum uses", uses, "0 means no limit."), renew))],
    submit: async () => {
      const details = { name: name.value, ttl: ttl === "other" ? other.value : ttl, renewable: who !== "agent" && renewable.checked, uses: Number(uses.value), agent: who === "agent" };
      if (by === "secrets") {
        if (!picks.size) throw new Error("Pick at least one secret.");
        const grants = Object.fromEntries(picks);
        reviewToken(grants, await api("/api/token/plan", { grants }), details);
        return false;
      }
      const chosen = boxes.filter(([, box]) => box.checked && !box.disabled).map(([p]) => p);
      const out = await api("/api/token/create", { policies: chosen, ...details });
      const caps = (s) => state.data.policies.filter((p) => chosen.includes(p.name)).flatMap((p) => p.covers[s.location] || []);
      showToken(details, (s) => caps(s).includes("read") && (canWrite(caps(s)) ? "write" : "read"), out);
      if (state.tab !== "secrets") { await loadTokens(); render(); }
    },
  });
  const pickTtl = (v) => { ttl = v; other.hidden = v !== "other"; other.required = v === "other"; if (v === "other") other.focus(); };
  const show = () => {
    const agent = who === "agent";
    whoHint.textContent = agent ? "Lasts 24 hours at most, can't be renewed, and can't have a policy that changes Vault itself." : "You set the limits. Keep them as tight as you can.";
    const times = agent ? LIFETIMES.slice(0, 4) : LIFETIMES;
    if (!times.some(([v]) => v === ttl)) pickTtl("2h");
    lifetime.replaceChildren(segmented(times, ttl, pickTtl, "Lifetime", true));
    renew.hidden = agent;
    for (const [, box, note, text, why] of boxes) {
      box.disabled = agent && Boolean(why);
      note.textContent = box.disabled ? `Not for an AI agent: ${why}` : text;
    }
    byPolicy.hidden = by !== "policies";
    bySecret.hidden = by !== "secrets";
    $("footer .primary", dlg).textContent = by === "secrets" ? "Review" : "Create token";
  };
  show();
  if (secrets.length && $(".choice :checked", dlg)) $(".choice :checked", dlg).closest(".choice").scrollIntoView({ block: "nearest" });
  name.focus();
}

/* A token gets its access from a policy. Show which one, and what it says, before anything is made. */
function reviewToken(grants, plan, details) {
  dialog({
    title: `Create the token ${details.name}?`, wide: true, action: "Create token", cancel: "Back",
    body: [details.agent && Object.values(grants).includes("write") && h("div", { class: "notice" }, icon("alert"), h("span", { class: "grow" }, "This AI agent will be able to replace a secret's value, not just read it. Most only need Read.")),
    plan.exists
      ? h("p", {}, "It will use ", h("strong", {}, plan.name), ", a policy you already have that gives exactly this access. If you change that policy later, this token's access changes too.")
      : h("p", {}, "Vault gives a token its access through a policy, so this also creates the policy ", h("strong", {}, plan.name), ". It holds only what you picked."),
    h("pre", { class: "diff" }, plan.text.replace(/\n$/, "").split("\n").map((line) => h("div", { class: plan.exists ? "same" : "add" }, (plan.exists ? "  " : "+ ") + line)))],
    submit: async () => {
      const out = await api("/api/token/for-secrets", { grants, plan, ...details });
      document.querySelectorAll("dialog").forEach((d) => d.close());
      showToken(details, (s) => grants[s.location], out); // first, because it can't be shown again
      await reload().catch(fail);
    },
  });
}

/* What to paste to an agent along with its token. AGENT_RULES.md has the same rules for a project's own instructions file. */
function agentText(covered, opens, ends) {
  const shown = covered.slice(0, 25), field = covered.flatMap((s) => s.fields).find((f) => !f.binary), get = field && field.commands[state.shell].get;
  return ["You have a HashiCorp Vault token that opens only these secrets:", "",
    ...shown.flatMap((s) => [`- ${s.location} (${opens(s) === "write" ? "read and write" : "read only"})`, ...s.fields.map((f) => `    ${f.commands[state.shell].get}`)]),
    covered.length > shown.length && `- and ${covered.length - shown.length} more. Ask me for the list if you need it.`, "",
    `Vault is at ${state.data.addr}, so set VAULT_ADDR to that. The token is in VAULT_TOKEN, or I will give it to you. It stops working at ${ends}.`, "",
    ...(get ? ["Use a value without printing it, for example:", state.shell === "bash" ? `    SECRET="$(${get})" ./your-command` : `    $env:SECRET = ${get}; ./your-command; Remove-Item Env:SECRET`, ""] : []),
    ...(covered.some((s) => opens(s) === "write") ? ["To change a value, use vault kv patch. It keeps the secret's other fields, while vault kv put drops them.", ""] : []),
    "Rules:",
    "1. Read a secret only when a step needs it, and tell me which one and why.",
    "2. Never show a secret or the token in chat, command output, code, logs or commit messages.",
    "3. Pass the value straight to the command that needs it, as in the example. If it has to be a file, use a private temporary file outside the project and delete it afterwards.",
    "4. Never save a secret or the token in a project file, a settings file or your memory.",
    "5. If access is refused or something isn't listed here, stop and ask me. Don't look for keys anywhere else.",
    "6. Never ask for or accept an unseal key, a root token or an admin token.",
    "7. When you finish, tell me which secrets you used and what for."].filter((l) => l !== false).join("\n");
}

/* `opens` says what the token allows on a secret: read, write or nothing. */
function showToken({ name, agent }, opens, out) {
  const covered = state.data.servers.flatMap(live).filter(opens), ends = when(Date.now() + out.seconds * 1000);
  const { box, button } = hiddenText(out.token), bash = () => state.shell === "bash";
  const enter = (token) => bash() ? [`export VAULT_ADDR='${state.data.addr}'`, `export VAULT_TOKEN='${token}'`] : [`$env:VAULT_ADDR = "${state.data.addr}"`, `$env:VAULT_TOKEN = "${token}"`];
  const script = (token) => [...enter(token), ...(agent ? [] : [...covered.slice(0, 40).flatMap((s) => s.fields.map((f) => f.commands[state.shell].get)), bash() ? "unset VAULT_TOKEN" : "Remove-Item Env:VAULT_TOKEN"])].join("\n");
  const code = h("pre", {}), rules = h("pre", { class: "rules" }), draw = () => { code.textContent = script("hvs.****************"); rules.textContent = agentText(covered, opens, ends); };
  draw();
  const withToken = h("div", {}, h("button", { type: "button", onclick: () => copy(script(out.token), "Commands, with the token,") }, icon("copy"), "Copy commands with the token"));
  dialog({
    title: `${name} is ready`, wide: true, sticky: true, cancel: null, action: "Done, I've copied it",
    body: [h("p", {}, h("strong", {}, "Copy it now."), ` It isn't saved anywhere and can't be shown again. It expires ${relative(Date.now() + out.seconds * 1000)}, on ${ends}.`),
      out.warnings.map((w) => h("div", { class: "notice" }, icon("alert"), h("span", { class: "grow" }, w))),
      box, h("div", { class: "row wrap" }, h("button", { type: "button", class: "primary", onclick: () => copy(out.token, "Token") }, icon("copy"), "Copy token"), button),
      agent ? [h("div", { class: "row wrap" }, h("h2", {}, "1. Give the agent its token"), shellSwitch(draw)),
        h("p", { class: "soft" }, "Run this in a terminal, then start the agent from that same terminal. The token stays out of the chat."), code, withToken,
        h("h2", {}, "2. Tell it the rules"), h("p", { class: "soft" }, "Paste this into the chat. It holds no secrets and no token."), rules,
        h("div", {}, h("button", { type: "button", onclick: () => copy(rules.textContent, "Rules") }, icon("copy"), "Copy the rules"))]
        : [h("div", { class: "row wrap" }, h("h2", {}, "Read its secrets"), shellSwitch(draw)), code, withToken]],
  });
}

start();
