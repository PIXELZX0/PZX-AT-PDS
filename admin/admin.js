// Shared by every admin page: login state, XRPC calls, navigation, small UI parts.
const KEY = "pds-admin";
const PAGES = [["/admin", "Overview"], ["/admin/accounts", "Accounts"], ["/admin/invites", "Invite codes"], ["/admin/server", "Server"]];
const SECTION = { "/admin/account": "/admin/accounts", "/admin/new-account": "/admin/accounts" };

export const $ = id => document.getElementById(id);

// Children are always added as text or nodes, never parsed as HTML.
export function el(tag, props = {}, ...kids) {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...kids);
  return e;
}

let authz = "";
try { authz = sessionStorage.getItem(KEY) || ""; } catch {}
export const loggedIn = () => !!authz;

export async function login(password) {
  // the server compares UTF-8 bytes; btoa alone rejects non-Latin passwords
  authz = "Basic " + btoa(String.fromCharCode(...new TextEncoder().encode("admin:" + password)));
  await call("com.pzx.admin.getServerInfo", { stay: true });
  try { sessionStorage.setItem(KEY, authz); } catch {}
}

function logout(back) {
  try { sessionStorage.removeItem(KEY); } catch {}
  location.replace("/admin/login" + (back ? "?next=" + encodeURIComponent(location.pathname + location.search) : ""));
}

export async function call(nsid, { params, body, admin = true, stay = false } = {}) {
  const headers = {};
  if (admin) headers.Authorization = authz;
  if (body) headers["Content-Type"] = "application/json";
  const r = await fetch("/xrpc/" + nsid + (params ? "?" + new URLSearchParams(params) : ""),
    { method: body ? "POST" : "GET", headers, body: body && JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  if (r.ok) return j;
  if (r.status === 401 && admin && !stay) logout(true);
  throw Object.assign(new Error(j.message || "The server answered with HTTP " + r.status), { status: r.status });
}

// ---- messages

export function say(text, secret) {
  const box = el("div", {}, text);
  if (secret) box.append(el("div", { className: "secret" }, el("code", { textContent: secret }), copyButton(secret)));
  $("notice").replaceChildren(box);
  $("notice").scrollIntoView({ block: "nearest" });
}
export function fail(e) {
  $("notice").replaceChildren(el("div", { className: "error" }, e.message));
  $("notice").scrollIntoView({ block: "nearest" });
}

// The clipboard only exists on https and localhost; the code stays selectable otherwise.
export function copyButton(text) {
  const b = el("button", { type: "button", className: "small", textContent: "Copy", hidden: !navigator.clipboard });
  b.onclick = () => navigator.clipboard.writeText(text).then(() => {
    b.textContent = "Copied";
    setTimeout(() => { b.textContent = "Copy"; }, 1500);
  }, fail);
  return b;
}

// Runs fn when the button or form fires, blocking repeats until it's done.
export function on(target, fn) {
  const form = target.tagName === "FORM";
  const button = form ? target.querySelector("button:not([type=button])") : target;
  target.addEventListener(form ? "submit" : "click", async e => {
    e.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    try { await fn(); } catch (err) { fail(err); } finally { button.disabled = false; }
  });
}

// Asks before something destructive. With `type`, that text has to be typed in.
export function ask({ title, text, action, type }) {
  return new Promise(resolve => {
    const ok = el("button", { className: "danger", textContent: action, disabled: !!type });
    const no = el("button", { type: "button", textContent: "Cancel" });
    const form = el("form", {}, el("h2", { textContent: title, id: "ask-title" }), el("p", { textContent: text }));
    if (type) {
      const input = el("input", { id: "ask-type", autocomplete: "off", spellcheck: false, autocapitalize: "none" });
      input.oninput = () => { ok.disabled = input.value.trim() !== type; };
      form.append(el("label", { htmlFor: "ask-type" }, "Type ", el("code", { textContent: type }), " to confirm"), input);
    }
    form.append(el("div", { className: "buttons" }, no, ok));
    const d = el("dialog", {}, form);
    d.setAttribute("aria-labelledby", "ask-title");
    let yes = false;
    form.onsubmit = e => { e.preventDefault(); if (!ok.disabled) { yes = true; d.close(); } };
    no.onclick = () => d.close();
    d.onclose = () => { d.remove(); resolve(yes); };
    document.body.append(d);
    d.showModal();
  });
}

// ---- formatting

export const count = n => n.toLocaleString("en");
export function bytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  for (; n >= 1024 && i < units.length - 1; i++) n /= 1024;
  return (i && n < 10 ? n.toFixed(1) : Math.round(n)) + " " + units[i];
}
export const files = (n, size) => n ? count(n) + (n === 1 ? " file, " : " files, ") + bytes(size) : "None";
// Rows from before creation times were stored come back as 1970.
export function when(iso) {
  const d = new Date(iso);
  if (!(d.getTime() > 0)) return el("span", { className: "off", textContent: "Unknown" });
  return el("time", { dateTime: iso, title: iso, textContent: d.toLocaleString("en", { dateStyle: "medium", timeStyle: "short" }) });
}
export function randomPassword() {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(18)))).replaceAll("+", "a").replaceAll("/", "b");
}

// [[term, text or node], ...] into a <dl>
export function facts(dl, rows) {
  dl.replaceChildren(...rows.map(([k, v]) => el("div", {}, el("dt", { textContent: k }), el("dd", {}, v))));
}
// columns: [heading, class], rows: arrays of cells
export function table(columns, rows) {
  return el("table", {},
    el("thead", {}, el("tr", {}, ...columns.map(([h, cls = ""]) => el("th", { textContent: h, className: cls, scope: "col" })))),
    el("tbody", {}, ...rows.map(r => el("tr", {}, ...r.map((cell, i) => el("td", { className: columns[i][1] || "" }, ...[cell].flat()))))));
}

const status = a => a.active ? "Active" : el("span", { className: "bad", textContent: "Taken down" });
export function accountTable(accounts) {
  return table([["Account"], ["Status"], ["Records", "num wide"], ["Created", "wide"]], accounts.map(a => [
    [el("a", { href: "/admin/account?did=" + encodeURIComponent(a.did), textContent: a.handle }),
      el("small", { textContent: a.email || "No email" })],
    status(a), count(a.records), when(a.createdAt)]));
}
export { status as accountStatus };

// ---- page start: needs a login, draws the navigation, then runs the page

export async function start(fn) {
  if (!authz) return logout(true);
  const here = SECTION[location.pathname] || location.pathname.replace(/\/$/, "");
  const out = el("button", { className: "small", textContent: "Log out", onclick: () => logout(false) });
  const nav = $("nav");
  nav.append(el("strong", { textContent: location.hostname }), el("nav", {}, ...PAGES.map(([href, label]) => {
    const a = el("a", { href, textContent: label });
    if (href === here) a.setAttribute("aria-current", "page");
    return a;
  })), out);
  try { await fn(); } catch (e) { fail(e); }
}
