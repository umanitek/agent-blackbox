// Draws the core dashboard's agent views (dashboard/static/agent_*.js) in Node with a minimal
// DOM stand-in — no browser, no server: fetch answers from a fixture of REAL core API answers.
//
//   node tests/plugins/agent_views_render.mjs <fixture.json>
//   fixture: {"scripts": [paths], "answers": [[path prefix, JSON answer], ...], "hash": "#agents/...",
//             "hold": [path prefix, ...]}   — a held path's fetch never answers (the page while it waits)
//   the longest matching prefix answers; /api/session answers a token (the v1 client derives its bearer from it)
//   "sequence": {path prefix: [[status, JSON answer], ...]} answers that path in turn (the last one again), before "answers"
// The dashboard page's own inline code (index.html) is run the same way, by the functions it is made of:
//   "index": {"file": <index.html>, "blocks": ["function name(", "var NAME", ...], "prelude": "<stand-ins it calls>"},
//   "elements": [[tag, id], ...] (made in the body), "checks": {"<data-i>": true|false} (a checkbox the page drew with
//   innerHTML, as the person set it), "run": [statement | ["click", button text], ...] (each in turn, then settled),
//   "show": [id, ...] -> "shown": {id: {"text", "className", "disabled"}}; "missing": the blocks the page did not have
// The pages' ES modules (`/v1-client.js` and the SDK core it imports) run in Node's own realm through
// v1_page_loader.mjs, answered by the same fetch.
//   -> stdout: {"root": <outline of #agent-instances-root>, "page": <outline of the page window>,
//               "coverage": <outline of #agent-coverage-root (agent_coverage.js's bar)>, "toast": <#toast's text>,
//               "shown": {...}, "fetched": [paths], "posted": [[path, JSON body], ...], "errors": [...]}
// An outline line is "<indent>tag.class.class[href=…] text" — the text each element holds itself.
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { register } from "node:module";

register(new URL("./v1_page_loader.mjs", import.meta.url));
const DYNAMIC = { importModuleDynamically: vm.constants.USE_MAIN_CONTEXT_DEFAULT_LOADER };

const fixture = JSON.parse(readFileSync(process.argv[2], "utf8"));

class Element {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attributes = {}; this.className = ""; this.hidden = false;
                     this.listeners = {}; this.ownText = ""; this.style = {}; this.dataset = {}; this.parentNode = null; }
  get childNodes() { return this.children; }
  get textContent() { return this.ownText + this.children.map((child) => child.textContent).join(""); }
  set textContent(value) { this.children = []; this.ownText = String(value); }
  get innerHTML() { return this.textContent; }
  set innerHTML(value) { this.children = []; this.ownText = String(value); }   // the pages only ever clear with it
  appendChild(child) { child.parentNode = this; this.children.push(child); return child; }
  replaceChildren(...nodes) { this.children = []; this.ownText = ""; nodes.forEach((node) => this.appendChild(node)); }
  replaceWith(node) { const siblings = this.parentNode.children; node.parentNode = this.parentNode; siblings[siblings.indexOf(this)] = node; }
  setAttribute(name, value) { this.attributes[name] = String(value); if (name === "id") this.id = String(value); }
  getAttribute(name) { return name in this.attributes ? this.attributes[name] : null; }
  addEventListener(type, handler) { (this.listeners[type] = this.listeners[type] || []).push(handler); }
  removeEventListener() {}
  click() { const event = { target: this, preventDefault() {} };
            if (this.onclick) this.onclick(event);
            (this.listeners.click || []).forEach((handler) => handler(event)); }
  append(...nodes) { nodes.forEach((node) => this.appendChild(node)); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((child) => child !== this); }
  focus() {}
  get classList() {
    const names = () => this.className.split(/\s+/).filter(Boolean);
    return { contains: (name) => names().includes(name),
             add: (name) => { if (!names().includes(name)) this.className = names().concat(name).join(" "); },
             remove: (name) => { this.className = names().filter((each) => each !== name).join(" "); },
             toggle: (name, on) => { const want = on === undefined ? !names().includes(name) : !!on;
                                     this.className = names().filter((each) => each !== name).concat(want ? [name] : []).join(" "); } };
  }
  get elements() { const out = []; const walk = (node) => node.children.forEach((child) => { if (child.name) out.push(child); walk(child); }); walk(this); return out; }
  find(test) { if (test(this)) return this; for (const child of this.children) { const hit = child.find(test); if (hit) return hit; } return null; }
}

function outline(node, depth = 0) {
  if (!node) return [];
  const classes = node.className ? "." + node.className.split(/\s+/).filter(Boolean).join(".") : "";
  const link = node.href ? `[href=${node.href}]` : "";
  const flags = (node.hidden ? "[hidden]" : "") + (node.disabled ? "[disabled]" : "");
  const line = "  ".repeat(depth) + node.tagName.toLowerCase() + classes + link + flags + (node.ownText ? " " + node.ownText : "");
  return [line].concat(...node.children.map((child) => outline(child, depth + 1)));
}

const body = new Element("body");
const root = body.appendChild(new Element("div"));
root.setAttribute("id", "agent-instances-root");
root.hidden = true;
const coverage = body.appendChild(new Element("div"));
coverage.setAttribute("id", "agent-coverage-root");
coverage.hidden = true;
const toast = body.appendChild(new Element("div"));
toast.setAttribute("id", "toast");
const documentListeners = {};
const document = {
  body, head: new Element("head"), readyState: "loading", hidden: false,   // scripts run while the page parses, as at the end of <body>
  createElement: (tag) => new Element(tag),
  createTextNode: (text) => { const node = new Element("#text"); node.ownText = String(text); return node; },
  getElementById: (id) => body.find((node) => node.id === id),
  querySelectorAll: (selector) => drawnInputs(selector),
  addEventListener: (type, handler) => { (documentListeners[type] = documentListeners[type] || []).push(handler); },
  removeEventListener() {},
};
for (const [tag, id] of fixture.elements || []) body.appendChild(new Element(tag)).setAttribute("id", id);
// The checkboxes a page drew as markup (innerHTML is kept as text here): each <input> of class *selector*, checked as
// it was drawn unless the fixture's "checks" sets it by its data-i.
function drawnInputs(selector) {
  const wanted = selector.replace(/^\./, ""), inputs = [];
  const walk = (node) => {
    for (const tag of node.ownText.match(/<input\b[^>]*>/g) || []) {
      const attributes = Object.fromEntries([...tag.matchAll(/([\w-]+)="([^"]*)"/g)].map((pair) => [pair[1], pair[2]]));
      if (!(attributes.class || "").split(/\s+/).includes(wanted)) continue;
      const index = attributes["data-i"];
      const checked = fixture.checks && index in fixture.checks ? !!fixture.checks[index] : /\schecked\b/.test(tag);
      inputs.push({ checked, getAttribute: (name) => (name in attributes ? attributes[name] : null) });
    }
    node.children.forEach(walk);
  };
  walk(body);
  return inputs;
}
const fetched = [], posted = [], errors = [], missing = [];
const sequences = Object.fromEntries(Object.entries(fixture.sequence || {}).map(([prefix, list]) => [prefix, list.slice()]));
const location = { hash: fixture.hash || "", pathname: "/", search: "" };
const windowListeners = {};
const context = {
  document, location, URLSearchParams, console, Promise, Date, Math, Number, String, Array, Object, JSON, RegExp, Error, isNaN,
  history: { replaceState: (_state, _title, url) => { location.hash = String(url).includes("#") ? String(url).slice(String(url).indexOf("#")) : ""; } },
  setTimeout() {}, clearTimeout() {}, setInterval() {}, clearInterval() {},
  addEventListener: (type, handler) => { (windowListeners[type] = windowListeners[type] || []).push(handler); },
  fetch: (path, options = {}) => {
    fetched.push(path);
    if (options.method === "POST") posted.push([path, options.body === undefined ? null : JSON.parse(options.body)]);
    if ((fixture.hold || []).some((prefix) => path.startsWith(prefix))) return new Promise(() => {});
    const turn = Object.keys(sequences).filter((prefix) => path.startsWith(prefix)).sort((a, b) => b.length - a.length)[0];
    if (turn) { const [status, json] = sequences[turn].length > 1 ? sequences[turn].shift() : sequences[turn][0]; return answer(status, json); }
    if (path === "/api/session") return answer(200, { token: "t" });
    const hit = fixture.answers.filter(([prefix]) => path.startsWith(prefix)).sort((a, b) => b[0].length - a[0].length)[0];
    return hit ? answer(200, hit[1]) : answer(404, {});
  },
};
/** One declaration of the page's inline script: a `function name(` to its closing brace, a `var` to its statement's end. */
function block(page, start) {
  const at = page.indexOf(start);
  if (at < 0) throw new Error(`not in the page: ${start}`);
  if (start.startsWith("var ")) {
    const end = /;[ \t]*(\/\/[^\n]*)?\n/.exec(page.slice(at));
    return page.slice(at, at + end.index + 1);
  }
  let depth = 0;
  for (let i = page.indexOf("{", at); i < page.length; i++) {
    if (page[i] === "{") depth++;
    else if (page[i] === "}" && --depth === 0) {
      const close = /^\)+;?/.exec(page.slice(i + 1));   // a handler handed to a call: `x.on("click", function () {…});`
      return page.slice(at, i + 1 + (close ? close[0].length : 0));
    }
  }
  throw new Error(`unbalanced: ${start}`);
}
function response(status, json) {
  return { ok: status < 400, status, json: () => Promise.resolve(json), text: () => Promise.resolve(JSON.stringify(json)),
           headers: { get: () => "" }, clone: () => response(status, json) };
}
function answer(status, json) { return Promise.resolve(response(status, json)); }
context.window = context;
vm.createContext(context);
// The modules the pages import (the v1 client) run in Node's own realm: the same fetch answers them — the page's
// fetch as it is at each call, so a script that wraps it (approvals.js) sees the v1 client's requests too.
globalThis.fetch = (...request) => context.fetch(...request);
globalThis.location = { origin: "http://127.0.0.1:9700", hash: location.hash, pathname: "/", search: "" };
// index.html loads the one v1 loader (/v1-loader.js) before every script that reads the v1 client: here too.
const LOADER = new URL("../../plugins/blackbox/dashboard/static/v1_loader.js", import.meta.url);
for (const script of [LOADER, ...fixture.scripts]) {
  try { vm.runInContext(readFileSync(script, "utf8"), context, { filename: String(script), ...DYNAMIC }); } catch (error) { errors.push(String(error && error.stack)); }
}
if (fixture.index) {
  const page = readFileSync(fixture.index.file, "utf8");
  const source = [fixture.index.prelude || ""];
  for (const start of fixture.index.blocks) {
    try { source.push(block(page, start)); } catch (error) { missing.push(start); }   // a page without it (an older one)
  }
  try { vm.runInContext(source.join("\n"), context, { filename: "index.html", ...DYNAMIC }); } catch (error) { errors.push(String(error && error.stack)); }
}
document.readyState = "interactive";
(documentListeners.DOMContentLoaded || []).forEach((handler) => handler());
// Real timers: the v1 client derives its bearer with crypto.subtle, which settles on Node's own queue.
// Settled once 40 ticks in a row asked nothing new (at most 2,000): WHY not a fixed 40 — on a loaded machine a chain
// of requests (a held change, its confirmation, the same change again) can outlast it.
const settle = async () => {
  for (let i = 0, quiet = 0, seen = fetched.length; i < 2000 && quiet < 40; i++) {
    await new Promise((resolve) => setTimeout(resolve, 1));
    quiet = fetched.length === seen ? quiet + 1 : 0;
    seen = fetched.length;
  }
};
await settle();
for (const click of fixture.clicks || []) {   // [text of a button] — e.g. "Show more"
  const button = body.find((node) => node.tagName === "BUTTON" && node.ownText === click && !node.hidden);
  if (button) button.click(); else errors.push("no button " + click);
  await settle();
}
for (const step of fixture.run || []) {   // a statement, or ["click", text of a button] (one a script drew meanwhile)
  if (Array.isArray(step)) {
    const button = body.find((node) => node.tagName === "BUTTON" && node.ownText === step[1] && !node.hidden);
    if (button) button.click(); else errors.push("no button " + step[1]);
  } else {
    try { vm.runInContext(step, context, { filename: "run", ...DYNAMIC }); } catch (error) { errors.push(String(error && error.stack)); }
  }
  await settle();
}
const shown = Object.fromEntries((fixture.show || []).map((id) => {
  const node = document.getElementById(id);
  return [id, node ? { text: node.textContent, className: node.className, disabled: !!node.disabled } : null];
}));
const page = body.find((node) => (node.className || "").includes("ai-view"));
// WHY exit once written: a held v1 request keeps the client's 10 s abort timer pending in Node's own realm.
process.stdout.write(JSON.stringify({ root: outline(root), page: page && !page.hidden ? outline(page) : [],
                                      coverage: coverage.hidden ? [] : outline(coverage), toast: toast.textContent, shown,
                                      missing, fetched, posted, errors }),
                     () => process.exit(0));
