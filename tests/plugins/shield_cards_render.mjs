// Draws shields.js's cards, banners, events window and Settings groups in Node with a small DOM stand-in (no browser, no server), the
// page's v1 client answered LIVE by the test: every request the page sends is written to stdout as one line
//   REQ {"method", "path", "headers", "body"}  (path with its query; body: the parsed JSON, or null)
// and its answer read back from stdin as one line {"status", "body"}. /api/session is a request like any other.
//
//   node tests/plugins/shield_cards_render.mjs <shields.js> <index.html> <steps.json>
//   steps: [{"click": [attribute, value]}            a click on the drawn element with that attribute (value "" = any)
//           {"call": [name, ...args]}                 shieldsUI[name](...args), its answer kept in "calls"
//           {"refresh": true}                         shieldsUI.refresh()
//           {"edit": [shield, field, text]}           text typed into that shield's lines box (an input event)
//           {"tick": [shield, field, option, on]}     that checkbox (option null: the field's own) ticked or not
//           {"dialog": button text}]                  that button of the dialog approvals.js opened, pressed
//   "call" takes a dotted name ("settings.save"); an answer that is a promise is kept as what it resolves to
//   ({"rejected": message} when it fails; still a promise when it never settled).
//   each step runs once every request before it has its answer.
//   -> last line: OUT {"banners": html, "cards": html, "overlay": html, "settings": html (#set-shields),
//                      "text": {banners, cards, overlay, settings, dialog}, "calls": [...], "toasts": [[text, kind], ...],
//                      "posted": [[url, body], ...] (deps.postJSON), "errors": [...]}
// The v1 loader is the page's one /v1-loader.js and index.html's `function v1()`, run in the page's context: shields.js is
// mounted as index.html mounts it, with that v1 and index.html's esc and shortWhen. The page's /approvals.js runs
// first, as index.html loads it: it wraps fetch, so a held change (428) opens its dialog.
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import vm from "node:vm";
import { register } from "node:module";

register(new URL("./v1_page_loader.mjs", import.meta.url));
const DYNAMIC = { importModuleDynamically: vm.constants.USE_MAIN_CONTEXT_DEFAULT_LOADER };
const [scriptPath, indexPath, stepsPath] = process.argv.slice(2);
const steps = JSON.parse(readFileSync(stepsPath, "utf8"));

// ---------- the answers, from the test over stdin ----------
const waiting = [];
createInterface({ input: process.stdin }).on("line", (line) => { const next = waiting.shift(); if (next) next(JSON.parse(line)); });
let inflight = 0;
function ask(method, path, headers, body) {
  inflight++;
  return new Promise((resolve) => {
    waiting.push((answer) => { inflight--; resolve(answer); });
    process.stdout.write("REQ " + JSON.stringify({ method, path, headers, body }) + "\n");
  });
}
function response(status, json) {
  const text = json === null || json === undefined ? "" : JSON.stringify(json);
  return { ok: status < 400, status, json: () => Promise.resolve(json), text: () => Promise.resolve(text),
           headers: { get: () => "" }, clone: () => response(status, json) };
}
async function fetch(path, options = {}) {
  const answer = await ask(options.method || "GET", String(path), options.headers || {},
                           options.body === undefined ? null : JSON.parse(options.body));
  return response(answer.status, answer.body);
}

// ---------- a small DOM: markup parsed into elements, attribute selectors ----------
const VOID = new Set(["img", "input", "br", "hr", "meta", "link"]);
const decode = (text) => String(text).replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'")
  .replace(/&#10005;/g, "✕").replace(/&hellip;/g, "…").replace(/&amp;/g, "&");
const encode = (text) => String(text).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
class Text { constructor(raw) { this.raw = raw; this.parentNode = null; } get textContent() { return decode(this.raw); } html() { return this.raw; } }
class Element {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.attributes = {}; this.children = []; this.parentNode = null;
                     this.hidden = false; this.className = ""; this.disabled = false; this.title = ""; this.checked = false; this.value = "";
                     const props = {}; this.style = { setProperty: (name, value) => { props[name] = value; }, props }; }
  setAttribute(name, value) { if (name === "class") this.className = String(value); else this.attributes[name] = String(value); }
  getAttribute(name) { return name === "class" ? this.className : name in this.attributes ? this.attributes[name] : null; }
  appendChild(child) { child.parentNode = this; this.children.push(child); return child; }
  append(...nodes) { nodes.forEach((node) => this.appendChild(node)); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((child) => child !== this); }
  get textContent() { return this.children.map((child) => child.textContent).join(""); }
  set textContent(value) { this.children = []; this.appendChild(new Text(encode(value))); }
  get innerHTML() { return this.children.map((child) => child.html()).join(""); }
  set innerHTML(markup) { this.children = []; parse(String(markup)).forEach((node) => this.appendChild(node)); }
  insertAdjacentHTML(_where, markup) { parse(String(markup)).forEach((node) => this.appendChild(node)); }   // "beforeend" only
  html() {
    const attrs = Object.entries(this.attributes).map(([k, v]) => ` ${k}="${encode(v)}"`).join("") +
      (this.className ? ` class="${encode(this.className)}"` : "") + (this.hidden ? " hidden" : "") + (this.disabled ? " disabled" : "") + (this.checked ? " checked" : "");
    const tag = this.tagName.toLowerCase();
    return VOID.has(tag) ? `<${tag}${attrs} />` : `<${tag}${attrs}>${this.innerHTML}</${tag}>`;
  }
  visibleText() { return this.hidden ? "" : this.children.map((child) => (child instanceof Element ? child.visibleText() : child.textContent)).join(" "); }
  matches(selector) {
    const hit = /^\[([\w-]+)(?:="([^"]*)")?\]$/.exec(selector);
    if (!hit) throw new Error("selector not supported here: " + selector);
    const value = this.getAttribute(hit[1]);
    return value !== null && (hit[2] === undefined || value === hit[2]);
  }
  querySelectorAll(selector) {
    const found = [];
    const walk = (node) => node.children.forEach((child) => { if (child instanceof Element) { if (child.matches(selector)) found.push(child); walk(child); } });
    walk(this);
    return found;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  closest(selector) { for (let node = this; node instanceof Element; node = node.parentNode) if (node.matches(selector)) return node; return null; }
  focus() { document.activeElement = this; }
  scrollIntoView() {}
  addEventListener() {}
}
function parse(markup) {
  const root = new Element("#root");
  let at = root;
  const token = /<!--[\s\S]*?-->|<\/([a-zA-Z][\w-]*)\s*>|<([a-zA-Z][\w-]*)((?:\s+[^\s=/>]+(?:\s*=\s*(?:"[^"]*"|'[^']*'))?)*)\s*(\/?)>|([^<]+|<)/g;
  for (const m of markup.matchAll(token)) {
    if (m[1]) { for (let node = at; node !== root; node = node.parentNode) if (node.tagName === m[1].toUpperCase()) { at = node.parentNode; break; } }
    else if (m[2]) {
      const el = new Element(m[2]);
      for (const a of (m[3] || "").matchAll(/([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'))?/g)) {
        const value = decode(a[2] !== undefined ? a[2] : a[3] !== undefined ? a[3] : "");
        if (a[1] === "hidden") el.hidden = true; else if (a[1] === "disabled") el.disabled = true;
        else if (a[1] === "checked") el.checked = true; else el.setAttribute(a[1], value);
      }
      at.appendChild(el);
      if (!m[4] && !VOID.has(m[2].toLowerCase())) at = el;
    } else if (m[5]) at.appendChild(new Text(m[5]));
  }
  root.children.forEach((child) => { child.parentNode = null; });
  return root.children;
}

const body = new Element("body");
const hosts = {};
for (const id of ["shield-banners", "shield-cards", "set-shields"]) { hosts[id] = body.appendChild(new Element("div")); hosts[id].setAttribute("id", id); }
const listeners = {};
const document = {
  body, activeElement: null,
  getElementById: (id) => body.querySelector(`[id="${id}"]`),
  querySelector: (selector) => body.querySelector(selector), querySelectorAll: (selector) => body.querySelectorAll(selector),
  createElement: (tag) => new Element(tag),
  addEventListener: (type, handler) => { (listeners[type] = listeners[type] || []).push(handler); },
};

// ---------- the page: index.html's v1 loader, esc and shortWhen, then shields.js mounted ----------
function block(page, start) {   // one declaration of index.html's inline script (as agent_views_render.mjs reads it)
  const at = page.indexOf(start);
  if (at < 0) throw new Error(`not in the page: ${start}`);
  if (start.startsWith("var ")) return page.slice(at, at + /;[ \t]*(\/\/[^\n]*)?\n/.exec(page.slice(at)).index + 1);
  let depth = 0;
  for (let i = page.indexOf("{", at); i < page.length; i++) {
    if (page[i] === "{") depth++;
    else if (page[i] === "}" && --depth === 0) return page.slice(at, i + 1);
  }
  throw new Error(`unbalanced: ${start}`);
}
const toasts = [], posted = [], errors = [], calls = [];
const store = {};
const context = {
  window: {}, document, console, Promise, Date, Math, Number, String, Array, Object, JSON, RegExp, Error, isNaN,
  localStorage: { getItem: (key) => (key in store ? store[key] : null), setItem: (key, value) => { store[key] = String(value); } },
  setTimeout: (run) => setTimeout(run, 0), clearTimeout() {}, setInterval() {}, clearInterval() {}, fetch,
};
context.window = context;
// The v1 client runs in Node's own realm (v1_page_loader.mjs): it sends through the page's fetch as it is at each call,
// so approvals.js's wrapper sees its requests too.
globalThis.fetch = (...request) => context.fetch(...request);
globalThis.location = { origin: "http://127.0.0.1:9712", hash: "", pathname: "/", search: "" };
vm.createContext(context);
vm.runInContext(readFileSync(new URL("../../plugins/blackbox/dashboard/static/approvals.js", import.meta.url), "utf8"), context,
                { filename: "approvals.js", ...DYNAMIC });
const page = readFileSync(indexPath, "utf8");
vm.runInContext(readFileSync(new URL("../../plugins/blackbox/dashboard/static/v1_loader.js", import.meta.url), "utf8"), context,
                { filename: "v1_loader.js", ...DYNAMIC });
const prelude = ["function v1() {", "function esc(s) {", "function shortWhen(ts) {", "var READ_ONLY_VIEW_MESSAGE = "]
  .map((start) => block(page, start)).join("\n");
context.__posted = posted;
context.__toasts = toasts;
// deps.getJSON and deps.postJSON only record (never answer): the cards, events and Engage go through v1.
vm.runInContext(prelude + `
  var shieldsUI, __deps = {
    esc: esc, v1: v1, shortWhen: shortWhen, openSettings: function () {}, lockScroll: function () {}, unlockScroll: function () {},
    onSettingsChange: function () {}, toast: function (text, kind) { __toasts.push([text, kind]); },
    readOnlyText: function () { return READ_ONLY_VIEW_MESSAGE; },   // as index.html mounts it
    postJSON: function (url, body) { __posted.push([url, body]); return new Promise(function () {}); },
    getJSON: function (url) { __posted.push(["GET " + url, null]); return new Promise(function () {}); }
  };`, context, { filename: "index.html", ...DYNAMIC });
try { vm.runInContext(readFileSync(scriptPath, "utf8") + "\nshieldsUI = window.BlackboxShields.mount(__deps);", context, { filename: scriptPath, ...DYNAMIC }); }
catch (error) { errors.push(String(error && error.stack)); }

// Settled: no request waits for its answer, for a few turns of the event loop (the bearer is derived with crypto.subtle).
async function settle() {
  for (let quiet = 0; quiet < 15;) { await new Promise((resolve) => setTimeout(resolve, 2)); quiet = inflight ? 0 : quiet + 1; }
}
await settle();
// The settings input an edit step names: [data-shield-id] + [data-field] (+ [data-option]).
function settingsInput(shield, field, option) {
  return body.querySelectorAll(`[data-shield-id="${shield}"]`).find((el) => el.getAttribute("data-field") === field &&
    (option == null ? el.getAttribute("data-option") === null : el.getAttribute("data-option") === option)) || null;
}
function fire(type, target) { (listeners[type] || []).forEach((handler) => handler({ target, stopPropagation() {} })); }
function keep(answer) {   // a promise is kept as what it resolves to, in its place in "calls"
  const at = calls.length;
  calls.push(answer);
  if (answer && typeof answer.then === "function") {
    answer.then((value) => { calls[at] = value === undefined ? null : value; },
                (error) => { calls[at] = { rejected: String(error && error.message) }; });
  }
}
for (const step of steps) {
  try {
    if (step.click) {
      const [attribute, value] = step.click;
      const target = body.querySelector(value ? `[${attribute}="${value}"]` : `[${attribute}]`);
      if (!target) errors.push("nothing to click: " + JSON.stringify(step.click));
      else (listeners.click || []).forEach((handler) => handler({ target, stopPropagation() {} }));
    } else if (step.call) {
      const [name, ...args] = step.call;
      const path = name.split("."), method = path.pop();
      const owner = path.reduce((at, key) => at[key], context.shieldsUI);
      keep(owner[method](...args));
    } else if (step.edit || step.tick) {
      const [shield, field, ...rest] = step.edit || step.tick;
      const input = settingsInput(shield, field, step.tick ? rest[0] : null);
      if (!input) errors.push("no such settings input: " + JSON.stringify(step.edit || step.tick));
      else if (step.edit) { input.value = rest[0]; fire("input", input); }
      else { input.checked = rest[1] === true; fire("change", input); }
    } else if (step.dialog) {
      const button = body.querySelectorAll("[role]").filter((el) => el.getAttribute("role") === "dialog").flatMap(walkAll)
        .find((el) => el.tagName === "BUTTON" && el.textContent === step.dialog);
      if (!button || typeof button.onclick !== "function") errors.push("no dialog button: " + step.dialog);
      else await button.onclick();
    } else if (step.refresh) {
      context.shieldsUI.refresh();
    }
  } catch (error) { errors.push(String(error && error.stack)); }
  await settle();
}
function walkAll(node) { return node.children.filter((c) => c instanceof Element).flatMap((c) => [c, ...walkAll(c)]); }
const overlay = body.children.find((node) => node.className === "wev-overlay") || null;
const flat = (text) => text.replace(/\s+/g, " ").trim();
const dialogs = body.children.filter((node) => node instanceof Element && node.getAttribute("role") === "dialog");
const out = { banners: hosts["shield-banners"].innerHTML, cards: hosts["shield-cards"].innerHTML, overlay: overlay ? overlay.html() : "",
              settings: hosts["set-shields"].innerHTML,
              text: { banners: flat(hosts["shield-banners"].visibleText()), cards: flat(hosts["shield-cards"].visibleText()),
                      overlay: overlay ? flat(overlay.visibleText()) : "", settings: flat(hosts["set-shields"].visibleText()),
                      dialog: flat(dialogs.map((dialog) => dialog.visibleText()).join(" ")) },
              calls, toasts, posted, errors };
// WHY exit once written: the v1 client's abort timers stay pending in Node's own realm.
process.stdout.write("OUT " + JSON.stringify(out) + "\n", () => process.exit(0));
