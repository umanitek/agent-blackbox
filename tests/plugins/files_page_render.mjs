// Draws a shield's page (File Shield's shields/files/page/files.html, Network Shield's network.html) in Node with a
// minimal DOM stand-in — no browser, no server: its inline page script runs against fetch answers from a fixture of
// REAL API answers, and every POST is recorded.
//
//   node tests/plugins/files_page_render.mjs <page.html> <fixture.json>
//   fixture: {"answers": [[url suffix, JSON answer], ...], "post": {url suffix: [status, JSON answer]},
//             "clicks": [[host element id, button text], ...], "hosts": [element id, ...] (default: the permissions card's)}
//   a "post" entry may instead be a list of [status, JSON answer] given in turn (the last one again): a held change
//   (428), then the same change sent again once confirmed. "type": [[input id, value], ...] then "submit": [form id, ...]
//   run after the first draw, before the clicks. Host "body" is the page's body (a dialog approvals.js opens).
//   "run_intervals": true runs each setInterval callback once after the first draw (the page's next poll).
// The page's /approvals.js runs as the page loads it (it wraps fetch: a 428 opens its dialog).
//   -> stdout: {"hosts": {id: outline}, "posts": [[name, body], ...], "gets": [url, ...], "errors": [...]}
// An outline line is "<indent>tag.class text" — the text each element holds itself.
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { register } from "node:module";

// The permissions card loads its data module by address (`/permission-card-v1.js`, DEC-302): resolved to the tree.
register(new URL("./v1_page_loader.mjs", import.meta.url));
const DYNAMIC = { importModuleDynamically: vm.constants.USE_MAIN_CONTEXT_DEFAULT_LOADER };

const [htmlPath, fixturePath] = process.argv.slice(2);
const fixture = JSON.parse(readFileSync(fixturePath, "utf8"));
const html = readFileSync(htmlPath, "utf8");

class Element {
  constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attributes = {}; this.className = ""; this.listeners = {};
                     this.ownText = ""; this.style = {}; this.value = ""; this.parentNode = null; }
  get textContent() { return this.ownText + this.children.map((child) => child.textContent).join(""); }
  set textContent(value) { this.children = []; this.ownText = String(value); }
  appendChild(child) { child.parentNode = this; this.children.push(child); return child; }
  append(...nodes) { nodes.forEach((node) => this.appendChild(node)); }
  remove() { if (this.parentNode) this.parentNode.children = this.parentNode.children.filter((child) => child !== this); }
  focus() {}
  setAttribute(name, value) { this.attributes[name] = String(value); }
  addEventListener(type, handler) { (this.listeners[type] = this.listeners[type] || []).push(handler); }
  click() { const event = { target: this, preventDefault() {} };
            if (this.onclick) this.onclick(event);
            (this.listeners.click || []).forEach((handler) => handler(event)); }
  submit() { (this.listeners.submit || []).forEach((handler) => handler({ target: this, preventDefault() {} })); }
  find(test) { if (test(this)) return this; for (const child of this.children) { const hit = child.find(test); if (hit) return hit; } return null; }
}
function outline(node, depth = 0) {
  if (!node) return [];
  const classes = node.className ? "." + node.className.split(/\s+/).filter(Boolean).join(".") : "";
  const line = "  ".repeat(depth) + node.tagName.toLowerCase() + classes + (node.ownText ? " " + node.ownText : "");
  return [line].concat(...node.children.map((child) => outline(child, depth + 1)));
}
const hosts = {};
for (const match of html.matchAll(/<(\w+)[^>]*\sid="([^"]+)"[^>]*>/g)) { const node = new Element(match[1]); node.id = match[2]; hosts[match[2]] = node; }
hosts.body = new Element("body");
const document = { body: hosts.body, getElementById: (id) => hosts[id] || null, createElement: (tag) => new Element(tag),
                   createTextNode: (text) => { const node = new Element("#text"); node.ownText = String(text); return node; } };
const posts = [], gets = [], errors = [];
const response = (status, json) => ({ ok: status < 400, status, json: () => Promise.resolve(json), clone: () => response(status, json),
                                     text: () => Promise.resolve(JSON.stringify(json)), headers: { get: () => "" } });
const answer = (status, json) => Promise.resolve(response(status, json));
const turns = {};   // how many times each in-turn "post" entry was answered
const intervals = [];   // the page's polls (run once on "run_intervals")
// A v1 change is recorded by its path (/api/v1/permissions/clear); File Shield's own by its name, as before.
const nameOf = (url) => (url.startsWith("/api/v1/") ? url.split("?")[0] : url.split("/").pop());
const context = {
  encodeURIComponent, document, console, Promise, Date, Math, Number, String, Array, Object, JSON,
  setInterval(callback) { intervals.push(callback); }, setTimeout() {},
  clearInterval() {},
  fetch: (url, options) => {
    if (url.endsWith("/api/session")) return answer(200, { token: "t" });
    if (options && options.method === "POST") {
      const name = nameOf(url);
      posts.push([name, JSON.parse(options.body)]);
      const given = (fixture.post || {})[name] || [200, {}];
      const inTurn = Array.isArray(given[0]);
      const at = inTurn ? Math.min((turns[name] = (turns[name] || 0) + 1) - 1, given.length - 1) : 0;
      const [status, json] = inTurn ? given[at] : given;
      return answer(status, json);
    }
    gets.push(url);
    const hit = fixture.answers.find(([suffix]) => url.endsWith(suffix) || url.split("?")[0].endsWith(suffix));
    return hit ? answer(200, hit[1]) : answer(404, {});
  },
};
context.window = context;
vm.createContext(context);
// The modules the page imports (the card's v1 data, the v1 client) run in Node's own realm: the same fetch answers them
// — the page's fetch as it is at each call, so approvals.js's wrapper sees the v1 client's requests too.
globalThis.fetch = (...request) => context.fetch(...request);
globalThis.location = { origin: "http://127.0.0.1:9700", search: "", hash: "" };
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((match) => match[1]);
// The dashboard's shared scripts the page loads by address (the permission card), from the tree.
const STATIC = new URL("../../plugins/blackbox/dashboard/static/", import.meta.url);
const SHARED = { "/permission-card.js": "permission_card.js", "/approvals.js": "approvals.js", "/v1-loader.js": "v1_loader.js" };
for (const match of html.matchAll(/<script src="([^"]+)"><\/script>/g)) {
  if (SHARED[match[1]]) vm.runInContext(readFileSync(new URL(SHARED[match[1]], STATIC), "utf8"), context, DYNAMIC);
}
try { vm.runInContext(scripts[scripts.length - 1], context, DYNAMIC); } catch (error) { errors.push(String(error && error.stack)); }
// Real timers: the v1 client derives its bearer with crypto.subtle, which settles on Node's own queue.
// Settled once 40 ticks in a row asked nothing new (at most 2,000): a held change, its confirmation and the same
// change again are a chain of requests.
const settle = async () => {
  for (let i = 0, quiet = 0, seen = gets.length + posts.length; i < 2000 && quiet < 40; i++) {
    await new Promise((resolve) => setTimeout(resolve, 1));
    quiet = gets.length + posts.length === seen ? quiet + 1 : 0;
    seen = gets.length + posts.length;
  }
};
await settle();
if (fixture.run_intervals) {
  intervals.forEach((callback) => { try { callback(); } catch (error) { errors.push(String(error && error.stack)); } });
  await settle();
}
for (const [inputId, value] of fixture.type || []) { if (hosts[inputId]) hosts[inputId].value = value; else errors.push(`no input #${inputId}`); }
for (const formId of fixture.submit || []) {
  if (hosts[formId]) hosts[formId].submit(); else errors.push(`no form #${formId}`);
  await settle();
}
for (const [hostId, text] of fixture.clicks || []) {
  const button = hosts[hostId] && hosts[hostId].find((node) => node.tagName === "BUTTON" && node.ownText === text);
  if (button) button.click(); else errors.push(`no button ${text} in #${hostId}`);
  await settle();
}
const wanted = fixture.hosts || ["permissions", "permission-restart", "permission-rules", "permission-never", "permissions-note"];
// WHY exit once written: a v1 request's abort timer may still be pending in Node's own realm.
process.stdout.write(JSON.stringify({ hosts: Object.fromEntries(wanted.map((id) => [id, outline(hosts[id])])), posts, gets, errors }),
                     () => process.exit(0));
