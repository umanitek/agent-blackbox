// Draws shields.js's Settings groups and its Protected-files rows for a settings view, in Node,
// with a minimal DOM stand-in (no browser, no server): what the page would put in #set-shields.
//
//   node tests/plugins/shields_settings_render.mjs <shields.js> <view.json> [<edit.json>: {id, field, value} typed into a lines box first,
//                                                                          or {remove: {id, index}}: that Remove button clicked]
//   -> stdout: {"settings": "<html of #set-shields>", "pathRows": "<html>", "payload": {what Save posts unchanged},
//               "posted": [{url, body}, …] (what a click sent)}
import { readFileSync } from "node:fs";
import vm from "node:vm";

const [scriptPath, viewPath, editPath] = process.argv.slice(2);
const heard = {};
const hosts = {};
function element() {
  return { innerHTML: "", hidden: false, className: "", style: {}, setAttribute() {}, getAttribute() { return null; },
           querySelector() { return element(); }, querySelectorAll() { return []; }, insertAdjacentHTML() {},
           appendChild() {}, addEventListener() {} };
}
const document = {
  body: element(),
  getElementById(id) { return (hosts[id] = hosts[id] || element()); },
  querySelector() { return null; }, querySelectorAll() { return []; },
  createElement() { return element(); }, addEventListener(name, run) { (heard[name] = heard[name] || []).push(run); },
};
const context = { window: {}, document, localStorage: { getItem() { return null; }, setItem() {} },
                  setTimeout() {}, setInterval() {}, clearTimeout() {}, console };
vm.createContext(context);
vm.runInContext(readFileSync(scriptPath, "utf8"), context);
const esc = (text) => String(text == null ? "" : text).replace(/&/g, "&amp;").replace(/</g, "&lt;")
  .replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
const never = () => new Promise(() => {});
const posted = [];
const ui = context.window.BlackboxShields.mount({ esc, getJSON: never, postJSON(url, body) { posted.push({ url, body }); return never(); }, toast() {}, shortWhen() { return ""; },
                                                  openSettings() {}, lockScroll() {}, unlockScroll() {}, onSettingsChange() {} });
ui.settings.load(JSON.parse(readFileSync(viewPath, "utf8")));
ui.settings.render();
const edit = editPath ? JSON.parse(readFileSync(editPath, "utf8")) : null;
if (edit && edit.remove) {
  const attrs = { "data-unread-shield": edit.remove.id, "data-unread-index": String(edit.remove.index) };
  const button = { ...element(), disabled: false, getAttribute(name) { return attrs[name] || null; } };
  (heard.click || []).forEach((run) => run({ target: { closest(selector) { return selector === "[data-unread-shield]" ? button : null; } } }));
} else if (edit) {
  const target = { ...element(), tagName: "TEXTAREA", value: edit.value, closest() { return element(); },
                   getAttribute(name) { return { "data-shield-id": edit.id, "data-field": edit.field }[name] || null; } };
  (heard.input || []).forEach((run) => run({ target }));
}
const settingsHTML = document.getElementById("set-shields").innerHTML;
const rows = ui.settings.pathRows();
process.stdout.write(JSON.stringify({ settings: settingsHTML, pathRows: rows, payload: ui.settings.payload(), posted }));
