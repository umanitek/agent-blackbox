// A change v1 holds for the person (428), confirmed after the client's own time limit has passed
// (test_blackbox_dashboard_v1_client_timeout). It loads approvals.js as the page does (it wraps fetch) and the page's
// v1 client (v1_page_loader.mjs); the approval is given elsewhere (the dialog's poll sees "approved") only after the
// request's 50 ms limit, and the engine applies the resent change. Prints what the client answered.
import { register } from "node:module";
import { readFileSync } from "node:fs";
import vm from "node:vm";

register(new URL("./v1_page_loader.mjs", import.meta.url));
const element = () => ({ style: {}, setAttribute() {}, append() {}, appendChild() {}, remove() {}, focus() {} });
globalThis.window = globalThis;
globalThis.document = { createElement: element, body: element() };
globalThis.location = { origin: "http://127.0.0.1:9700" };
const realSetInterval = globalThis.setInterval;
globalThis.setInterval = (callback) => realSetInterval(callback, 120);   // the approval arrives after the 50 ms limit
let sent = 0;
globalThis.fetch = async (path, init = {}) => {
  const url = String(path);
  const answer = (status, body) => new Response(JSON.stringify(body), { status, headers: { "X-Request-Id": "r-1" } });
  if (url.startsWith("/api/session")) return answer(200, { token: "t" });
  if (url.startsWith("/api/approvals/")) return answer(200, { state: "approved" });
  if (init.signal && init.signal.aborted) throw new DOMException("The operation was aborted.", "AbortError");
  sent += 1;
  return sent === 1 ? answer(428, { approval: { id: "a-1", reasons: ["Protection goes off for this agent"] } })
                    : answer(200, { applied: true, record: { id: "x" } });
};
vm.runInThisContext(readFileSync(new URL("../../plugins/blackbox/dashboard/static/approvals.js", import.meta.url), "utf-8"));
const { requester } = await import("/v1-client.js");
try {
  const done = await requester.request("POST", "/api/v1/agents/x/protection", { body: { on: false }, timeoutMs: 50 });
  console.log(JSON.stringify({ status: done.status, body: done.body }));
} catch (error) {
  console.log(JSON.stringify({ error: String(error && (error.name || error.message)) }));
}
process.exit(0);
