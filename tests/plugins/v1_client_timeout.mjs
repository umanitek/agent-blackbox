// The page's v1 client: how long it lets each request run before it gives up (test_blackbox_dashboard_v1_client_timeout).
// It loads /v1-client.js as the page does (v1_page_loader.mjs), answers every fetch at once, and prints the timeout each
// request armed — a live long-poll (`wait`) first, then a plain read.
import { register } from "node:module";

register(new URL("./v1_page_loader.mjs", import.meta.url));
const armed = [];
const realSetTimeout = globalThis.setTimeout;
globalThis.setTimeout = (callback, ms) => { armed.push(ms); return realSetTimeout(() => {}, 0); };   // never aborts
globalThis.location = { origin: "http://127.0.0.1:9700" };
globalThis.fetch = async (path) => {
  if (String(path).startsWith("/api/session")) return new Response(JSON.stringify({ token: "t" }), { status: 200 });
  return new Response(JSON.stringify({ items: [], next_cursor: null }), { status: 200 });
};
const { requester } = await import("/v1-client.js");
await requester.request("GET", "/api/v1/agents/instances", { query: { state: "live", wait: 3600 } });   // beyond the engine's bound
await requester.request("GET", "/api/v1/agents/instances", { query: { state: "live", cursor: "5", wait: 25 } });
await requester.request("GET", "/api/v1/agents", {});
console.log(JSON.stringify(armed));
