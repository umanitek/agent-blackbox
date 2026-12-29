// The OpenClaw bridge's reading of an OSV answer (integrations/openclaw/src/osv.ts `lookup`), for
// test_blackbox_osv_worst_severity: reads a JSON list of OSV answers on stdin, serves each through a stand-in
// `fetch`, prints [{advisoryId, severity} | null] as JSON. Run with tsx: signing.ts, which osv.ts reaches through quads.ts,
// has syntax Node's own type stripping refuses.
import { readFileSync } from "node:fs";

const { lookup } = await import("../../integrations/openclaw/src/osv.ts");
const hits = [];
for (const [index, answer] of JSON.parse(readFileSync(0, "utf8")).entries()) {
  globalThis.fetch = async () => ({ ok: true, json: async () => answer });
  hits.push(await lookup("npm", `package-${index}`, "1.0.0"));   // a name of its own: the lookup remembers answers
}
console.log(JSON.stringify(hits));
