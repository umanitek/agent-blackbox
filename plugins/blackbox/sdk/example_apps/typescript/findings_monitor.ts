/**
 * A live findings monitor: prints every finding Blackbox makes, as it happens.
 *
 *   npm install plugins/blackbox/sdk/typescript     # or: npm install @umanitek/blackbox, once published
 *   npx tsx findings_monitor.ts                       # Ctrl-C to stop; --max N stops after N findings
 *
 * It follows the engine's events from "now", fetches each new finding and prints one line. If the engine goes
 * away it waits and resumes from the same place; if events were lost meanwhile it says so (a gap).
 */

import * as blackbox from "@umanitek/blackbox";

const at = process.argv.indexOf("--max");
const max = at > 0 ? Number(process.argv[at + 1]) : 0;

const bb = await blackbox.connect();
let start: string | null = "now";
try {   // where "now" is, taken before saying we watch: nothing that comes after is missed
  start = (await bb.events.read({ cursor: "now" })).nextCursor;
} catch (error) {
  if (!(error instanceof blackbox.EngineUnavailable)) throw error;
  console.log("Blackbox is not running yet; waiting for it.");
}
console.log("watching for findings");
let seen = 0;
for await (const event of bb.events.stream({ cursor: start, kinds: ["finding"] })) {
  if (event.kind === "gap") { console.log(`some events could not be read (${event.gap_from} to ${event.gap_to})`); continue; }
  const finding = await bb.findings.get(event.ref ?? "");
  console.log(`${finding.severity.padStart(8)}  ${(finding.tier ?? "").padEnd(9)}  ${finding.title ?? ""}`);
  seen += 1;
  if (max && seen >= max) break;
}
process.exit(0);
