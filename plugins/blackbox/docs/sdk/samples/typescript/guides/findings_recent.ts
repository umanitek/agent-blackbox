import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

let cursor: string | null = null;
for (;;) {
  const page = await bb.findings.recent({ limit: 2, cursor });
  for (const finding of page.items) console.log(`${finding.severity} (${finding.tier}): ${finding.title}`);
  if (!page.nextCursor) break;
  cursor = page.nextCursor;
}
