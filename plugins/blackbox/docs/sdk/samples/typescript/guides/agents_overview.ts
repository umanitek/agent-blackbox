import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

for (const agent of (await bb.agents.list()).items) {
  console.log(`${agent.name}: ${agent.protected ? "protected" : "not protected"}`);
}
for (const session of (await bb.agents.sessions.list()).items) {
  console.log(`running now: ${session.agent} in ${session.project}`);
}
for (const row of (await bb.agents.coverage()).items) console.log(`${row.name} hooks: ${row.state}`);
