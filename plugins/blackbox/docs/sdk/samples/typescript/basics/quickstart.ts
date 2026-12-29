import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();
const verdict = await bb.check("bash", { command: "cat ~/.ssh/id_rsa" }); // asks about it; nothing is run
console.log(verdict.decision);
for (const finding of verdict.findings ?? []) console.log(`${finding.severity}: ${finding.title}`);
