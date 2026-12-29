import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });
if (!bb.running) console.log("Blackbox is not running.");
console.log("protection:", (await bb.health()).state);

const verdict = await bb.check("bash", { command: "ls" });
console.log("decision:", verdict.decision, verdict.checked ? "(checked)" : "(not checked)");

const strict = await bb.check("bash", { command: "ls" }, { onUnavailable: "block" });
console.log("fail-closed decision:", strict.decision);
