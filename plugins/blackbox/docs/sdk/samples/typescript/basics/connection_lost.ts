import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });
const verdict = await bb.check("bash", { command: "ls" });
console.log("decision:", verdict.decision);
console.log("checked:", verdict.checked ? "yes" : "no", "-", verdict.reason);
