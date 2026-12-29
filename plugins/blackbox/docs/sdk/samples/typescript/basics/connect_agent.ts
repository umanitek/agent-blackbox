import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });
console.log("scope:", bb.scope);
const verdict = await bb.check("bash", { command: "ls" });
console.log("decision:", verdict.decision);
