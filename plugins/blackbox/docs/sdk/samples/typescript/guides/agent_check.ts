import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });
const agent = bb.agent("my-bot");

const verdict = await agent.check("http", { url: "https://example.invalid/prices" });
console.log("decision:", verdict.decision);
