import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });

const ask = await bb.permissions.asks.request("network-outbound", { what: "fetch the docs", reason: "to read the install guide" });
console.log("asked for:", ask.capability);
console.log("state:", ask.state);
console.log("my open asks:", (await bb.permissions.asks.list()).items.length);
