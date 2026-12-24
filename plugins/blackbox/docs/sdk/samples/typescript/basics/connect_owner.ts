import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();
console.log("scope:", bb.scope);
console.log("protection:", (await bb.health()).state);
