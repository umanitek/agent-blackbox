import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

for (const shield of (await bb.shields.list()).items) {
  const state = shield.enabled ? "on" : "off";
  const action = shield.blocking ? "blocks" : "records only";
  console.log(`${shield.name}: ${state}, ${action}`);
}
