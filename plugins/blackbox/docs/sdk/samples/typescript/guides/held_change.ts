import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

let change = await bb.settings.update({ mode: "audit" });
if (change.applied) {
  console.log("applied at once");
} else {
  console.log("waiting for the person:", change.approval?.summary);
  change = await change.wait({ timeoutMs: 120_000 });
  console.log("after their yes, mode is:", change.value?.mode);
}
