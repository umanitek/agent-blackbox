import { FakeEngine } from "@umanitek/blackbox/testing";

const engine = await FakeEngine.start();
try {
  engine.scriptCheck({ decision: "block", checked: true, message: "Blocked by the test engine." });
  const bb = await engine.connect();
  console.log("check:", (await bb.check("bash", { command: "ls" })).decision);

  engine.holdChanges = true;
  engine.answerHeld = "approved";
  const change = await bb.settings.update({ mode: "audit" });
  console.log("held for the person:", change.approval?.state);
  console.log("after the yes:", (await change.wait({ timeoutMs: 5000 })).value?.mode);

  engine.failNext("settings.get");
  console.log("read, retried once:", (await bb.settings.get()).mode);
} finally {
  await engine.close();
}
