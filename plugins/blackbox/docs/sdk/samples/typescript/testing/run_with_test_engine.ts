import { spawn } from "node:child_process";
import { once } from "node:events";
import { FakeEngine } from "@umanitek/blackbox/testing";

const pageSample = process.argv[2]!;
const engine = await FakeEngine.start();
try {
  engine.scriptCheck({ decision: "block", checked: true, message: "Blocked: this downloads a script and runs it straight away." });
  const child = spawn(process.execPath, [...process.execArgv, pageSample], {
    stdio: "inherit",
    env: { ...process.env, BLACKBOX_HOME: engine.home },
  });
  await once(child, "exit");
} finally {
  await engine.close();
}
