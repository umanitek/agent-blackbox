import { spawn } from "node:child_process";
import { once } from "node:events";
import { FakeEngine } from "@umanitek/blackbox/testing";

const pageSample = process.argv[2]!;
const engine = await FakeEngine.start();
try {
  const finding = { id: "f-1", category: "fileaccess", severity: "critical", title: "Access to a user-protected path" };
  engine.scriptCheck({ decision: "flag", checked: true, findings: [finding] });
  const child = spawn(process.execPath, [...process.execArgv, pageSample], {
    stdio: "inherit",
    env: { ...process.env, BLACKBOX_HOME: engine.home },
  });
  await once(child, "exit");
} finally {
  await engine.close();
}
