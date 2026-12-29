import * as blackbox from "@umanitek/blackbox";

if (process.argv.includes("--register")) { // once, from your own terminal
  const owner = await blackbox.connect();
  const first = await owner.agent("my-bot").check("bash", { command: "ls" });
  console.log(first.checked ? "registered" : `not registered: ${first.reason}`);
  process.exit();
}

const bb = await blackbox.connect({ asAgent: true });
const agent = bb.agent("my-bot");

const runShell = agent.guard((command: string) => `ran: ${command}`, {
  tool: "bash",
  describe: (command) => ({ command }),
});

try {
  console.log(await runShell("rm -rf build"));
} catch (error) {
  if (!(error instanceof blackbox.Blocked)) throw error;
  console.log("Refused:", error.message);
}
