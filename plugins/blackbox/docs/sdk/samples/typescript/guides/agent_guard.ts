import * as blackbox from "@umanitek/blackbox";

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
