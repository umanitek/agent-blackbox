/**
 * A guarded bot: your own agent, protected by Blackbox with a few lines.
 *
 *   npx tsx guarded_bot.ts "ls -la"                     # runs it, unless Blackbox refuses
 *   npx tsx guarded_bot.ts --fail-closed "make deploy"  # refuse when Blackbox is not running
 *
 * Every command goes through `agent.guard` first: allowed and flagged ones run, a refused one is not run and
 * the bot says why. Blackbox down: the bot fails open (runs) unless `--fail-closed`.
 */

import * as blackbox from "@umanitek/blackbox";

const failClosed = process.argv.includes("--fail-closed");
const command = process.argv.slice(2).filter((arg) => arg !== "--fail-closed")[0] ?? "";

const bb = await blackbox.connect({ asAgent: true });
const agent = bb.agent("demo-bot", { onUnavailable: failClosed ? "block" : "allow" });
const runShell = agent.guard(async (line: string) => `ran: ${line}`, { tool: "bash", describe: (line) => ({ command: line }) });

try {
  console.log(await runShell(command));
} catch (error) {
  if (!(error instanceof blackbox.Blocked)) throw error;
  const verdict = error.verdict as { reason?: string };
  console.log(`refused: ${verdict.reason || error.message}`);
}
process.exit(0);
