/**
 * A guarded bot: your own agent, protected by Blackbox with a few lines.
 *
 *   npx tsx guarded_bot.ts --register                   # once, first, from your own terminal: registers its name
 *   npx tsx guarded_bot.ts "ls -la"                     # runs it, unless Blackbox refuses
 *   npx tsx guarded_bot.ts --fail-closed "make deploy"  # refuse when Blackbox is not running
 *
 * Every command goes through `agent.guard` first: allowed and flagged ones run, a refused one is not run and
 * the bot says why. Blackbox down: the bot fails open (runs) unless `--fail-closed`.
 *
 * Until its name is registered, every command is refused. The bot does it itself, with the owner's client: a name
 * belongs to the program and script file that registered it, so no other script can do it for the bot.
 */

import * as blackbox from "@umanitek/blackbox";

const NAME = "demo-bot";

if (process.argv.includes("--register")) {
  // The first check under the name with the owner's client registers it for this file.
  const owner = await blackbox.connect();
  const first = await owner.agent(NAME).check("bash", { command: "ls" });
  console.log(first.checked ? "registered" : `not registered: ${first.reason}`);
  process.exit(0);
}

const failClosed = process.argv.includes("--fail-closed");
const command = process.argv.slice(2).filter((arg) => arg !== "--fail-closed")[0] ?? "";

const bb = await blackbox.connect({ asAgent: true });
const agent = bb.agent(NAME, { onUnavailable: failClosed ? "block" : "allow" });
const runShell = agent.guard(async (line: string) => `ran: ${line}`, { tool: "bash", describe: (line) => ({ command: line }) });

try {
  console.log(await runShell(command));
} catch (error) {
  if (!(error instanceof blackbox.Blocked)) throw error;
  const verdict = error.verdict as { reason?: string };
  console.log(`refused: ${verdict.reason || error.message}`);
}
process.exit(0);
