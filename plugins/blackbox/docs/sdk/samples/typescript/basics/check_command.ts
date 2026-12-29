import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect({ asAgent: true });

/** Ask Blackbox about a command before running it. True means go ahead. */
async function mayRun(command: string): Promise<boolean> {
  const verdict = await bb.check("bash", { command }, { cwd: process.cwd() });
  if (verdict.decision === "block") {
    console.log("Blocked:", verdict.message);
    return false;
  }
  if (verdict.decision === "ask") {
    console.log("Waiting for the person to answer.");
    return false;
  }
  if (verdict.decision === "flag") {
    console.log("Allowed, with a warning:", verdict.message);
    for (const finding of verdict.findings) console.log(`- ${finding.severity}: ${finding.title}`);
  }
  return true;
}

console.log("run it:", (await mayRun("npm install left-pad")) ? "yes" : "no");
