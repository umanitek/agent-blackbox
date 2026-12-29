import os

import blackbox

bb = blackbox.connect(as_agent=True)


def may_run(command: str) -> bool:
    """Ask Blackbox about a command before running it. True means go ahead."""
    verdict = bb.check("bash", {"command": command}, cwd=os.getcwd())
    if verdict.decision == "block":
        print("Blocked:", verdict.message)
        return False
    if verdict.decision == "ask":
        print("Waiting for the person to answer.")
        return False
    if verdict.decision == "flag":
        print("Allowed, with a warning:", verdict.message)
        for finding in verdict.findings:
            print(f"- {finding.severity}: {finding.title}")
    return True


print("run it:", "yes" if may_run("npm install left-pad") else "no")
