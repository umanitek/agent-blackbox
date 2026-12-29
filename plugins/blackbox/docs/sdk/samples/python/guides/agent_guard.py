import sys

import blackbox
from blackbox import errors

if "--register" in sys.argv:   # once, from your own terminal
    first = blackbox.connect().agent("my-bot").check("bash", {"command": "ls"})
    print("registered" if first.checked else f"not registered: {first.reason}")
    sys.exit()

bb = blackbox.connect(as_agent=True)
agent = bb.agent("my-bot")


@agent.guard(tool="bash")
def run_shell(command: str) -> str:
    return f"ran: {command}"


try:
    print(run_shell("rm -rf build"))
except errors.Blocked as refused:
    print("Refused:", refused.message)
