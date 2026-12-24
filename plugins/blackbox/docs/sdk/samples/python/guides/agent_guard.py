import blackbox
from blackbox import errors

bb = blackbox.connect(as_agent=True)
agent = bb.agent("my-bot")


@agent.guard(tool="bash")
def run_shell(command: str) -> str:
    return f"ran: {command}"


try:
    print(run_shell("rm -rf build"))
except errors.Blocked as refused:
    print("Refused:", refused.message)
