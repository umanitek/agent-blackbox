"""A guarded bot: your own agent, protected by Blackbox with a few lines.

    python guarded_bot.py --register                # once, first, from your own terminal: registers its name
    python guarded_bot.py "ls -la"                   # runs it, unless Blackbox refuses
    python guarded_bot.py --fail-closed "make deploy"  # refuse when Blackbox is not running

Every command goes through ``@agent.guard`` first: allowed and flagged ones run, a refused one is not run
and the bot says why. Blackbox down: the bot fails open (runs) unless ``--fail-closed``.

Until its name is registered, every command is refused. The bot does it itself, with the owner's client: a name
belongs to the program and script file that registered it, so no other script can do it for the bot.
"""

import argparse

import blackbox
from blackbox.errors import Blocked

NAME = "demo-bot"


def register() -> None:
    """The first check under the name with the owner's client registers it for this file."""
    first = blackbox.connect().agent(NAME).check("bash", {"command": "ls"})
    print("registered" if first.checked else f"not registered: {first.reason}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command", nargs="?")
    parser.add_argument("--register", action="store_true", help="register the bot's name, once")
    parser.add_argument("--fail-closed", action="store_true", help="refuse when Blackbox is not running")
    args = parser.parse_args()
    if args.register:
        return register()
    if args.command is None:
        parser.error("name a command to run")

    bb = blackbox.connect(as_agent=True)
    agent = bb.agent(NAME, on_unavailable="block" if args.fail_closed else "allow")

    @agent.guard(tool="bash")
    def run_shell(command: str) -> str:
        return f"ran: {command}"      # a real bot would run it here (subprocess.run(...))

    try:
        print(run_shell(args.command))
    except Blocked as refused:
        print(f"refused: {refused.verdict.reason or refused.message}")


if __name__ == "__main__":
    main()
