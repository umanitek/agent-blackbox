"""A guarded bot: your own agent, protected by Blackbox with a few lines.

    python guarded_bot.py "ls -la"                   # runs it, unless Blackbox refuses
    python guarded_bot.py --fail-closed "make deploy"  # refuse when Blackbox is not running

Every command goes through ``@agent.guard`` first: allowed and flagged ones run, a refused one is not run
and the bot says why. Blackbox down: the bot fails open (runs) unless ``--fail-closed``.
"""

import argparse

import blackbox
from blackbox.errors import Blocked


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("command")
    parser.add_argument("--fail-closed", action="store_true", help="refuse when Blackbox is not running")
    args = parser.parse_args()

    bb = blackbox.connect(as_agent=True)
    agent = bb.agent("demo-bot", on_unavailable="block" if args.fail_closed else "allow")

    @agent.guard(tool="bash")
    def run_shell(command: str) -> str:
        return f"ran: {command}"      # a real bot would run it here (subprocess.run(...))

    try:
        print(run_shell(args.command))
    except Blocked as refused:
        print(f"refused: {refused.verdict.reason or refused.message}")


if __name__ == "__main__":
    main()
