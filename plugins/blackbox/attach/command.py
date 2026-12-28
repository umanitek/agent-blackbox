"""``blackbox attach`` / ``blackbox detach`` — and the report rows they print.

``blackbox attach`` joins only the agents the operator chooses: the homes named on the
command line, or every discovered agent after ``--all`` or a "yes" at the terminal. Run
bare with no terminal (a script, a pipe), it lists what it found and attaches nothing —
every Hermes profile is its own trust and credential boundary.

``--auto`` / ``--no-auto`` save the operator's answer to "protect every agent added later?"
(``auto_attach``, kept by the dashboard's sweep). It is the ONE writer every installer and
``blackbox setup`` uses, so the Mac/Linux and Windows installers never each write the
config themselves: ``blackbox attach --all --auto`` protects every agent now and later. ``--no-auto`` turns protection
down, so the person confirms it through the engine (``stop_new_agents``, BB-288); while it is off already, it only
saves the answer.

``--refresh`` is for an updater: after the engine's files were replaced, it brings the plugin
copy of each Hermes home that already has one (the named ones, or every one found) in line with
the engine it is run from, compared by content. Exit 0 only when every copy matches.
"""

from __future__ import annotations

import argparse
import dataclasses
import logging
import os
from pathlib import Path
from typing import Any, Callable
from .. import attach
from ..kernel import settings
from ..kernel.display_safety import show_hidden
from ..kernel.protection_stop import command_only
from ..kernel.terminal_question import ask as _ask_terminal
from .coverage import attached_lines

#: What a bare ``blackbox attach`` tells an operator it could not ask.
_HOW_TO_CHOOSE = ("Name the agents to protect:  blackbox attach <hermes-home-or-openclaw-workspace> ...\n"
                  "or protect every one listed:  blackbox attach --all")


def add_attach_parsers(sub: argparse._SubParsersAction) -> None:
    """Register ``blackbox attach`` and ``blackbox detach`` on the CLI's sub-parsers
    (called once by ``cli.setup_cli``); the parsed namespaces go to :func:`cmd_attach`
    and :func:`cmd_detach`. The stored names (``attach_homes``, ``attach_every_agent``)
    are never one Hermes reads before it dispatches (LES-035)."""
    attach_p = sub.add_parser(
        "attach", help="Protect the Hermes homes / OpenClaw workspaces you name (or --all)",
        description="Protect the agents you choose. Name each Hermes home or OpenClaw workspace, or use "
                    "--all for every one on this machine. Run bare on a terminal, it lists them and asks.",
    )
    attach_p.add_argument("attach_homes", nargs="*", metavar="HOME",
                          help="A Hermes home (e.g. ~/.hermes, ~/.hermes/profiles/work) or OpenClaw workspace")
    attach_p.add_argument("--all", dest="attach_every_agent", action="store_true",
                          help="Protect every Hermes home and OpenClaw workspace found on this machine")
    attach_p.add_argument("--dry-run", action="store_true", help="Show what would change; write nothing")
    attach_p.add_argument("--refresh", dest="refresh_copies", action="store_true",
                          help="After an update: bring the plugin copy of each protected Hermes home (the named "
                               "ones, or all) in line with this engine; exit 1 unless every copy matches")
    attach_p.add_argument("--leave-switched-off", dest="attach_leave_off", action="store_true",
                          help="For an automatic run (an installer's): every agent you switched off stays off")
    attach_p.add_argument("--hermes-only", action="store_true", help="Only attach to Hermes homes")
    attach_p.add_argument("--openclaw-only", action="store_true", help="Only attach to OpenClaw workspaces")
    new_agents = attach_p.add_mutually_exclusive_group()
    new_agents.add_argument("--auto", dest="attach_new_agents", action="store_const", const=True, default=None,
                            help="Also protect every Hermes profile and OpenClaw workspace added later (saved)")
    new_agents.add_argument("--no-auto", dest="attach_new_agents", action="store_const", const=False,
                            help="Stop protecting agents added later automatically (asks you to confirm; protected ones stay)")
    attach_p.set_defaults(func=cmd_attach)

    detach_p = sub.add_parser("detach", help="Switch Blackbox off in every Hermes home and OpenClaw workspace",
                              description="Switch Blackbox off in every Hermes home and OpenClaw workspace found. Coding "
                                          "agents keep their hooks. The blackbox command stays; `blackbox attach` undoes it.")
    detach_p.add_argument("--yes", "-y", action="store_true", help="Do not ask")
    detach_p.add_argument("--dry-run", action="store_true", help="Show what would change; write nothing")
    detach_p.add_argument("--remove-files", action="store_true", help="Also delete copied plugin files (not those the blackbox command runs from)")
    detach_p.add_argument("--hermes-only", action="store_true", help="Only detach from Hermes homes")
    detach_p.add_argument("--openclaw-only", action="store_true", help="Only detach from OpenClaw workspaces")
    detach_p.set_defaults(func=cmd_detach)


logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class CodingAgents:
    """The coding agents a person's "protect every agent" covers (BB-171), as the CLI hands them in: ``attach`` may not
    import ``agent_hooks``, so the composing CLI passes two of its calls (Strategy, injected). *rows*: ``agent_hooks.rows``
    (each agent found or hooked, with its state); *protect*: ``(id, True)`` → ``{ok, note}``, protecting WITHOUT re-trusting
    (``set_protection(…, retrust=False)``: a recorded install and interpreter fingerprints are kept, BB-074; the person's
    own Protect on the dashboard re-trusts). Protecting is strengthening: no approval; taking it off stays held there."""

    rows: Callable[[], list[Any]]
    protect: Callable[[str, bool], dict[str, Any]]

    def waiting(self) -> dict[str, str]:
        """``{id: name}`` of the agents found with no hooks of Blackbox's, a switched-off one named so; {} when the agents'
        configs could not be read (logged: attach goes on for the Hermes homes, the installer's step must not fail)."""
        try:
            rows = list(self.rows())
        except Exception:   # health: allow BLE001 -- an agent's config never fails an install's attach
            logger.warning("blackbox attach: the coding agents could not be read", exc_info=True)
            return {}
        return {row.id: row.name + (SWITCHED_OFF if row.state == "off" else "") for row in rows if row.state in _UNHOOKED}

    def hooked(self) -> list[str]:
        """The names of the agents that have Blackbox's hooks. When their configs can not be read it says so by name:
        a detach never claims that none is left."""
        try:
            return [row.name for row in self.rows() if row.state not in _UNHOOKED]
        except Exception:   # health: allow BLE001 -- an agent's config never fails a detach
            logger.warning("blackbox detach: the coding agents could not be read", exc_info=True)
            return ["any coding agent with Blackbox's hooks (they could not be read)"]

    def protect_all(self, waiting: dict[str, str]) -> int:
        """Protect each of *waiting* now, one failure never stopping the next (logged); prints a line each. 0 when every
        one was protected, else 1."""
        failed = 0
        for agent_id, name in waiting.items():
            try:
                row = self.protect(agent_id, True)
            except Exception as exc:   # health: allow BLE001 -- one agent's config must not leave the others unprotected
                logger.warning("blackbox attach: %s could not be protected", agent_id, exc_info=True)
                row = {"ok": False, "note": str(exc)}
            failed += not row.get("ok")
            note = f": {row['note']}" if row.get("note") else ""
            print(f"  {'Protected' if row.get('ok') else '! Could not protect'} {name.removesuffix(SWITCHED_OFF)} (coding agent){note}")
        return 1 if failed else 0


#: The states of ``agent_hooks.rows`` with no hooks of Blackbox's: found and not hooked, or switched off by the person.
_UNHOOKED = frozenset({"available", "off"})
#: How the question names an agent the person switched off (DEC-414: their explicit yes protects it again).
SWITCHED_OFF = " (switched off by you)"


def cmd_attach(args: argparse.Namespace) -> int:
    """Attach the named homes, or every discovered agent on ``--all`` / a terminal "yes".
    Exit 0 when everything asked for is protected (or the operator said no), 1 when a
    named path is not an agent, an attach failed, or there was no terminal to ask on."""
    kinds = {"hermes": not args.openclaw_only, "openclaw": not args.hermes_only}
    named = list(getattr(args, "attach_homes", None) or [])
    coding: CodingAgents | None = getattr(args, "coding_agents", None)
    waiting = coding.waiting() if coding and not named and not (args.openclaw_only or args.hermes_only) else {}
    leave = bool(getattr(args, "attach_leave_off", False))   # an installer's automatic run: only the person's own word re-protects
    if leave:
        waiting = {agent: name for agent, name in waiting.items() if not name.endswith(SWITCHED_OFF)}
    if getattr(args, "refresh_copies", False):
        return _refresh_copies(named)
    if named and args.attach_every_agent:
        print("Name agents OR use --all, not both.")
        return 2
    new_agents = getattr(args, "attach_new_agents", None)
    if new_agents is not None and not args.dry_run and not _save_new_agents(new_agents, getattr(args, "stop_new_agents", None)):
        return 1
    if new_agents is not None and not (named or args.attach_every_agent):
        return 0   # only the setting was asked for
    if named:
        report = attach.attach_named(named, dry_run=args.dry_run, leave_switched_off=leave, **kinds)
    elif args.attach_every_agent or args.dry_run:
        report = attach.attach_all(dry_run=args.dry_run, explicit=True, leave_switched_off=leave, **kinds)
    else:
        choice = _confirm_every_agent(kinds, waiting)
        if choice != "yes":
            return 1 if choice == "no-terminal" else 0
        report = attach.attach_all(explicit=True, leave_switched_off=leave, **kinds)
    code = _print_attach_report(report, dry_run=args.dry_run)
    if coding and waiting and not args.dry_run and (args.attach_every_agent or not named):   # every agent: coding ones too
        code = max(code, coding.protect_all(waiting))
    return code


def _refresh_copies(named: list[str]) -> int:
    """``blackbox attach --refresh``: refresh the *named* Hermes homes' plugin copies, or with no
    name every discovered home that has one. Exit 0 when each copy matches the source, else 1."""
    homes = [Path(name) for name in named] or [
        home for home in attach.discover_hermes_homes(include_managed=True)
        if (home / "plugins" / "blackbox" / "__init__.py").exists()]
    rows = [attach.refresh_hermes(home) for home in homes]
    for row in rows:
        if row.get("error"):
            print(f"  ! {row['target']} (hermes): {row['error']}")
        else:
            print(f"  {'Refreshed' if row.get('copied') else '- already current:'} {row['target']} (hermes)")
    matching = sum(1 for row in rows if row.get("matches"))
    print(f"\n{matching} of {len(rows)} plugin copies match this engine.")
    if rows and matching == len(rows):
        print("Restart any running agent and the dashboard to load the new code.")
    return 0 if matching == len(rows) else 1


def _save_new_agents(protect: bool, stop: Callable[[], bool] | None) -> bool:
    """Save ``auto_attach`` = *protect*. On is written here; off, unless it is off already, only by *stop*
    (``approvals.stop_new_agents``, handed in by the CLI: ``attach`` may not import it), which asks the person.
    Off already, the no is written too, so an upgrade finds an answer and does not ask again (BB-458). WHY not while
    ``BLACKBOX_AUTO_ATTACH`` is set: its value hides a saved yes, which would be turned off without asking."""
    write = protect
    if not protect:
        now = settings.read_settings()   # "starting": the saved settings are not read yet, so its value is only a default
        if now["starting"] or now["auto_attach"]:
            if stop is None or not stop():
                return False
        else:
            write = "BLACKBOX_AUTO_ATTACH" not in os.environ
    result = settings.write_settings({"auto_attach": protect}) if write else {"ok": True}
    if not result.get("ok"):
        print("Could not save the setting: " + "; ".join(result.get("errors") or ["unknown error"]))
        return False
    print("Agents added later are " + ("protected automatically." if protect else "not protected automatically."))
    return True


def _confirm_every_agent(kinds: dict[str, bool], coding: dict[str, str] | None = None) -> str:
    """List every discovered agent — the coding agents waiting (*coding*, ``{id: name}``) too (BB-171) — and ask
    whether to protect the ones not protected yet. Returns ``"yes"``, ``"no"``, ``"nothing-to-do"`` or ``"no-terminal"``."""
    coding = coding or {}
    found = attach.attach_all(dry_run=True, explicit=True, **kinds)
    rows = found.get("hermes", []) + found.get("openclaw", [])
    waiting = [row for row in rows if not row.get("protected")]
    if not rows and not coding:
        print("No Hermes home, OpenClaw workspace or coding agent found on this machine.")
    elif not waiting and not coding:
        print(f"All {len(rows)} agent(s) found are protected.")
    if not waiting and not coding:
        return "nothing-to-do"
    print(f"Found {len(rows) + len(coding)} agent(s):")
    for row in rows:
        print(f"  - {show_hidden(row.get('target'))} ({row.get('kind')}, {_protection_state(row)})")
    for name in coding.values():
        print(f"  - {name.removesuffix(SWITCHED_OFF)} (coding agent, {'switched off by you' if name.endswith(SWITCHED_OFF) else 'not protected'})")
    answer = _ask_terminal(f"Protect the {len(waiting) + len(coding)} not protected yet? [y/N] ")
    if answer is None:
        print("\nNo terminal to ask on, so nothing was changed.\n" + _HOW_TO_CHOOSE)
        return "no-terminal"
    if answer.strip().lower() in {"y", "yes"}:
        return "yes"
    print("Nothing changed.\n" + _HOW_TO_CHOOSE)
    return "no"


def _protection_state(row: dict[str, Any]) -> str:
    if row.get("protected"):
        return "protected"
    if attach.is_declined(str(row.get("kind")), str(row.get("target"))):
        return "switched off by you"
    return "not protected"


def _print_attach_report(report: dict[str, Any], *, dry_run: bool) -> int:
    prefix = "Would protect" if dry_run else "Protected"
    for row in report.get("hermes", []):
        print_hermes_attach_row(row, prefix)
    for row in report.get("openclaw", []):
        print_openclaw_attach_row(row, prefix)
    for row in report.get("left_off", []):
        said = f"is on again, though you switched it off: {show_hidden(row['error'])}" if row.get("error") else "left off, as you switched it off"
        print(f"  {'!' if row.get('error') else '-'} {show_hidden(row['target'])} ({row['kind']}): {said}")
    for path in report.get("unknown", []):
        print(f"  ! {path}: not a Hermes home or OpenClaw workspace — nothing changed")
    count = report.get("count", 0)
    if dry_run:
        print(f"\nDry run: Blackbox would watch {count} agent(s). Nothing was written.")
    else:
        print(f"\nBlackbox is watching {count} agent(s). Restart any running agent to activate.")
    failed = any(row.get("error") or (row.get("ok") is False and not dry_run)
                 for group in ("hermes", "openclaw") for row in report.get(group, []))
    return 1 if failed or report.get("unknown") else 0


def cmd_detach(args: argparse.Namespace) -> int:
    """Detach every agent of the asked kinds after a yes (at the terminal, or ``--yes``), then say what was detached, what
    Blackbox still checks and the way back. Exit 1 when a target failed or there was nobody to ask."""
    kinds = {"hermes": not args.openclaw_only, "openclaw": not args.hermes_only}
    find = getattr(args, "find_coding_agents", None)
    coding = find().hooked() if find else []
    if not args.dry_run and not getattr(args, "yes", False):
        choice = _confirm_detach(attach.detach_all(remove_files=args.remove_files, dry_run=True, **kinds), coding)
        if choice != "yes":
            return 1 if choice == "no-terminal" else 0
    report = attach.detach_all(remove_files=args.remove_files, dry_run=args.dry_run, **kinds)
    note = getattr(args, "note_detached", None)   # audit.protection_log's, handed in by the CLI: attach may not import it
    if note and not args.dry_run:
        note([str(row.get("kind")) for row in _detached(report)], asked=not getattr(args, "yes", False))
    _print_detach_rows(report, dry_run=args.dry_run)
    if args.dry_run:
        print("\nDry run: nothing was detached. Nothing was written.")
    elif _detached(report):
        print("\nBlackbox no longer checks the agents detached above. Restart any of them that is running.\n"
              "Protect them again: blackbox attach --all    Remove Blackbox: blackbox uninstall")
    _print_still_checked(coding, [] if args.dry_run else _attached_now())
    return 1 if any(row.get("error") for row in report.get("hermes", []) + report.get("openclaw", [])) else 0


def _detached(report: dict[str, Any]) -> list[dict[str, Any]]:
    """The rows of a detach *report* that switched something off (or would)."""
    return [row for row in report.get("hermes", []) + report.get("openclaw", [])
            if not row.get("error") and (row.get("removed") or not row.get("already"))]


def _confirm_detach(planned: dict[str, Any], coding: list[str]) -> str:
    """Show what a detach would switch off (*planned*: its dry run) and ask. ``"yes"`` (also when there is nothing to
    ask about), ``"no"`` or ``"no-terminal"``."""
    rows = _detached(planned)
    if not rows:
        return "yes"
    print("Blackbox will stop checking:")
    for row in rows:
        print(f"  - {show_hidden(row.get('target'))} ({row.get('kind')})")
    if coding:
        print(f"It goes on checking {', '.join(coding)}.")
    answer = _ask_terminal(f"Detach Blackbox from {len(rows)} agent(s)? [y/N] ")
    if answer is None:
        print("\nNo terminal to ask on. Nothing changed. Run it at a terminal, or with --yes.")
        return "no-terminal"
    if answer.strip().lower() in {"y", "yes"}:
        return "yes"
    print("Nothing changed.")
    return "no"


def _print_detach_rows(report: dict[str, Any], *, dry_run: bool) -> None:
    prefix = "Would detach" if dry_run else "Detached"
    for row in report.get("hermes", []) + report.get("openclaw", []):
        name = f"{row['target']} ({row.get('kind')})"
        if row.get("error"):
            print(f"  ! {name}: {row['error']}")
        elif row.get("already") and not row.get("removed"):
            print(f"  - {name}: already detached")
        else:
            files = f", files {'would be ' if dry_run else ''}removed" if row.get("removed") else ""
            print(f"  {prefix} {name}{files}" + (f"  note: {row['note']}" if row.get("note") else ""))
    if not _detached(report) and not any(row.get("error") for row in report.get("hermes", []) + report.get("openclaw", [])):
        print("Nothing to detach: Blackbox is attached to no Hermes home or OpenClaw workspace asked for.")


def _attached_now() -> list[str]:
    """Every Hermes home and OpenClaw workspace Blackbox is still attached to (not asked for, or failed)."""
    found = [("hermes", each) for each in attach.discover_hermes_homes()]
    found += [("openclaw", each) for each in attach.discover_openclaw_workspaces()]
    return [f"{target} ({kind})" for kind, target in found if attach.is_attached(kind, target)]


def _print_still_checked(coding: list[str], attached: list[str]) -> None:
    if coding or attached:
        print(f"\nStill checked by Blackbox: {', '.join(coding + attached)}.")
    if coding:
        print("Detach leaves coding agents' hooks in place. Switch one off on the dashboard, under Local agents.")


def print_attached_targets() -> None:
    """``blackbox status``: the Hermes homes and OpenClaw workspaces that load Blackbox (:func:`~.coverage.attached_lines`),
    then the Hermes homes that run Blackbox's command and none of its checks (``command_only``)."""
    hermes = attach.discover_hermes_homes()
    print(*attached_lines((("hermes", hermes), ("openclaw", attach.discover_openclaw_workspaces()))), sep="\n")
    homes = [home for home in hermes if command_only.holds(home)]
    if homes:
        print("  detached (hermes): not checked by Blackbox; protect again with `blackbox attach <home>`")
    for home in homes:
        print(f"      - {home}")


def print_hermes_attach_row(row: dict[str, Any], prefix: str) -> None:
    if row.get("error"):
        print(f"  ! {row['target']} (hermes): {row['error']}")
        return
    if row.get("already") and not row.get("copied"):
        print(f"  - {row['target']} (hermes): already protected")
        return
    bits = []
    if row.get("copied"):
        bits.append("plugin copied")
    if row.get("enabled"):
        bits.append("enabled")
    elif row.get("already"):
        bits.append("already enabled")
    detail = f" ({', '.join(bits)})" if bits else ""
    print(f"  {prefix} {row['target']} (hermes){detail}")


def print_openclaw_attach_row(row: dict[str, Any], prefix: str) -> None:
    if row.get("error"):
        print(f"  ! {row['target']} (openclaw): {row['error']}")
        return
    if row.get("ok") is False:   # switched on in its config, with no plugin to load (BB-215)
        print(f"  ! {row['target']} (openclaw): NOT protected — {row.get('note') or 'OpenClaw does not load Blackbox'}")
        return
    if row.get("already"):
        print(f"  - {row['target']} (openclaw): already protected")
        return
    note = f"  note: {row['note']}" if row.get("note") else ""
    print(f"  {prefix} {row['target']} (openclaw){note}")
