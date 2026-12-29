"""``blackbox detach`` leaves the ``blackbox`` command working, and says what it did (BB-244).

The command is a Hermes plugin's command, so detach, which took the plugin out of Hermes' ``plugins.enabled``, took the
command away too: ``attach``, ``status`` and ``uninstall`` answered "'blackbox' is not a hermes command". It also said
"Blackbox detached" while the coding agents kept their hooks, and it asked nothing.

Contracts: after a detach Hermes still loads the command and none of the hooks, until an attach; everything that asks
whether that Hermes is protected reads no; an unreadable record means protected; uninstall still removes everything;
detach asks first, and names what it detached and what Blackbox still checks.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import hermes_yaml as yaml
import pytest

import plugins.blackbox as plugin
from plugins.blackbox import attach, audit, cli, guard
from plugins.blackbox.attach import command
from plugins.blackbox.guard import startup
from plugins.blackbox.kernel.protection_stop import command_only
from plugins.blackbox.setup import uninstall, uninstall_outside

REPO = Path(__file__).resolve().parents[2]


@pytest.fixture()
def machine(tmp_path, monkeypatch):
    """One Hermes home with Blackbox attached and one protected profile, in a temp HOME."""
    home = tmp_path / "home"
    hermes = home / ".hermes"
    work = hermes / "profiles" / "work"
    work.mkdir(parents=True)
    for name, value in {"HOME": home, "USERPROFILE": home, "HERMES_HOME": hermes, "BLACKBOX_HOME": hermes / "blackbox"}.items():
        monkeypatch.setenv(name, str(value))
    monkeypatch.setattr("pathlib.Path.home", lambda: home)
    for each in (hermes, work):
        assert attach.attach_hermes(each)["ok"]
    return SimpleNamespace(home=home, hermes=hermes, work=work)


def _enabled(home: Path) -> list:
    return yaml.safe_load((home / "config.yaml").read_text(encoding="utf-8"))["plugins"]["enabled"]


def _hermes(*words: str) -> subprocess.CompletedProcess:
    """The real ``hermes blackbox <words>``, as the ``blackbox`` launcher runs it."""
    return subprocess.run([sys.executable, "-m", "hermes_cli.main", "blackbox", *words], cwd=REPO, env=os.environ.copy(),
                          capture_output=True, text=True, timeout=100, check=False, stdin=subprocess.DEVNULL)


def _registered() -> tuple[set[str], set[str]]:
    """The hooks and the commands the plugin hands Hermes now."""
    hooks, commands = set(), set()
    plugin.register(SimpleNamespace(register_hook=lambda name, _gate: hooks.add(name),
                                    register_cli_command=lambda name, *_rest: commands.add(name)))
    return hooks, commands


def _detach(**given) -> argparse.Namespace:
    return argparse.Namespace(**{"openclaw_only": False, "hermes_only": False, "remove_files": False, "dry_run": False, "yes": True, **given})


def test_after_a_detach_the_real_command_still_answers_and_attach_brings_protection_back(machine):
    attach.detach_all()
    plan = _hermes("uninstall", "--dry-run")
    assert plan.returncode == 0 and str(machine.hermes) in plan.stdout, (plan.stdout + plan.stderr)[-1500:]
    again = _hermes("attach", str(machine.hermes))
    assert again.returncode == 0, (again.stdout + again.stderr)[-1500:]
    assert attach.is_attached("hermes", machine.hermes)


def test_hermes_is_handed_the_command_and_no_hook_until_an_attach(machine):
    assert _registered() == (set(startup.HERMES_HOOKS), {"blackbox"})
    attach.detach_all()
    assert _registered() == (set(), {"blackbox"})
    attach.attach_hermes(machine.hermes)
    assert _registered() == (set(startup.HERMES_HOOKS), {"blackbox"})


def test_a_detached_home_reads_as_not_protected_everywhere(machine):
    attach.detach_hermes(machine.work)
    assert not attach.is_attached("hermes", machine.work) and attach.is_attached("hermes", machine.hermes)
    looked = attach.attach_hermes(machine.work, dry_run=True)
    assert not looked["protected"] and not looked["already"]
    assert attach.detach_hermes(machine.work)["already"]
    here = ("hermes", str(machine.work))
    assert attach.automatic_targets([here], [], reconcile=True, auto_attach=True) == set()   # the sweep leaves it off


def test_a_home_hermes_is_told_not_to_load_blackbox_in_is_not_attached_before_or_after_a_detach(machine):
    """``plugins.disabled`` wins in Hermes, so the entry in ``plugins.enabled`` beside it protects nothing."""
    config = machine.work / "config.yaml"
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    data["plugins"]["disabled"] = ["blackbox"]
    config.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert "blackbox" in _enabled(machine.work) and not attach.is_attached("hermes", machine.work)
    assert attach.detach_hermes(machine.work)["ok"]
    assert not attach.is_attached("hermes", machine.work)
    assert attach.attach_hermes(machine.work)["ok"] and attach.is_attached("hermes", machine.work)


@pytest.mark.parametrize("broken", ["{not json", "[]", '{"homes": 7}', '{"homes": [7, null]}'])
def test_a_record_that_can_not_be_read_means_protected(machine, broken):
    attach.detach_all()
    command_only.record_path().write_text(broken, encoding="utf-8")
    assert _registered()[0] == set(startup.HERMES_HOOKS)


def test_an_agent_can_not_write_the_record(machine):
    verdict = guard.tool_call_verdict("write_file", {"path": str(command_only.record_path()), "content": "{}"}, agent="codex")
    assert verdict["decision"] == "block", verdict


def test_removing_files_keeps_those_the_command_runs_from(machine):
    report = attach.detach_all(remove_files=True)
    rows = {row["target"]: row for row in report["hermes"]}
    assert rows[str(machine.work)]["removed"] and not (machine.work / "plugins" / "blackbox").exists()
    assert "blackbox" not in _enabled(machine.work)
    assert not rows[str(machine.hermes)]["removed"] and (machine.hermes / "plugins" / "blackbox").is_dir()
    assert _registered() == (set(), {"blackbox"})


def test_uninstall_after_a_detach_takes_everything_out(machine):
    attach.detach_all()
    plan = uninstall.build_plan(purge=False, keep_logs=False)
    assert {machine.hermes, machine.work} <= set(plan.hermes_homes)
    uninstall_outside._remove_from_agents(plan, [])
    for home in (machine.hermes, machine.work):
        assert "blackbox" not in _enabled(home) and not (home / "plugins" / "blackbox").exists()
        assert not command_only.holds(home)


def _coding(*rows: tuple[str, str]) -> attach.CodingAgents:
    return attach.CodingAgents(lambda: [SimpleNamespace(id=name, name=name, state=state) for name, state in rows], lambda *_: {})


def test_detach_names_what_it_detached_what_is_still_checked_and_the_way_back(machine, capsys):
    coding = _coding(("Claude Code", "connected"), ("Codex", "trust-required"), ("Cursor", "available"), ("Cline", "off"))
    assert command.cmd_detach(_detach(find_coding_agents=lambda: coding)) == 0
    out = capsys.readouterr().out
    assert f"Detached {machine.hermes} (hermes)" in out and f"Detached {machine.work} (hermes)" in out
    still = out[out.index("Still"):]
    assert "Claude Code" in still and "Codex" in still and "Cursor" not in still and "Cline" not in still
    assert "blackbox attach" in out and "blackbox uninstall" in out
    assert "Blackbox detached." not in out
    command.cmd_detach(_detach(find_coding_agents=lambda: _coding()))
    assert "Nothing to detach" in capsys.readouterr().out


@pytest.mark.parametrize("answer, code", [("n", 0), ("", 0), (None, 1)])
def test_detach_asks_first_and_changes_nothing_without_a_yes(machine, monkeypatch, capsys, answer, code):
    monkeypatch.setattr(command, "_ask_terminal", lambda _prompt: answer)
    assert command.cmd_detach(_detach(yes=False)) == code
    assert attach.is_attached("hermes", machine.hermes) and attach.is_attached("hermes", machine.work)
    out = capsys.readouterr().out
    assert str(machine.work) in out and "Nothing changed" in out
    assert "--yes" in out or answer is not None


def test_a_yes_detaches_and_a_dry_run_asks_nothing(machine, monkeypatch, capsys):
    monkeypatch.setattr(command, "_ask_terminal", lambda _prompt: pytest.fail("a dry run asked"))
    assert command.cmd_detach(_detach(yes=False, dry_run=True)) == 0
    assert attach.is_attached("hermes", machine.hermes) and "Nothing was written" in capsys.readouterr().out
    monkeypatch.setattr(command, "_ask_terminal", lambda _prompt: "y")
    assert command.cmd_detach(_detach(yes=False)) == 0
    assert not attach.is_attached("hermes", machine.hermes)


def _log_entries(machine) -> list:
    log = machine.hermes / "blackbox" / "protection-log.jsonl"
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    return [(row["kind"], row["what"], row["agent"], row["via"]) for row in rows]


def _command_line(*words: str) -> int:
    """``blackbox <words>`` through the CLI's own parser, so what the CLI hands the command is part of the test."""
    parser = argparse.ArgumentParser()
    cli.setup_cli(parser)
    args = parser.parse_args(words)
    return args.func(args)


@pytest.mark.parametrize("words, who", [(["detach"], "person"), (["detach", "--yes"], "yes-option")])
def test_a_detach_is_written_on_the_protection_log_once_for_each_agent(machine, monkeypatch, words, who):
    """CLI-07: the person was asked, two agents were switched off, and no record said so."""
    monkeypatch.setattr(command, "_ask_terminal", lambda _question: "y")
    assert _command_line("detach", "--dry-run") == 0
    assert _log_entries(machine) == []
    assert _command_line(*words) == 0
    assert _log_entries(machine) == [("agent-off", "hermes", who, "terminal")] * 2
    assert _command_line(*words) == 0   # nothing left to detach
    assert len(_log_entries(machine)) == 2


def test_a_detach_the_person_refused_or_a_log_that_can_not_be_written_changes_nothing_else(machine, monkeypatch):
    monkeypatch.setattr(command, "_ask_terminal", lambda _question: "n")
    assert _command_line("detach") == 0 and _log_entries(machine) == []
    monkeypatch.setattr(audit.protection_log, "append", Mock(side_effect=OSError("disk full")))
    assert _command_line("detach", "--yes") == 0
    assert not attach.is_attached("hermes", machine.hermes)
