"""``blackbox uninstall`` tells a Hermes the person installed from one Blackbox's installer set up (BB-472, BB-471).

The install list holds more than Hermes (a telemetry id, a cache, lines in a shell startup file), and any of it made
uninstall say that Blackbox had set Hermes up. A "yes" then skipped the step that takes the plugin out of the Hermes
that stayed: Blackbox loaded again at its next start and made its files anew. Contracts:

* with the person's own Hermes the question is not asked and nothing says that Blackbox set it up;
* the plugin is taken out of every Hermes home that stays on disk, whatever was answered or asked for;
* with the installer's Hermes the question says what goes with it, only a "yes" (or ``--remove-host``) removes it, and
  ``--yes`` alone never does;
* a Hermes that carries Blackbox among its own plugins has it switched off, with an empty install list too (BB-INSTALL-030:
  1.5.0 wrote none), and one that does not is given no entry;
* what is shown before anything changes names all that ``--remove-host`` deletes, and promises nothing that goes.

The real command runs, in a temporary home; the services, sudo and Hermes itself are fakes that record.
"""

from __future__ import annotations

import argparse
import dataclasses
import shutil
from pathlib import Path

import pytest

from plugins.blackbox.kernel import yaml_files
from plugins.blackbox.setup import uninstall, uninstall_outside
from plugins.blackbox.setup.platform import macos as platform_macos

BLOCK = "\n# added while Blackbox was installed\nexport ADDED=1\n"
THEIRS = {".hermes/notes.md": "my notes\n", ".hermes/skills/mine/SKILL.md": "my skill\n", ".hermes/sessions/one.json": "{}\n",
          ".zshrc": "alias ll='ls -la'\n"}
WHAT_GOES = "your notes, skills, sessions and settings"


class Machine:
    """A home with Hermes and Blackbox in it, and what an uninstall ran and printed."""

    def __init__(self, home: Path) -> None:
        self.home, self.hermes = home, home / ".hermes"
        self.questions: list[str] = []
        self.plugin_removed: list[str] = []
        self.said = ""

    def write(self, name: str, text: str) -> None:
        (self.home / name).parent.mkdir(parents=True, exist_ok=True)
        (self.home / name).write_text(text, encoding="utf-8")

    def install(self, *listed: str) -> None:
        """Blackbox put into this Hermes by Hermes itself; *listed*: the install list's own lines."""
        for name, text in THEIRS.items():
            self.write(name, text)
        self.write(".hermes/config.yaml", "plugins:\n  enabled:\n    - blackbox\n")
        self.write(".hermes/plugins/.install-metadata.json", '{"blackbox": {}}')
        self.write(".hermes/plugins/blackbox/plugin.yaml", "name: blackbox\n")
        self.write(".config/openui/telemetry.json", "{}")
        self.write(".zshrc", THEIRS[".zshrc"] + BLOCK)
        self.write(".hermes/blackbox/install-manifest/blocks/one", BLOCK)
        rows = [f"host\t{self.home}/{name}" for name in (".config/openui/telemetry.json", *listed)]
        self.write(".hermes/blackbox/install-manifest/manifest.tsv", "\n".join([*rows, f"host-append\t{self.home}/.zshrc\tone"]) + "\n")
        self.write(".hermes/blackbox/install-manifest/installed-at", "")

    def set_up_hermes(self) -> None:
        """The checkout Blackbox's installer runs Hermes from, with the command that leads into it."""
        self.write("agent-blackbox/hermes_cli/__init__.py", "")
        self.write("agent-blackbox/venv/bin/hermes", "#!/bin/sh\n")
        (self.home / ".local" / "bin").mkdir(parents=True)
        (self.home / ".local" / "bin" / "hermes").symlink_to(self.home / "agent-blackbox" / "venv" / "bin" / "hermes")

    def ran(self, command) -> int:
        if list(command)[-3:] == ["plugins", "remove", "blackbox"]:
            home = next(part.split("=", 1)[1] for part in command if part.startswith("HERMES_HOME="))
            assert Path(home).is_dir(), "Hermes was asked to act in a home that is gone"
            self.plugin_removed.append(home)
        return 0

    def theirs_stay(self) -> bool:
        return all((self.home / name).is_file() for name in THEIRS)


@pytest.fixture
def machine(tmp_path, monkeypatch, capsys):
    home = (tmp_path / "user").resolve()
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.delenv("BLACKBOX_DKG_HOME", raising=False)
    monkeypatch.setattr(uninstall, "os_platform", platform_macos)
    monkeypatch.setenv("HERMES_BUNDLED_PLUGINS", str(tmp_path / "bundled"))   # the running Hermes's own plugins: no Blackbox
    made = Machine(home)
    build, execute = uninstall.build_plan, uninstall.execute
    monkeypatch.setattr(uninstall, "build_plan", lambda **asked: dataclasses.replace(
        build(homes=[made.hermes], **asked), system="Darwin", system_helper=None))
    monkeypatch.setattr(uninstall, "execute", lambda plan, **asked: execute(
        plan, run=made.ran, stop_dashboard=lambda port: [], run_as_admin=lambda command: 0, **asked))

    def run(*answers: str, yes: bool = False, remove_host: bool = False, dry_run: bool = False) -> Machine:
        left = list(answers)
        monkeypatch.setattr(uninstall.terminal_question, "ask", lambda text: (made.questions.append(text), left.pop(0))[1])
        assert uninstall.cmd_uninstall(argparse.Namespace(purge=True, keep_logs=False, dry_run=dry_run, yes=yes, remove_host=remove_host)) == 0
        made.said = capsys.readouterr().out
        return made

    made.run = run
    return made


# ------------------------------------------------------------------ the person's own Hermes


@pytest.mark.parametrize("answers, asked", [(("y", "y"), {}), (("y", "n"), {}), ((), {"yes": True}), ((), {"yes": True, "remove_host": True})],
                         ids=["yes", "no", "--yes", "--remove-host"])
def test_the_plugin_leaves_the_persons_own_hermes_and_nothing_else_of_theirs_goes(machine, answers, asked):
    machine.install()
    machine.run(*answers, **asked)
    assert machine.plugin_removed == [str(machine.hermes)], "the plugin stayed: Blackbox comes back at the next start"
    assert machine.questions == ([] if asked else ["Remove Blackbox? [y/N] "]), "asked about a Hermes the person installed"
    assert machine.theirs_stay()
    assert "set up the Hermes host" not in machine.said and "installer set up" not in machine.said
    assert ("Your Hermes itself" in machine.said) is not asked.get("remove_host", False)


def test_what_the_install_left_beside_the_persons_hermes_is_still_named(machine):
    machine.install()
    machine.run("y")
    assert (machine.home / ".config" / "openui" / "telemetry.json").is_file(), "never removed without being asked for"
    assert "telemetry.json" in machine.said and "export ADDED=1" in machine.said


# ------------------------------------------------------------------ the Hermes the installer set up


def test_the_installers_hermes_goes_on_a_yes_and_the_question_says_what_goes_with_it(machine):
    machine.install("agent-blackbox", ".hermes", ".local/bin/hermes")
    machine.set_up_hermes()
    machine.run("y", "yes")
    question = machine.questions[-1]
    assert "~/.hermes" in question and WHAT_GOES in question and question.endswith("[y/N] ")
    assert not (machine.home / "agent-blackbox").exists() and not machine.hermes.exists()
    assert machine.plugin_removed == [], "a step in a Hermes home that goes whole: failing, it asks the person to finish it there"
    assert (machine.home / ".zshrc").read_text(encoding="utf-8") == THEIRS[".zshrc"]


@pytest.mark.parametrize("answers, asked", [(("y", "n"), {}), (("y", ""), {}), ((), {"yes": True})], ids=["no", "enter", "--yes"])
def test_the_installers_hermes_stays_without_the_plugin_unless_the_answer_is_yes(machine, answers, asked):
    machine.install("agent-blackbox", ".hermes", ".local/bin/hermes")
    machine.set_up_hermes()
    machine.run(*answers, **asked)
    assert machine.plugin_removed == [str(machine.hermes)] and machine.theirs_stay()
    assert (machine.home / "agent-blackbox").is_dir()
    assert "Kept the Hermes host Blackbox's installer set up" in machine.said


def test_a_hermes_home_from_before_stays_without_the_plugin_when_the_installers_hermes_goes(machine):
    """The installer set Hermes up over a ~/.hermes the person had: the home is not on the list, so it stays."""
    machine.install("agent-blackbox", ".local/bin/hermes")
    machine.set_up_hermes()
    machine.run("y", "y")
    assert WHAT_GOES not in machine.questions[-1], "it says a folder goes that stays"
    assert not (machine.home / "agent-blackbox").exists()
    assert machine.plugin_removed == [str(machine.hermes)] and machine.theirs_stay()


# ------------------------------------------------------------------ what is shown, against what goes


def _left(home: Path) -> set[Path]:
    return {path for path in home.rglob("*") if path.is_file() or path.is_symlink()}


@pytest.mark.parametrize("listed, checkout", [((".hermes",), False), ((".hermes", ".local/bin/hermes", "agent-blackbox"), True),
                                              (("agent-blackbox", ".local/bin/hermes"), True), ((), False)],
                         ids=["home listed, checkout gone", "the installer's", "the installer's over a home from before", "the person's own"])
def test_the_text_shown_first_names_what_remove_host_deletes(machine, listed, checkout):
    machine.install(*listed)
    machine.write(".hermes/tools/one", "")
    if checkout:
        machine.set_up_hermes()
    if checkout and ".hermes" not in listed:                    # the installer lists what it added inside a home from before
        with (machine.hermes / "blackbox/install-manifest/manifest.tsv").open("a", encoding="utf-8") as rows:
            rows.write(f"hermes-part\t{machine.hermes}/tools\n")
    before = _left(machine.home)
    shown = machine.run(yes=True, remove_host=True, dry_run=True).said
    assert _left(machine.home) == before, "a dry run changed something"
    machine.run(yes=True, remove_host=True)
    gone = before - _left(machine.home)
    deletes = [line for line in shown.splitlines() if "its other settings and comments stay" not in line]   # that line names a home that stays
    named = {Path(word.strip("():,")) for line in deletes for word in line.split() if word.startswith(str(machine.home))}
    unsaid = sorted(str(path) for path in gone if not named & {path, *path.parents})
    assert gone and unsaid == [], f"deleted without being named: {unsaid}"
    also = shown.split("--remove-host also deletes", 1)[1].splitlines()[1:]
    for line in (line for line in also if line.startswith("  - /") and "when it is empty" not in line):
        assert not Path(line[4:].split(": ")[0]).exists(), f"named as deleted, and still there: {line}"
    assert (machine.home / ".zshrc").read_text(encoding="utf-8") == THEIRS[".zshrc"] and f"added to {machine.home}/.zshrc" in shown
    home_goes = not machine.hermes.exists()
    assert home_goes is (".hermes" in listed) and (WHAT_GOES in shown) is home_goes
    assert "Your Hermes itself" not in shown and "you are asked" not in shown
    assert ("its other settings and comments stay" in shown) is not home_goes


# ------------------------------------------------------------------ a Hermes that carries Blackbox itself


@pytest.mark.parametrize("bundles", [True, False], ids=["it carries Blackbox", "the person's own"])
def test_with_no_install_list_only_a_hermes_that_carries_blackbox_has_it_switched_off(machine, tmp_path, bundles):
    """The code under test runs from a checkout that is a Hermes with Blackbox in it: as when a person attached their
    own Hermes from a clone. That alone switches nothing off; what the running Hermes loads does."""
    machine.install()
    shutil.rmtree(machine.hermes / "blackbox" / "install-manifest")
    assert uninstall_outside.bundled_in_hermes(), "the checkout this test runs from no longer looks like that Hermes"
    if bundles:
        (tmp_path / "bundled" / "blackbox").mkdir(parents=True)
        (tmp_path / "bundled" / "blackbox" / "plugin.yaml").write_text("name: blackbox\n", encoding="utf-8")
    machine.run("y")
    plugins = yaml_files.load_yaml(machine.hermes / "config.yaml").get("plugins") or {}
    assert plugins.get("disabled") == (["blackbox"] if bundles else None)
    assert not plugins.get("enabled") and machine.theirs_stay()
