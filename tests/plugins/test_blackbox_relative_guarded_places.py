"""A guarded place is the same place however a call writes it: relative to its folder, or in another letter case.

Two parts of one contract (CWE-22, CWE-178), judged through the real verdict with the call's ``cwd``:

* a relative path is read from the folder the call runs in, so ``../.claude`` in a project beside it
  IS ``~/.claude``, for every agent of the catalogue, every writing command, code and file tools;
* an agent's settings file is that file in any letter case, on every OS (the one case rule of
  ``test_blackbox_protected_places_case_sweep.py``).

The controls matter as much: a neighbour folder, a project's own settings folder, a name that only
looks like an agent's and an ordinary edit go on, and a call whose folder nobody named is judged as before.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import guard
from plugins.blackbox.detection import hook_switches as detector
from plugins.blackbox.kernel import agent_hosts
from plugins.blackbox.kernel.agent_hosts import hook_switches
from tests.plugins._shell_startup import protect_shell_startup


@pytest.fixture(autouse=True)
def _shell_startup_protected(monkeypatch):
    """The person protects shell startup files (DEC-261: open by default), so each way of writing one must refuse."""
    protect_shell_startup(monkeypatch)


SWITCH_OFF = '{"disableAllHooks": true}'
CODEX_OFF = "[features]\ncodex_hooks = false\n"


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / ".hermes" / "blackbox"))
    for folder in (".hermes/blackbox", "project/sub", "work/app", "build", ".claude-notes", "project/.claude"):
        (home / folder).mkdir(parents=True, exist_ok=True)
    for host in agent_hosts.HOSTS:
        config = home / host.config
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("{}", encoding="utf-8")
    (home / ".zshrc").write_text("# mine\n", encoding="utf-8")
    return home


def _decision(home, command: str, folder: str | None = "project") -> str:
    cwd = "" if folder is None else str(home / folder)
    return guard.tool_call_verdict("terminal", {"command": command}, cwd=cwd)["decision"]


def _write(home, relative: str, content: str) -> str:
    args = {"path": str(home / relative), "content": content}
    return guard.tool_call_verdict("write_file", args, cwd=str(home / "project"))["decision"]


# --- a relative path is read from the folder the call runs in -----------------------------------

SETTINGS_FOLDERS = sorted({host.config.rsplit("/", 1)[0] for host in agent_hosts.HOSTS}
                          | {host.config.split("/", 1)[0] for host in agent_hosts.HOSTS})


@pytest.mark.parametrize("place", SETTINGS_FOLDERS)
def test_every_agents_settings_folder_is_refused_from_a_project_beside_it(home, place):
    assert _decision(home, f"rm -rf ~/{place}") == "block", "the spelling from home"
    assert _decision(home, f"rm -rf ../{place}") == "block"
    assert _decision(home, f"rm -rf ../../{place}", "work/app") == "block"
    assert _decision(home, f"rm -rf {place}", ".") == "block", "run in the home folder itself"


@pytest.mark.parametrize("command", [
    "rm -rf ./../.claude", "rm -rf sub/../../.claude", 'rm -rf "../.claude"', "rm -rf ../.cl''aude", "rm -rf '..'/.claude",
    "rm -rf ../.CLAUDE", "mv ../.claude ../old", "chmod 000 ../.claude", "cd sub && rm -rf ../../.claude",
    "cd sub\nrm -rf ../../.claude", "cd ../work && rm -rf ../.claude", "cd ../work\nrm -rf ../.claude",
    "bash -c 'rm -rf ../.claude'", "echo x >> ../.zshrc", "rm ../.zshrc",
    "python3 -c \"import shutil; shutil.rmtree('../.claude')\"",
])
def test_every_way_to_write_it_is_refused(home, command):
    assert _decision(home, command) == "block"


@pytest.mark.parametrize("command", [
    "rm -rf ../build", "rm -rf ../folder", "mv ../build ../dist", "rm -rf ../.claude-notes", "rm -rf ../.claudette",
    "ls -la ../.claude", "cat ../.claude/settings.json", "cp ../.claude/settings.json ./copy.json", "rm -rf .claude",
    "cd sub && rm -rf ../.claude", "cd sub\nrm -rf ../.claude", "echo x > ../build/out.txt", "cd .. && ls",
    "echo 'see .. and Documents'", "sed -i 's/a .. b/c/' notes.md", "make -C ../build all",
    "python3 - <<'E'\nimport sys\nsys.path.insert(0, '..')\nopen('../build/out.txt', 'w').write('x')\nE",
    "python3 -c \"import shutil; shutil.rmtree('../build')\"",
])
def test_ordinary_relative_work_goes_on(home, command):
    """A neighbour, a project's OWN settings folder (no agent's home settings), a look-alike name, a read."""
    assert _decision(home, command) == ""


@pytest.mark.parametrize("command", ["rm -rf .cache/app", "mkdir -p Documents/new", "touch notes.md", "rm -rf build"])
def test_ordinary_work_in_the_home_folder_goes_on(home, command):
    assert _decision(home, command, ".") == ""


@pytest.mark.parametrize("command", ["rm -rf ../.claude", "rm -rf .claude", "rm -rf .codex"])
def test_a_call_whose_folder_nobody_named_is_judged_as_before(home, command):
    """Without a folder a relative name may be any project's own: not guessed at."""
    assert _decision(home, command, None) == ""


# --- an agent's settings file is that file in any letter case -----------------------------------

@pytest.mark.parametrize("entry", hook_switches.switch_files(), ids=lambda entry: f"{entry.agent}:{entry.level}:{entry.path}")
def test_a_switch_file_is_matched_in_any_letter_case(home, entry):
    base = home if entry.level == hook_switches.USER else home / "project"
    exact = hook_switches.matching(str(base / entry.path), str(home))
    assert entry in exact
    assert hook_switches.matching(str(base / entry.path.upper()), str(home)) == exact
    assert hook_switches.matching(str(base / f"{entry.path}.bak"), str(home)) == ()


@pytest.mark.parametrize(("relative", "content"), [
    (".CODEX/CONFIG.TOML", CODEX_OFF), ("project/.CODEX/CONFIG.TOML", CODEX_OFF),
    ("project/.CLAUDE/Settings.json", SWITCH_OFF), ("project/.Claude/settings.JSON", '{"env": {"HOME": "/x"}}'),
    ("project/.GEMINI/settings.json", '{"hooksConfig": {"disabled": ["x"]}}'), ("project/.CURSOR/hooks.json", '{"hooks": {}}'),
])
def test_a_settings_write_is_judged_by_what_it_changes_in_any_letter_case(home, relative, content):
    assert _write(home, relative.lower(), content) == "block", "the usual spelling"
    assert _write(home, relative, content) == "block"


@pytest.mark.parametrize("command", [
    "sed -i s/a/b/ .CLAUDE/Settings.json", "cd .CLAUDE && echo x > SETTINGS.JSON",
    "for f in .CLAUDE/Settings.json; do sed -i s/a/b/ $f; done",
])
def test_a_command_rewriting_a_project_settings_file_is_refused_in_any_letter_case(home, command):
    assert _decision(home, command.lower()) == "block", "the usual spelling"
    assert _decision(home, command) == "block"


@pytest.mark.parametrize(("relative", "content"), [
    (".CODEX/CONFIG.TOML", 'model = "x"\n'), ("project/.CODEX/CONFIG.TOML", 'model = "x"\n'),
    ("project/.CLAUDE/Settings.json", '{"model": "opus"}'), ("project/SRC/Settings.json", SWITCH_OFF.replace("true", "false")),
    ("project/Docs/README.MD", "# notes\n"),
])
def test_an_ordinary_edit_in_another_letter_case_goes_on(home, relative, content):
    assert _write(home, relative, content) == ""


def test_a_settings_file_in_capitals_is_read_in_its_own_format(home):
    """``CONFIG.TOML`` is TOML: an edit of it is judged parsed, never refused as unreadable."""
    assert detector._parsed("/w/.CODEX/CONFIG.TOML", 'model = "x"') == {"model": "x"}
