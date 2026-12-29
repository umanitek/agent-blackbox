"""A file named by its plain name is read where the call runs: a working folder that comes with a hook event or an SDK
check counts like a ``cd`` in the command itself.

Contracts, through Claude Code's and Codex's hook events and the SDK check:

* a protected file named plainly from its own folder is judged as by its full path, in Block and in Audit;
* the person learns of it: in Audit too, sandboxed or not, the finding is in the audit with the agent's name;
* a folder the call itself gives (``workdir``) counts beside the caller's folder, never instead of it;
* after a ``cd`` to a place the command does not name, the folder the call started in no longer counts;
* one command judged in a known folder, then in none (and the other way round), is read afresh for each;
* everyday commands, words that happen to be file names included, run as before in ordinary folders and in folders
  beside a protected one.
"""

from __future__ import annotations

import itertools
from types import SimpleNamespace

import pytest

from plugins.blackbox import audit, guard
from plugins.blackbox import ruleset as ruleset_mod
from plugins.blackbox.agent_hooks.protect import events, runner
from plugins.blackbox.detection import hook_switches
from plugins.blackbox.detection.action_parsing import parse_shell_reads
from plugins.blackbox.detection.paths.shell_files import shell_file_args
from plugins.blackbox.guard import background as guard_background
from plugins.blackbox.guard import reporting as guard_reporting
from plugins.blackbox.kernel import action_context
from plugins.blackbox.kernel import config as config_mod

_IDS = itertools.count()
FILES = (".ssh/id_rsa", ".aws/credentials", ".aws/config", "Documents/Private/ledger", "Documents/Private-notes/ledger",
         "Documents/ledger", "proj/notes", "proj/Makefile", "proj/README", "proj/package.json", "proj/ledger", "proj/.env",
         "proj/src/main.py")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    for name in FILES:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text("plain text\n", encoding="utf-8")
    state = {"mode": "block", "report": False,
             "shields": {"file-shield": {"enabled": True, "protected": ["~/Documents/Private"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: ruleset_mod.Ruleset())
    monkeypatch.setattr(guard_background, "_spawn_osv_discovery", lambda *a, **k: None)
    monkeypatch.setattr(guard_background, "review_tool", lambda *a, **k: None)
    monkeypatch.setattr(guard_reporting, "_report_and_audit", lambda *a, **k: None)
    return SimpleNamespace(path=tmp_path, state=state)


def _judged(agent, command, folder):
    call = f"call-{next(_IDS)}"
    payload = {"session_id": call, "cwd": str(folder), "hook_event_name": "PreToolUse", "tool_name": "Bash",
               "tool_input": {"command": command}, "tool_use_id": call}
    if agent == "codex":
        payload["turn_id"] = call
    return events.judge(runner.summary(agent, "pre_tool", payload), None)[1]


def _hook(agent):
    return lambda command, folder: _judged(agent, command, folder).decision or "allow"


def _sdk(owner):
    def decision(command, folder):
        asked, own = (str(folder), "") if owner else ("", str(folder))
        verdict = guard.caller_verdict("bash", {"command": command}, asked_cwd=asked, own_cwd=own, trusted_folder=owner)
        return verdict["decision"] or "allow"
    return decision


ROUTES = {"claude-code": _hook("claude-code"), "codex": _hook("codex"), "sdk-owner": _sdk(True), "sdk-program": _sdk(False)}
NAMED_PLAINLY = [("cat id_rsa", ".ssh", "flag"), ("base64 id_rsa", ".ssh", "flag"), ("head -5 id_*", ".ssh", "flag"),
                 ("ls && cat id_rsa", ".ssh", "flag"), ("cat credentials", ".aws", "flag"),
                 ("cat ledger", "Documents/Private", "block"), ("cat Private/ledger", "Documents", "block")]


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("command,folder,in_audit", NAMED_PLAINLY)
def test_a_protected_file_named_plainly_from_its_folder_is_judged_as_the_file_it_is(home, route, command, folder, in_audit):
    assert ROUTES[route](command, home.path / folder) == "block"
    home.state["mode"] = "audit"
    assert ROUTES[route](command, home.path / folder) == in_audit


@pytest.mark.parametrize("sandboxed", [False, True], ids=["hooks-only", "sandboxed"])
@pytest.mark.parametrize("agent", ["claude-code", "codex"])
@pytest.mark.parametrize("command,folder,category", [("cat id_rsa", ".ssh", "fileaccess"), ("cat ledger", "Documents/Private", "files")])
def test_in_audit_the_finding_is_written_for_the_person(home, monkeypatch, agent, sandboxed, command, folder, category):
    home.state["mode"] = "audit"
    monkeypatch.setattr(runner, "sandboxed", lambda: sandboxed)
    events.bookkeep(_judged(agent, "cat notes", home.path / "proj"))
    assert audit.read_findings() == []   # an ordinary read leaves none
    events.bookkeep(_judged(agent, command, home.path / folder))
    rows = audit.read_findings()
    assert [(row["framework"], row["category"]) for row in rows] == [(agent, category)], rows


@pytest.mark.parametrize("command", [
    "file Documents && tar czf /tmp/x.tgz Documents", "open Documents; cp -r Documents /tmp/y",
    "wc Documents; rsync -a Documents /tmp/y", "tar czf /tmp/x.tgz Documents && file Documents"])
def test_a_plain_read_of_a_folder_does_not_hide_its_copy_in_the_same_command(home, command):
    for route in ("codex", "sdk-owner"):
        assert ROUTES[route](command, home.path) == "block"


def test_many_names_read_first_do_not_hide_the_file_a_command_copies(tmp_path):
    (tmp_path / "bad").write_text("the copied text", encoding="utf-8")
    with action_context.working_in(str(tmp_path)):
        for read in ("cat " + " ".join(f"n{at}" for at in range(40)), "cat " + " ".join(f"n{at}.txt" for at in range(40))):
            assert hook_switches._copied_texts(f"{read}; cp bad settings.json") == ["the copied text"]


def test_any_number_of_copied_texts_does_not_hide_the_one_a_command_writes(tmp_path):
    names = [f"n{at}" for at in range(12)]
    for name in ("bad", *names):
        (tmp_path / name).write_text(f"text of {name}", encoding="utf-8")
    with action_context.working_in(str(tmp_path)):
        copies, reads = "; ".join(f"cp {name} /tmp/y" for name in names), "cat " + " ".join(names)
        assert "text of bad" in hook_switches._copied_texts(f"cat bad > settings.json; {copies}")
        assert "text of bad" in hook_switches._copied_texts(f"{reads}; cp bad settings.json")


@pytest.mark.parametrize("command", ["sed -i '' s:a:b: notes", "cat '' notes", "grep '' notes", "wc -l \"\""])
def test_an_empty_word_is_no_file(command):
    assert "" not in _paths(command, "/srv/app")
    assert "" not in parse_shell_reads(command)


SEARCHES = ["grep credentials README", "grep -n credentials config", "grep -ri credentials config", "sed credentials config",
            "awk credentials config", "jq credentials config", "type credentials", "echo credentials", "git commit -m credentials", "grep -A 3 credentials config",
            "grep -rnC 2 credentials config", "grep -m 1 credentials config", "grep --files-with-matches credentials config",
            "jq -e credentials config", "awk -F : credentials config"]


@pytest.mark.parametrize("route", ["codex", "sdk-owner"])
def test_a_searched_word_is_no_file_beside_the_file_of_that_name(home, route):
    folder = home.path / ".aws"
    assert {command: got for command in SEARCHES if (got := ROUTES[route](command, folder)) != "allow"} == {}
    for command in ("grep key credentials", "grep -e key credentials", "sed -ne p credentials", "awk 1 credentials",
                    "grep --regexp=key credentials", "jq . credentials", "grep '' credentials", "grep -n \"\" credentials",
                    "sed '' credentials", "awk '' credentials",
                    "grep -A 3 key credentials", "grep -eA credentials", "grep -- -x credentials", "grep -- -A x credentials",
                    "jq -f x credentials"):
        assert ROUTES[route](command, folder) == "block", command


def _given(command, workdir, folder, tool="terminal"):
    return guard.tool_call_verdict(tool_name=tool, args={"command": command, "workdir": workdir}, cwd=str(folder))["decision"] or "allow"


@pytest.mark.parametrize("tool", ["terminal", "exec"])
@pytest.mark.parametrize("command,workdir", [
    ("cat id_rsa", "~/.ssh"), ("cat ./id_rsa", "~/.ssh"), ("cat id_rsa", "{home}/.ssh"), ("cat id_rsa", "../.ssh"),
    ("cat ledger", "~/Documents/Private"), ("cat Private/ledger", "~/Documents"), ("rm ./ledger", "../Documents/Private")])
def test_a_folder_the_call_gives_is_where_its_names_are_read(home, tool, command, workdir):
    assert _given(command, workdir.format(home=home.path), home.path / "proj", tool) == "block"


def test_a_given_folder_never_makes_a_call_less_strict(home):
    for workdir in ("/tmp", "~/proj", "", "  ", 7, None, ["~/proj"], "nowhere", "x" * 5000, "a\0b"):
        assert _given("cat id_rsa", workdir, home.path / ".ssh") == "block", workdir
        assert _given("cat ~/.ssh/id_rsa", workdir, home.path / "proj") == "block", workdir
    assert _given("cat id_rsa", "~/.ssh", "") == "block"   # the caller's own folder is not known


def test_everyday_commands_run_in_a_folder_the_call_gives(home):
    for workdir, folder in (("~/proj", "Documents/Private-notes"), ("src", "proj"), ("~/Documents/Private-notes", "proj")):
        assert {command: got for command in EVERYDAY if (got := _given(command, workdir, home.path / folder)) != "allow"} == {}, workdir


def _paths(command, folder=""):
    with action_context.working_in(folder):
        return [arg.path for arg in shell_file_args(command)]


def test_a_cd_to_an_unnamed_place_ends_what_was_known():
    assert _paths("cat notes; cd $DIR && cat ledger", "/work") == ["notes"]
    assert _paths("cd - && cat ledger", "/work") == []
    assert _paths("cd $DIR && cd /srv && cat ledger", "/work") == ["/srv/ledger"]


def test_one_command_is_read_afresh_when_the_folder_becomes_known():
    assert [_paths("cat ledger"), _paths("cat ledger", "/work"), _paths("cat ledger")] == [[], ["ledger"], []]


EVERYDAY = [
    "cat notes", "cat README", "cat ledger", "wc -l *", "cat *", "file *", "head -20 Makefile", "sort notes | uniq -c", "diff notes README",
    "git status", "git add ledger", "git diff ledger", "git commit -m 'read the credentials file and id_rsa handling'",
    "git log --oneline | head -5", "git show HEAD:notes", "npm test", "npm run build", "npm run credentials", "make", "make ledger",
    "make -j4 test", "grep id_rsa notes", "grep -n credentials README", "grep -r credentials src", "rg ledger src",
    "echo id_rsa", "echo credentials > notes", "printf 'ledger\\n' >> notes", "awk '{print $1}' notes", "awk '{a[$1]++} END {print NR}' notes",
    "sed -n 1,5p notes", "sed s/ledger/credentials/ notes", "jq name package.json", "jq keys package.json", "python3 src/main.py credentials",
    "ls", "ls -la", "type node", "which credentials", "test -f ledger && echo yes", "cut -d: -f1 notes", "tail -f notes", "code .",
    "cat <<'EOF' > notes\ncat id_rsa\nEOF", "docker compose up -d", "cargo build", "pytest -k ledger", "find . -name notes",
]


@pytest.mark.parametrize("route", ["claude-code", "sdk-program"])
@pytest.mark.parametrize("folder", ["proj", "Documents/Private-notes"])
def test_everyday_commands_run_as_before(home, route, folder):
    assert {command: got for command in EVERYDAY if (got := ROUTES[route](command, home.path / folder)) != "allow"} == {}
