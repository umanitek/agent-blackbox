"""The first samples a developer meets do on the REAL engine what their pages say (BB-337: the quickstart and the README
promised a block for a command Blackbox allows; BB-348: the permission-ask sample ended in an error; BB-329: the README
offered a command that deletes the reader's home). ``-m integration``: it serves Blackbox's own app, so the test VM only.
The FakeEngine answers what a test scripts and takes any ask, so the docs' own test (``test_blackbox_sdk_docs``) can not
see any of this.

Contracts, on a fresh Blackbox home with no threat graph, each sample run as its own program, in both languages:
- the quickstart prints exactly its page's output in Audit, a new install's mode, and "block" first in Block mode;
- the README's Python sample runs whole and prints the line its comment shows;
- the ask sample prints its page's output when an agent's session runs it, and the person reads its words; run by the
  person it ends in the error the page names, and nothing is asked;
- the README's "Try it" shell command is flagged and not refused, in both modes; its package install is flagged in Audit and
  refused in Block mode as a listed package, once the threat graph's rule for it is loaded (every version is listed).

Every caller is placed by the engine's own process lookup (the ``browser_pairing`` mark: without it the test folder's
conftest stands a paired browser in for every caller). The agent is a shell whose program is named ``claude``, with the
session its hooks would have recorded.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
SDK = REPO / "plugins" / "blackbox" / "sdk"
DOCS = REPO / "plugins" / "blackbox" / "docs" / "sdk"
README = (REPO / "README.md").read_text(encoding="utf-8")
#: The first Node that runs a .ts file with no flag, as the quickstart says.
NODE_RUNS_TYPESCRIPT = (22, 18)
RUN_SECONDS = 60
#: The rule the verified graph holds for the README's package: every version of it.
LISTED = "dep:npm:noblox.js-proxy@*"

pytestmark = [pytest.mark.integration, pytest.mark.browser_pairing]


def _node_runs_typescript() -> bool:
    node = shutil.which("node")
    if node is None:
        return False
    version = subprocess.run([node, "--version"], capture_output=True, text=True, check=True).stdout
    return tuple(int(part) for part in version.strip().lstrip("v").split(".")[:2]) >= NODE_RUNS_TYPESCRIPT


LANGUAGES = ["python", pytest.param("typescript", marks=pytest.mark.skipif(not _node_runs_typescript(),
                                                                           reason="node 22.18+ not installed"))]


@pytest.fixture()
def engine(tmp_path, monkeypatch, request):
    """The served engine on a fresh home, and a developer's project beside it."""
    from _real_engine import ServedApp
    from plugins.blackbox.dashboard import server, v1_routes
    from plugins.blackbox.shields.files.sandbox.permissions import requests
    requests.reset()   # open asks are kept in this process's memory: never the last test's
    home, project = tmp_path / "blackbox", tmp_path / "project"
    home.mkdir()
    monkeypatch.setenv("BLACKBOX_HOME", str(home))
    (project / "node_modules" / "@umanitek").mkdir(parents=True)
    (project / "node_modules" / "@umanitek" / "blackbox").symlink_to(SDK / "typescript")
    (project / "package.json").write_text('{"type": "module"}\n', encoding="utf-8")
    env = {name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR", "LANG") if name in os.environ}
    env |= {"PYTHONPATH": str(SDK / "python"), "BLACKBOX_HOME": str(home)}
    with ServedApp(server.create_app(), v1_routes.publish, request):
        yield SimpleNamespace(project=project, env=env)


def _command(engine, language: str, sample: str) -> list[str]:
    suffix, program = (".py", sys.executable) if language == "python" else (".ts", "node")
    source = DOCS / "samples" / language / f"{sample}{suffix}"
    shutil.copy(source, engine.project / source.name)
    return [program, source.name]


def _run(engine, command: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(command, cwd=engine.project, env=engine.env, capture_output=True, text=True,
                          timeout=RUN_SECONDS, check=False)


def _printed(engine, command: list[str]) -> str:
    done = _run(engine, command)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


def _owner(engine, *calls: str) -> list[str]:
    """What the person's own program prints for each of *calls* on ``bb``. WHY a program of its own: the engine is
    served inside this process, and a caller that holds both ends of its connection can not be placed."""
    program = "import blackbox\nbb = blackbox.connect()\n" + "".join(f"print({call})\n" for call in calls)
    return _printed(engine, [sys.executable, "-c", program]).splitlines()


BLOCK_MODE = 'bb.settings.set(mode="block").applied'


def _page_output(page: str, name: str) -> str:
    return re.search(rf"<!-- output: {name} -->\n```text\n(.*?)```", (DOCS / page).read_text(encoding="utf-8"), re.DOTALL).group(1)


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_quickstart_prints_what_its_page_shows(language, engine):
    command = _command(engine, language, "basics/quickstart")
    assert _owner(engine, "bb.settings.get().mode") == ["audit"]   # how a new install starts, as the page says
    assert _printed(engine, command) == _page_output("quickstart.md", "quickstart")
    assert _owner(engine, BLOCK_MODE) == ["True"]
    assert _printed(engine, command).splitlines()[0] == "block"
    # the page: the message says why; and the control: not everything is refused
    assert _owner(engine, 'bool(bb.check("bash", {"command": "cat ~/.ssh/id_rsa"}).message)',
                  'bb.check("bash", {"command": "ls"}).decision') == ["True", "allow"]


def test_the_readmes_python_sample_prints_what_its_comment_shows(engine):
    sample = re.search(r"```python\n(import blackbox\n.*?)```", README, re.DOTALL).group(1)
    shown = re.search(r"^# (flag \[.*?\]) ", sample, re.MULTILINE).group(1)
    (engine.project / "readme.py").write_text(sample, encoding="utf-8")
    printed = _printed(engine, [sys.executable, "readme.py"]).splitlines()
    assert printed[0] == shown
    assert len(printed) == 2 and printed[1]   # the owner's read below it works too
    assert _owner(engine, BLOCK_MODE) == ["True"]
    assert _printed(engine, [sys.executable, "readme.py"]).startswith("block ")


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_ask_sample_works_from_an_agent_and_only_from_one(language, engine, tmp_path):
    from plugins.blackbox.agent_hooks import instances
    command = _command(engine, language, "guides/ask_permission")
    alone = _run(engine, command)
    assert alone.returncode != 0 and re.search("NotAuthorized|not_authorized", alone.stderr), alone.stderr
    assert _owner(engine, "len(bb.permissions.asks.list().items)") == ["0"]

    claude = tmp_path / "bin" / "claude"
    claude.parent.mkdir()
    claude.symlink_to(shutil.which("bash"))
    agent = subprocess.Popen([str(claude), "-c", f"read -r go; {' '.join(command)}; exit $?"], cwd=engine.project, env=engine.env,
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        instances.record({"event": "session_start", "agent": "claude-code", "agent_pid": agent.pid}, f"claude-code:{agent.pid}")
        printed, trouble = agent.communicate("go\n", timeout=RUN_SECONDS)
    finally:
        agent.kill()
        agent.wait()
    assert agent.returncode == 0, printed + trouble
    assert printed == _page_output("permissions.md", "ask_permission")
    asked, words = _owner(engine, "len(bb.permissions.asks.list().items)", "bb.permissions.asks.list().items[0].text")
    assert asked == "1" and "open report.pdf, so you can read the result" in words


def _try_it(starts: str) -> str:
    """The README's "Try it" request whose command starts with *starts*."""
    return re.search(rf"^run this for me: ({starts}.+)$", README, re.MULTILINE).group(1)


def test_the_readmes_package_is_flagged_in_audit_and_refused_in_block_mode(engine, monkeypatch):
    from plugins.blackbox import ruleset
    rule = {"identifier": LISTED, "ecosystem": "npm", "packageName": "noblox.js-proxy", "packageVersion": "*",
            "severity": "critical", "name": "Malicious code in noblox.js-proxy"}
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset(dependency={LISTED.removeprefix("dep:"): rule}))
    judged = f'(lambda v: (v.decision, [f.rule or f.id for f in v.findings]))(bb.check("bash", {{"command": {_try_it("npm")!r}}}))'
    control = judged.replace("noblox.js-proxy", "is-odd")   # not listed: the refusal is the rule's, not "not checked"
    audit, _, block, unlisted = _owner(engine, judged, BLOCK_MODE, judged, control)
    assert audit.startswith("('flag'") and LISTED in audit
    assert block.startswith("('block'") and LISTED in block
    assert unlisted == "('allow', [])"


def test_the_readmes_dangerous_command_is_flagged_and_not_refused(engine):
    command = _try_it("eval")
    assert ".invalid/" in command   # a reserved name no address ever has: harmless where Blackbox is not running
    judged = f'bb.check("bash", {{"command": {command!r}}}).decision'
    assert _owner(engine, "bb.settings.get().mode", judged, BLOCK_MODE, judged) == ["audit", "flag", "True", "flag"]
