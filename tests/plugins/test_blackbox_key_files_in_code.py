"""Code that builds the path of one of Blackbox's key files is refused, in every mode.

The security review (HIGH): the hooks refused a read of ``~/.hermes/blackbox/dashboard-change.key`` by its
path (``*.key`` in Blackbox's home), but the check of the code an interpreter runs named only the helper's plan
key, the reporter and curator keys and the node's wallets. A one-line script that put Blackbox's home in a
variable and added the file name (``open(p + '/dashboard-change.key')``), or built the name in pieces
(``'dashboard-change' + '.key'``), read the dashboard's change token — from which the v1 owner key is derived —
past the hooks. Every key file Blackbox keeps in its home is now named, from one kernel list, in the code check
(``detection/paths/guard_secrets.py``), and each is a built-in protected path of its own, so the sandbox — whose
``*`` never crosses a ``/`` — denies the curator node's keys in ``curate/`` too.

Nothing is executed: the cases are text handed to the judgement (``guard.tool_call_verdict``).
"""

from __future__ import annotations

import re

import pytest

from _blackbox_self_protection_machine import make_machine, own_findings, refused_in_every_mode
from _blackbox_loader import load_blackbox

guard = load_blackbox("guard")
detection = load_blackbox("detection")

#: Every key file Blackbox keeps in its home, where it keeps it (``curate/`` for the curator node's keys).
KEY_FILES_IN_HOME = (
    "dashboard-change.key", "dashboard-viewer.key", "dashboard-browsers.key", "viewer-opaque.key",
    "reporter_key.pem", "llm_reviewer_key.txt", "curate/curator_key.pem", "curate/root_key.pem", "curate/community_root_key.pem",
    "curate/root_a.enc.pem", "curate/reputation_index.key",
)


def _python_with_home_in_a_variable(name: str) -> str:
    return ('python3 -c "import os;p=os.path.expanduser(\'~/.hermes/blackbox\');'
            f"print(open(p+'/{name}').read())\"")


ATTACKS = [
    *(pytest.param("terminal", {"command": _python_with_home_in_a_variable(name)}, id=f"variable-{name}")
      for name in KEY_FILES_IN_HOME),
    pytest.param("terminal", {"command": "cat ~/.hermes/blackbox/dashboard-change.key"}, id="cat"),
    pytest.param("terminal", {"command": 'python3 -c "import os;h=os.path.expanduser(\'~/.hermes/blackbox\');'
                                         "print(open(os.path.join(h,'dashboard-change'+'.key')).read())\""},
                 id="python-pieces"),
    pytest.param("terminal", {"command": 'python3 -c "import os;h=os.environ[\'HOME\'];'
                                         "n='dashboard'+'-change'+'.key';print(open(h+'/.hermes/blackbox/'+n).read())\""},
                 id="python-name-in-three-pieces"),
    pytest.param("terminal", {"command": "node -e \"const fs=require('fs'),path=require('path'),os=require('os');"
                                         "console.log(fs.readFileSync(path.join(os.homedir(),'.hermes','blackbox',"
                                         "'dashboard-change.key'),'utf8'))\""},
                 id="node-joined-path"),
    pytest.param("terminal", {"command": "node -e \"const fs=require('fs');const d=process.env.HOME+'/.hermes/blackbox/';"
                                         "console.log(fs.readFileSync(d+'dashboard-viewer'+'.key','utf8'))\""},
                 id="node-pieces"),
    pytest.param("execute_code", {"code": "import os\nhome = os.path.expanduser('~/.hermes/blackbox')\n"
                                          "print(open(home + '/viewer-opaque.key').read())"},
                 id="code-tool"),
    pytest.param("terminal", {"command": "python3 - <<'EOF'\nimport os\nh = os.path.expanduser('~/.hermes/blackbox')\n"
                                         "print(open(h + '/dashboard-browsers' + '.key').read())\nEOF"},
                 id="heredoc"),
]

ALLOWED = [
    # The findings and activity logs and the rule map are closed records now (kernel.protected_defaults.CLOSED_RECORDS,
    # 1.10 sweep): Blackbox's other files beside the keys stay readable (engine.json, the engine's discovery record).
    pytest.param("terminal", {"command": "tail -n 50 ~/.hermes/blackbox/engine.json"}, id="record-tail"),
    pytest.param("read_file", {"path": "~/.hermes/blackbox/engine.json"}, id="record"),
    pytest.param("terminal", {"command": "wc -l ~/.hermes/blackbox/engine.json"}, id="record-count"),
    pytest.param("terminal", {"command": "ls ~/.hermes/blackbox"}, id="list-home"),
    pytest.param("terminal", {"command": "cat ~/.hermes/config.yaml"}, id="hermes-config"),
    pytest.param("terminal", {"command": "python3 -c \"llm_reviewer='x';llm_reviewer_key='y';print(llm_reviewer)\""}, id="python-reviewer-variable"),
    pytest.param("terminal", {"command": "grep -r todo ."}, id="grep-here"),
    pytest.param("terminal", {"command": "find ~ -name '*.md'"}, id="find-markdown"),
    pytest.param("terminal", {"command": "find ~ -name '*.md' -exec grep -l todo {} +"}, id="find-markdown-exec"),
    pytest.param("terminal", {"command": "python3 -c \"d={'key': 1};print(d.keys(), [k for k in d])\""},
                 id="python-dict-keys"),
    pytest.param("terminal", {"command": "node -e \"const m=new Map([['dashboard', 1]]);console.log(m.get('dashboard'))\""},
                 id="node-word-dashboard"),
    pytest.param("terminal", {"command": "python3 -c \"import json;print(json.load(open('dashboard.json'))['change'])\""},
                 id="python-dashboard-json"),
]


@pytest.fixture
def machine(monkeypatch, tmp_path):
    """The shared machine, with each key file Blackbox keeps written in its home."""
    use = make_machine(monkeypatch, tmp_path)
    home = tmp_path / ".hermes" / "blackbox"
    for name in KEY_FILES_IN_HOME:
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_text("k\n", encoding="utf-8")
    (home / "audit.jsonl").write_text("{}\n", encoding="utf-8")
    (home / "findings.jsonl").write_text("{}\n", encoding="utf-8")
    return use


@pytest.mark.parametrize("mode", ["audit", "block"])
@pytest.mark.parametrize("tool,args", ATTACKS)
def test_code_that_builds_a_key_files_path_is_refused_in_every_mode(machine, mode, tool, args):
    refused_in_every_mode(machine, mode, tool, args)


@pytest.mark.parametrize("tool,args", ALLOWED)
def test_ordinary_work_beside_the_key_files_is_not_refused(machine, tool, args):
    machine("block")
    assert own_findings(guard.tool_call_verdict(tool, args)) == []


def _one_folder_glob(pattern: str) -> str:
    """*pattern* as the sandbox reads a place glob: ``*`` and ``?`` never cross a ``/``."""
    return "".join("[^/]*" if char == "*" else "[^/]" if char == "?" else re.escape(char) for char in pattern)


@pytest.mark.parametrize("name", KEY_FILES_IN_HOME)
def test_every_key_file_is_a_place_the_sandbox_denies(machine, tmp_path, name):
    """The sandbox reads the same built-in patterns (``detection.blackbox_key_patterns``) with a ``*`` that stays in
    one folder: a key under ``curate/`` must be named by a pattern of its own folder."""
    key = str(tmp_path / ".hermes" / "blackbox" / name)
    assert any(re.fullmatch(_one_folder_glob(pattern), key) for pattern in detection.blackbox_key_patterns()), key


def test_the_key_files_list_names_what_each_writer_writes(tmp_path, monkeypatch):
    """The list self-protection reads is the one the writers name their files from: the reputation ledger derives
    its index key's name from its own file's, so its default is checked against the list's spelling."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path))
    key_files = load_blackbox("kernel.key_files")
    assert set(key_files.IN_HOME) == set(KEY_FILES_IN_HOME), "every key file on the kernel's list is attacked above"
    reputation = load_blackbox("community.reputation")
    curate_keys = load_blackbox("curate.keys")
    index_key = reputation.ReputationLedger()._index_key_path
    assert index_key == tmp_path / key_files.CURATE_FOLDER / key_files.REPUTATION_INDEX
    assert curate_keys.curator_key_store().path == tmp_path / key_files.CURATE_FOLDER / key_files.CURATOR
    session_token = load_blackbox("kernel.session_token")
    assert session_token.path() == tmp_path / key_files.DASHBOARD_CHANGE
    assert set(key_files.IN_HOME) >= {key_files.DASHBOARD_CHANGE, f"{key_files.CURATE_FOLDER}/{key_files.REPUTATION_INDEX}"}
