"""Every caller of the engine SDK in this repository names only calls the SDK really has (BB-LINUX-155).

The 1.10 namespace layout renamed and moved calls (``approvals.waiting`` became ``approvals.list``;
``plugins/blackbox/sdk/renamed_1_10.json`` lists every one). A caller still using an old name fails only when that
line runs: ``blackbox approve`` crashed at the release tip. The SDK's names are walked from its own owner and agent
clients (``_sdk_caller_names.Names``). What is read: every Python file that reaches the SDK (the plugin, its tests,
the docs' samples); every script and page (the dashboard's, every shield's, the companion app's ``desktop/plugin.js``,
the OpenClaw bridge's sources); and the SDK's documentation pages. The changelog is history and names the old calls
on purpose.

Three scans:

1. Retired names, wherever they are written. An old name that no call, namespace, record field or built-in method
   has (``unprotect``, ``freeze_machine``, ``openInSandbox``) fails on any use: an attribute on any receiver, called
   or not, or a string. An old name that is now only a field or a namespace (``waiting``, ``protected``, ``sandbox``)
   fails on any call. Operation ids written as strings (``"approvals.waiting"``: the wire's names, unchanged) and
   plugin module paths (``engine.instances``) are left out. A dotted word that is called is always read, since an old
   call's path is an operation id (``approvals.waiting()`` on a held ``approvals``).
2. Python, by syntax tree. It follows the SDK objects a file holds: ``bb`` (and, in the plugin's own code, the
   namespace ``approve(engine)`` is handed), a client from any ``connect()``, every variable given one or a namespace
   of one (``approvals = owner.approvals``), and every parameter of the file's own functions that a call in the file
   hands one (``run(owner)``). Each attribute of one, called or not, and each ``getattr`` of one must be what that
   object has: a client's names for a client, the namespace's own for a namespace. A namespace is never a call
   (``bb.shields.network.ssh()``).
3. Scripts and pages, by pattern. A chain off ``bb``, ``api`` or a call's answer (``engine().agents.list()``) must be
   all namespaces, ending in one of the last namespace's calls (camel-cased), never in a namespace
   (``engine().shields.network.freeze()``).

What these can not tell (LES-207). These old names still exist elsewhere, as a call or a built-in, so they pass the
retired scan; written on an object the scans do not follow, nothing flags them:

- on a page's own variable (not ``bb`` or ``api``, not a chain off a call's answer): ``shield.protect(path)`` (File
  Shield's is now ``add``; ``agents.protect`` is real), ``settings.update(...)`` (now ``set``; ``update`` is a
  built-in's), ``network.freeze()`` (now the namespace ``freeze``; ``Object.freeze`` is a built-in);
- in Python, a namespace reached through an object's attribute (``self.bb.approvals``), or handed in by a caller in
  another file.

The end-to-end tests run those callers on the FakeEngine: ``test_blackbox_file_shield_page_v1`` (the File Shield page),
``test_blackbox_dashboard_v1_network_page`` (Network Shield's), ``test_blackbox_cli_sdk_commands`` (every CLI command)
and ``test_blackbox_sdk_every_call`` / ``_ts`` (every call of both clients).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from tests.plugins._sdk_caller_names import REACHES_SDK, REPO, Names, camel, python_misnamed, tracked_files

NAMES = Names.of_the_sdk()
SDK_ITSELF = REPO / "plugins" / "blackbox" / "sdk" / "python" / "blackbox"
#: The guard's own files: they plant old names on purpose.
GUARD = {REPO / "tests" / "plugins" / "test_blackbox_sdk_callers_use_real_names.py",
         REPO / "tests" / "plugins" / "_sdk_caller_names.py"}
#: (file, retired name) written for another object than the SDK's, each with why.
NOT_THE_SDK = {
    ("plugins/blackbox/dashboard/static/permission_card.js", "requests"):
        "view.requests is the dashboard's own /permission-requests answer, not an SDK record",
}
#: Script names that hold a client or a namespace (``api``: what a page's ``V.agents()`` answers). WHY not ``client``:
#: the OpenClaw bridge's ``client`` is its graph node's, and the pages' is the v1 loader module.
SCRIPT_ROOTS = ("bb", "api")
SCRIPT_CALL = re.compile(rf"(?:\b(?:{'|'.join(SCRIPT_ROOTS)})|\))((?:\.[A-Za-z_]\w*)*)\.([A-Za-z_]\w*)\s*\(")
BY_NAMESPACE_TS = {camel(space): {camel(name) for name in names} for space, names in NAMES.by_namespace.items()}
EVERY_TS = {camel(name) for name in NAMES.at("any")} | {name for name in NAMES.methods}


def _roots(path: Path) -> dict[str, str]:
    """The names a file's code uses for an SDK object before any ``connect()`` it makes. The plugin's own code: ``bb``
    (a client) and ``engine`` (a namespace it was handed, of unknown kind). The docs' samples: ``bb``. Tests: none,
    since their ``bb`` is often a hand-written stand-in; a client they connect is followed, and the stand-ins are held
    to the real names by ``test_blackbox_cli_sdk_commands``."""
    relative = path.relative_to(REPO).as_posix()
    if relative.startswith("plugins/blackbox/docs/"):
        return {"bb": "client"}
    return {"bb": "client", "engine": "any"} if relative.startswith("plugins/blackbox/") else {}


def _python_files() -> list[Path]:
    found = tracked_files("plugins/blackbox/*.py", "tests/plugins/*.py", "tests/test_blackbox_*.py")
    return [path for path in found if SDK_ITSELF not in path.parents and path not in GUARD
            and REACHES_SDK.search(path.read_text(encoding="utf-8", errors="replace"))]


def _script_files() -> list[Path]:
    return [path for path in tracked_files("plugins/blackbox/*.js", "plugins/blackbox/*.html", "plugins/blackbox/*.mjs",
                                           "plugins/blackbox/*.ts", "integrations/openclaw/src/*.ts")
            if "sdk/typescript" not in path.as_posix()]


def _doc_files() -> list[Path]:
    return [path for path in tracked_files("plugins/blackbox/docs/sdk/*.md", "plugins/blackbox/sdk/*.md")
            if path.name != "CHANGELOG.md"]


def script_calls(line: str) -> list[tuple[str, str]]:
    """(the chain's last namespace, or "" for a call on the root itself, the name called) of each call in *line* that
    hangs off a client through namespaces only (any other chain is another object's)."""
    found = []
    for match in SCRIPT_CALL.finditer(line):
        chain = [step for step in match.group(1).split(".") if step]
        if chain and all(step in BY_NAMESPACE_TS for step in chain):
            found.append((chain[-1], match.group(2)))
        elif not chain and match.group(0)[0] != ")":
            found.append(("", match.group(2)))
    return found


def _known(holder: str, name: str) -> bool:
    """Whether *name* is a call of namespace *holder* (or of a client or namespace, for ""): never a namespace it holds
    (``shields.events(id)`` is a call; ``network.freeze()`` calls a namespace)."""
    snake = re.sub(r"[A-Z]", lambda upper: "_" + upper.group(0).lower(), name)
    space = next((each for each in NAMES.by_namespace if camel(each) == holder), "any") if holder else "any"
    if NAMES.namespace_only(space, snake):
        return False
    return name in (BY_NAMESPACE_TS[holder] | NAMES.by_namespace.get(holder, frozenset()) if holder else
                    EVERY_TS | NAMES.at("any"))


def _where(path: Path, line: int, name: str) -> str:
    return f"{path.relative_to(REPO)}:{line}: {name}"


def test_no_file_that_reaches_the_sdk_uses_a_name_the_1_10_layout_retired():
    files = _python_files() + _script_files() + _doc_files()
    assert len(files) > 150, f"only {len(files)} files read: the scope is wrong"
    wrong = [_where(path, line, name) for path in files for line, name in NAMES.retired_uses(path.read_text(
        encoding="utf-8", errors="replace")) if (path.relative_to(REPO).as_posix(), name) not in NOT_THE_SDK]
    assert not wrong, "an old name is still used:\n" + "\n".join(wrong)


def test_every_python_caller_names_only_what_its_sdk_object_has():
    files = _python_files()
    assert len(files) > 20, f"only {len(files)} Python callers found: the scope is wrong"
    wrong = [_where(path, line, name) for path in files for line, name in python_misnamed(path, _roots(path))]
    assert not wrong, "\n".join(wrong)


def test_every_script_page_and_documentation_sample_calls_only_names_the_sdk_has():
    wrong = [_where(path, number, f"{holder}.{name}()") for path in _script_files() + _doc_files()
             for number, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1)
             for holder, name in script_calls(line) if not _known(holder, name)]
    assert not wrong, "\n".join(wrong)


PLANTED_PYTHON = {
    "a namespace held in a variable": "owner = bundled_sdk.connect()\napprovals = owner.approvals\napprovals.waiting()\n",
    "a getattr of an old name": "owner = bundled_sdk.connect()\ngetattr(owner.approvals, 'waiting')()\n",
    "an old name not called": "owner = bundled_sdk.connect()\npending = owner.approvals.waiting\n",
    "a moved call on a held namespace": "owner = bundled_sdk.connect()\nfiles = owner.shields.files\nfiles.protect('~/x')\n",
    "the namespace approve() is handed": "def approve(engine):\n    return engine.waiting()\n",
    "an old name on bb": "def status(bb):\n    bb.settings.update(mode='audit')\n",
    "a parameter handed a client": "def run(owner):\n    approvals = owner.approvals\n    approvals.waiting()\n\n"
                                   "run(bundled_sdk.connect())\n",
    "a namespace called as a call": "def status(bb):\n    bb.shields.network.ssh()\n",
    "a sub-namespace called": "def status(bb):\n    bb.shields.files.sandbox()\n",
}


@pytest.mark.parametrize("case", sorted(PLANTED_PYTHON))
def test_the_python_scan_catches_each_planted_old_name(case):
    caller = REPO / "plugins" / "blackbox" / "planted.py"   # never written: the scan reads the text it is given
    assert python_misnamed(caller, _roots(caller), PLANTED_PYTHON[case]), case


#: The File Shield page's lines before its 1.10 fix: five stale calls (and one, refusals, that was right).
OLD_FILES_PAGE = {
    "shields().then(function (all) { return Promise.all([all.files.protected(), all.get(SHIELD)]); })": "protected",
    "files().then(function (shield) { return shield.unprotect(row.item); })": "unprotect",
    "files().then(function (shield) { return shield.sandbox(); }).then(function (view) {": "sandbox",
    "files().then(function (shield) { return shield.openInSandbox(app.id); }).then(function (change) {": "openInSandbox",
}


@pytest.mark.parametrize("line", sorted(OLD_FILES_PAGE))
def test_the_retired_scan_catches_the_old_file_shield_pages_stale_calls(line):
    """A page variable that is not bb or api (``shield``) is read too. The page's sixth line, ``shield.protect(path)``,
    is a call another namespace still has (``agents.protect``): the File Shield page's end-to-end test holds it."""
    assert [name for _line, name in NAMES.retired_uses(line)] == [OLD_FILES_PAGE[line]], line


@pytest.mark.parametrize("text", ["getattr(bb, 'freeze_machine')", "x.unfreeze_signed", "await api.waiting();",
                                  "engine().approvals.waiting()", "registry['waiting']()",
                                  "const approvals = (await engine()).approvals; return approvals.waiting();",
                                  "const findings = engine().findings; findings.recent({limit: 5});",
                                  "return engine()?.approvals?.waiting?.();", "registry?.['waiting']?.();",
                                  "def run(owner):\n    approvals = owner.approvals\n    approvals.waiting()\n"])
def test_the_retired_scan_catches_a_retired_name_written_any_way(text):
    assert NAMES.retired_uses(text), text


@pytest.mark.parametrize("text", ['op("approvals.waiting")', "``findings.recent``", 'load_blackbox("engine.instances")',
                                  "store.waiting", 'state == "waiting"', "agent.protected"])
def test_the_retired_scan_leaves_operation_ids_module_paths_and_fields_alone(text):
    assert not NAMES.retired_uses(text), text


def test_the_script_scan_catches_an_old_name_off_a_client():
    for planted, call in (("V.approvals().then(function (api) { return api.waiting(); });", ("", "waiting")),
                          ("return engine().approvals.waiting();", ("approvals", "waiting")),
                          ("await bb.shields.network.freezeMachine({});", ("network", "freezeMachine")),
                          ("return engine().shields.network.freeze();", ("network", "freeze")),
                          ("await bb.shields.network.ssh();", ("network", "ssh")),
                          ("await bb.shields.files.sandbox();", ("files", "sandbox"))):
        assert call in script_calls(planted) and not _known(*call), planted
