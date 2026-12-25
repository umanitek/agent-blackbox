"""The SDK's runner-lookup file checks accept a group write only from the person's own private group
(BB-LINUX-PENDING-934e04, live round 2026-12-24 on a fresh Ubuntu desktop).

Ubuntu gives each account its own group and a umask of 002, so ``~/.hermes/blackbox`` and the Hermes Python's folders
came out 0775. The TypeScript client's ``runner_lookup.ts`` refused every group-writable folder above the runner's lookup
and interpreter, so OpenClaw's listener proof could never run and its calls were judged by the plugin, not the service
(with g-w removed by hand it said "proven"). A group write is the person's alone when the group is their private group:
their primary group, named after them, with no members and no other account whose primary group it is.

Contracts, the same in the TypeScript client (``platform/owner_group.ts``, ``runner_lookup.ts``) and the Python one
(``platform/owner_group.py``, ``platform/macos.py``), on account files the test writes:
* the private group is accepted; a group with a member, a group named for someone else, a group another account has as
  its primary, a group that is not this user's primary, and unreadable account files are refused;
* real 0775 folders above an installed lookup: proven installed when their group is private, refused when shared;
  other-write is refused whatever the group;
* the system's own group lookup (Python ``grp.getgrgid``, TypeScript ``getent group``: NSS, a directory service
  included) must agree: members there, another name there, or no answer, and the group is refused (security review of
  09410ff75b: a directory-service group with the same number and other members). The tests stand that answer in.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "plugins" / "blackbox" / "sdk" / "python") not in sys.path:
    sys.path.insert(0, str(REPO / "plugins" / "blackbox" / "sdk" / "python"))

from _lookup_record import runner_record
from blackbox.platform import macos as sdk_lookup
from blackbox.platform import owner_group

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX accounts")
TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")
NEEDS_TSX = pytest.mark.skipif(TSX is None, reason="tsx runs the SDK's TypeScript (npm install in the main checkout)")
SRC = REPO / "plugins/blackbox/sdk/typescript/src"
UID, GID = os.getuid(), os.getgid()   # windows-footgun: ok — the module skips on Windows
ME = pwd.getpwuid(UID).pw_name

#: A number written in another script's digits (Arabic-Indic): Python's int() reads it, the account files never hold it.
OTHER_DIGITS = str.maketrans("0123456789", "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669")

#: Each layout of the account files: (group lines, passwd lines) -> whether this user's primary group is private.
LAYOUTS = {
    "private": ([f"{ME}:x:{GID}:"], [f"{ME}:x:{UID}:{GID}::/home/{ME}:/bin/bash"], True),
    "a member": ([f"{ME}:x:{GID}:other"], [f"{ME}:x:{UID}:{GID}::/home/{ME}:/bin/bash"], False),
    "named for someone else": ([f"users:x:{GID}:"], [f"{ME}:x:{UID}:{GID}::/home/{ME}:/bin/bash"], False),
    "another account's primary": ([f"{ME}:x:{GID}:"], [f"{ME}:x:{UID}:{GID}::/home/{ME}:/bin/bash",
                                                       f"other:x:{UID + 1}:{GID}::/home/other:/bin/bash"], False),
    "listed twice": ([f"{ME}:x:{GID}:", f"{ME}2:x:{GID}:"], [f"{ME}:x:{UID}:{GID}::/home/{ME}:/bin/bash"], False),
    # Red on b8010bf61f in Python only (``\d`` and int() took them); TypeScript refused already.
    "group number in another script": ([f"{ME}:x:{str(GID).translate(OTHER_DIGITS)}:"],
                                       [f"{ME}:x:{UID}:{GID}::/home/{ME}:/bin/bash"], False),
    "primary number in another script": ([f"{ME}:x:{GID}:"],
                                         [f"{ME}:x:{UID}:{str(GID).translate(OTHER_DIGITS)}::/home/{ME}:/bin/bash"], False),
}


#: What the system's group lookup answers for this user's primary group: (name, members), or None (no answer).
AGREES = (ME, [])
#: Each way the system's lookup can disagree with the files' private group.
DISAGREES = {"members there": (ME, ["other"]), "another name there": ("staff", []), "no answer": None}


@pytest.fixture
def system_says(monkeypatch):
    """Stand the system's answer in for ``grp.getgrgid`` (Python); returns a setter."""
    said = {"answer": AGREES}

    def getgrgid(gid):
        if said["answer"] is None:
            raise KeyError(gid)
        name, members = said["answer"]
        return grp.struct_group((name, "x", gid, members))
    monkeypatch.setattr(grp, "getgrgid", getgrgid)
    return lambda answer: said.update(answer=answer)


def _lookup_js(answer) -> str:
    """The TypeScript ``lookup`` standing in for getent: *answer* (name, members) or None."""
    return "() => null" if answer is None else f"() => ({{ name: {json.dumps(answer[0])}, members: {json.dumps(answer[1])} }})"


def _files(tmp: Path, layout: str) -> tuple[str, str]:
    groups, users, _ = LAYOUTS[layout]
    (tmp / "group").write_text("root:x:0:\n" + "\n".join(groups) + "\n", encoding="utf-8")
    (tmp / "passwd").write_text("root:x:0:0::/root:/bin/sh\n" + "\n".join(users) + "\n", encoding="utf-8")
    return str(tmp / "group"), str(tmp / "passwd")


@pytest.mark.parametrize("layout", sorted(LAYOUTS))
def test_the_python_rule(tmp_path, system_says, layout):
    group, passwd = _files(tmp_path, layout)
    assert owner_group.personal_group(GID, owner_group.AccountFiles(group, passwd)) is LAYOUTS[layout][2]
    assert owner_group.personal_group(GID + 1, owner_group.AccountFiles(group, passwd)) is False, "not my primary group"
    assert owner_group.personal_group(GID, owner_group.AccountFiles(str(tmp_path / "none"), passwd)) is False


def _typescript(tmp: Path, body: str) -> object:
    script = tmp / "check.mts"
    script.write_text(f'import * as lookup from "{(SRC / "platform/runner_lookup.ts").as_uri()}";\n{body}', encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


@NEEDS_TSX
@pytest.mark.parametrize("layout", sorted(LAYOUTS))
def test_the_typescript_rule(tmp_path, layout):
    group, passwd = _files(tmp_path, layout)
    body = (f'import {{ personalGroup }} from "{(SRC / "platform/owner_group.ts").as_uri()}";\n'
            f"const files = {{ group: {json.dumps(group)}, passwd: {json.dumps(passwd)}, lookup: {_lookup_js(AGREES)} }};\n"
            f"process.stdout.write(JSON.stringify([personalGroup({GID}, files), personalGroup({GID + 1}, files)]));\n")
    assert _typescript(tmp_path, body) == [LAYOUTS[layout][2], False]


@pytest.mark.parametrize("change", sorted(DISAGREES))
def test_the_python_rule_refuses_when_the_system_lookup_disagrees(tmp_path, system_says, change):
    """Red on 09410ff75b: only /etc/group was read, so a directory-service group of the same number with other members
    was taken for the person's private one."""
    group, passwd = _files(tmp_path, "private")
    system_says(DISAGREES[change])
    assert owner_group.personal_group(GID, owner_group.AccountFiles(group, passwd)) is False, change


@NEEDS_TSX
@pytest.mark.parametrize("change", sorted(DISAGREES))
def test_the_typescript_rule_refuses_when_the_system_lookup_disagrees(tmp_path, change):
    group, passwd = _files(tmp_path, "private")
    body = (f'import {{ personalGroup }} from "{(SRC / "platform/owner_group.ts").as_uri()}";\n'
            f"const files = {{ group: {json.dumps(group)}, passwd: {json.dumps(passwd)}, lookup: {_lookup_js(DISAGREES[change])} }};\n"
            f"process.stdout.write(JSON.stringify(personalGroup({GID}, files)));\n")
    assert _typescript(tmp_path, body) is False, change


@NEEDS_TSX
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="getent is Linux's (a Mac has none: the TypeScript lookup answers null there)")
def test_the_typescript_system_lookup_reads_this_machines_group():
    """getent, the system's program, answers for this user's primary group as the system's own lookup does."""
    script = (f'import {{ systemGroup }} from "{(SRC / "platform/owner_group.ts").as_uri()}";\n'
              f"process.stdout.write(JSON.stringify(systemGroup({GID})));\n")
    path = Path(os.environ.get("TMPDIR", "/tmp")) / f"getent-{os.getpid()}.mts"
    path.write_text(script, encoding="utf-8")
    try:
        done = subprocess.run([TSX, str(path)], capture_output=True, text=True, timeout=120, check=False)
    finally:
        path.unlink()
    assert done.returncode == 0, done.stderr[-2000:]
    real = grp.getgrgid(GID)
    assert json.loads(done.stdout) == {"name": real.gr_name, "members": list(real.gr_mem)}


def _installed(tmp: Path, mode: int) -> Path:
    """A home with the runner's lookup and record (this interpreter), its folder and the one above it at *mode*, both of
    this user's primary group, as Ubuntu's umask 002 leaves ~/.hermes/blackbox."""
    home = tmp / "home" / ".hermes" / "blackbox"
    (home / "agent-hooks").mkdir(parents=True)
    (home / "agent-hooks" / "judge-here.json").write_text(runner_record(sys.executable), encoding="utf-8")
    (home / "agent-hooks" / "dashboard_lookup.py").write_text("print('{}')\n", encoding="utf-8")
    for path in ((home / "agent-hooks" / "judge-here.json"), (home / "agent-hooks" / "dashboard_lookup.py")):
        path.chmod(0o644)
    (home / "agent-hooks").chmod(0o755)
    for folder in (home, home.parent):
        os.chown(folder, UID, GID)
        folder.chmod(mode)
    return home


#: The folder modes above the lookup, and each account layout: whether the lookup counts as installed.
FOLDERS = [(0o755, "a member", True), (0o775, "private", True), (0o775, "a member", False),
           (0o775, "another account's primary", False), (0o777, "private", False)]


@pytest.mark.parametrize("mode, layout, installed", FOLDERS, ids=["0755", "0775 private", "0775 shared", "0775 two accounts",
                                                                   "0777 private"])
def test_python_lookup_installed_under_a_group_writable_folder(tmp_path, monkeypatch, system_says, mode, layout, installed):
    """Red on 9adbfda39f for 0775 private: every group-writable folder refused."""
    home = _installed(tmp_path, mode)
    group, passwd = _files(tmp_path, layout)
    monkeypatch.setattr(owner_group, "ACCOUNT_FILES", owner_group.AccountFiles(group, passwd), raising=False)
    assert sdk_lookup.lookup_installed(home) is installed


@NEEDS_TSX
@pytest.mark.parametrize("mode, layout, installed", FOLDERS, ids=["0755", "0775 private", "0775 shared", "0775 two accounts",
                                                                   "0777 private"])
def test_typescript_lookup_installed_under_a_group_writable_folder(tmp_path, mode, layout, installed):
    """Red on 9adbfda39f for 0775 private (live: Ubuntu's ~/.hermes/blackbox at 0775, OpenClaw judged by the plugin)."""
    home = _installed(tmp_path, mode)
    group, passwd = _files(tmp_path, layout)
    body = (f"const files = {{ group: {json.dumps(group)}, passwd: {json.dumps(passwd)}, lookup: {_lookup_js(AGREES)} }};\n"
            f"process.stdout.write(JSON.stringify(lookup.lookupInstalled({json.dumps(str(home))}, files)));\n")
    assert _typescript(tmp_path, body) is installed



@NEEDS_TSX
def test_typescript_asks_the_system_lookup_once_per_group_for_each_proof(tmp_path):
    """getent is a process: one proof asks it once per group, however many folders and files share the group; the
    next proof asks again (nothing is kept past the proof)."""
    home = _installed(tmp_path, 0o775)
    group, passwd = _files(tmp_path, "private")
    body = (f"const asked: number[] = [];\n"
            f"const files = {{ group: {json.dumps(group)}, passwd: {json.dumps(passwd)}, "
            f"lookup: (gid: number) => {{ asked.push(gid); return {{ name: {json.dumps(ME)}, members: [] }}; }} }};\n"
            f"const first = lookup.lookupInstalled({json.dumps(str(home))}, files);\n"
            f"const once = [...asked];\n"
            f"const second = lookup.lookupInstalled({json.dumps(str(home))}, files);\n"
            f"process.stdout.write(JSON.stringify([first, once, second, asked.length]));\n")
    first, once, second, total = _typescript(tmp_path, body)
    assert first is True and second is True
    assert once == [GID], once                  # red on b8010bf61f: asked once per group-writable file and folder
    assert total == 2
