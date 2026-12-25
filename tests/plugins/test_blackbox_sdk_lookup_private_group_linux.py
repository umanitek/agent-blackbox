"""The SDK's runner-lookup file checks accept a group write only from the person's own private group
(BB-LINUX-PENDING-934e04, live round 2026-12-24 on a fresh Ubuntu desktop).

Ubuntu gives each account its own group and a umask of 002, so ``~/.hermes/blackbox`` and the Hermes Python's folders
came out 0775. The TypeScript client's ``runner_lookup.ts`` refused every group-writable folder above the runner's lookup
and interpreter, so OpenClaw's listener proof could never run and its calls were judged by the plugin, not the service
(with g-w removed by hand it said "proven"). A group write is the person's alone when the group is their private group:
their primary group, named after them, with no members and no other account whose primary group it is.

Contracts, the same in the TypeScript client (``platform/owner_group.ts``, ``runner_lookup.ts``) and the Python one
(``platform/owner_group.py``, ``platform/macos.py``), on account lookups the test stands in (the system's own: Python ``grp``/``pwd``, TypeScript ``getent``; never the
account files, which the catalogue's security scan refuses a plugin to read, release gate 2026-12-25):
* the private group is accepted; a group with a member, a group named for someone else, a group another account has as
  its primary, a group that is not this user's primary, and a listing that can not answer are refused; a directory account whose
  primary group is that number is seen through the lookups (BB-LINUX-154);
* real 0775 folders above an installed lookup: proven installed when their group is private, refused when shared;
  other-write is refused whatever the group;
* the system's own answer for the number (Python ``grp.getgrgid``, TypeScript ``getent group <gid>``) must agree:
  members there, another name there, or no answer, and the group is refused (security review of 09410ff75b);
* TypeScript asks each getent listing once per proof, and its real getent answers as this machine's grp/pwd do.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import re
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
LINUX_ONLY = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="getent is Linux's (a Mac has none)")
SRC = REPO / "plugins/blackbox/sdk/typescript/src"
UID, GID = os.getuid(), os.getgid()   # windows-footgun: ok — the module skips on Windows
ME = pwd.getpwuid(UID).pw_name
HOME_LINE = f"{ME}:x:{UID}:{GID}::/home/{ME}:/bin/bash"

#: A number written in another script's digits (Arabic-Indic): the system's lookups never answer one.
OTHER_DIGITS = str.maketrans("0123456789", "\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669")

#: Each layout of what the system lists, in getent's lines: (group lines, account lines, whether this user's primary
#: group is private).
LAYOUTS = {
    "private": ([f"{ME}:x:{GID}:"], [HOME_LINE], True),
    "a member": ([f"{ME}:x:{GID}:other"], [HOME_LINE], False),
    "named for someone else": ([f"users:x:{GID}:"], [HOME_LINE], False),
    "another account's primary": ([f"{ME}:x:{GID}:"], [HOME_LINE, f"other:x:{UID + 1}:{GID}::/home/other:/bin/bash"], False),
    # BB-LINUX-154: an account a directory serves (no local line), listed by the system's own lookup.
    "a directory account's primary": ([f"{ME}:x:{GID}:"], [HOME_LINE, f"ldapuser:*:{UID + 7}:{GID}:LDAP:/home/ldapuser:/bin/sh"], False),
    "listed twice": ([f"{ME}:x:{GID}:", f"{ME}2:x:{GID}:"], [HOME_LINE], False),
    "group number in another script": ([f"{ME}:x:{str(GID).translate(OTHER_DIGITS)}:"], [HOME_LINE], False),
    "primary number in another script": ([f"{ME}:x:{GID}:"], [f"{ME}:x:{UID}:{str(GID).translate(OTHER_DIGITS)}::/:/bin/sh"], False),
}
#: What the system answers for the number itself: (name, members), or None (no answer).
AGREES = (ME, [])
DISAGREES = {"members there": (ME, ["other"]), "another name there": ("staff", []), "no answer": None}
#: Each listing that can not answer.
SILENT = ["group", "passwd"]
_ASCII = re.compile(r"[0-9]+")


def _python(layout: str, answer=AGREES, silent: str = "") -> owner_group.AccountLookups:
    """The Python lookups for *layout*: its lines as the standard library's records (a line whose number is not ASCII
    digits is one the system would never answer, so it is left out), the number's own *answer*, and *silent* listing
    raising as a lookup that can not answer does."""
    groups, users, _ = LAYOUTS[layout]

    def listing(kind, lines, build):
        def answer_all():
            if silent == kind:
                raise OSError("no answer")
            return [build(line.split(":")) for line in lines if all(_ASCII.fullmatch(f) for f in line.split(":")[2:4 if kind == "passwd" else 3])]
        return answer_all

    def group(gid):
        if answer is None or gid != GID:
            raise KeyError(gid)
        return grp.struct_group((answer[0], "x", gid, answer[1]))
    return owner_group.AccountLookups(
        groups=listing("group", ["root:x:0:", *groups],
                       lambda f: grp.struct_group((f[0], f[1], int(f[2]), [m for m in f[3].split(",") if m]))),
        users=listing("passwd", ["root:x:0:0::/root:/bin/sh", *users],
                      lambda f: pwd.struct_passwd((f[0], f[1], int(f[2]), int(f[3]), f[4], f[5], f[6]))),
        group=group, user=pwd.getpwuid)


def _getent_js(layout: str, answer=AGREES, silent: str = "", counted: bool = False) -> str:
    """A TypeScript getent stand-in for *layout*: ``group`` and ``passwd`` list its lines, ``group <gid>`` gives the
    number's *answer*; *silent* answers null; *counted* records each call in ``asked``."""
    groups, users, _ = LAYOUTS[layout]
    listed = {"group": "\n".join(["root:x:0:", *groups]) + "\n", "passwd": "\n".join(["root:x:0:0::/root:/bin/sh", *users]) + "\n"}
    if silent:
        listed[silent] = None
    one = None if answer is None else f"{answer[0]}:x:{GID}:{','.join(answer[1])}\n"
    push = 'asked.push(args.join(" "));' if counted else ""
    return (f"const asked: string[] = [];\n"
            f"const listed: Record<string, string | null> = {json.dumps(listed)};\n"
            f"const getent = (args: string[]) => {{ {push} "
            f"return args.length === 1 ? listed[args[0]] : (args[1] === {json.dumps(str(GID))} ? {json.dumps(one)} : null); }};\n"
            f'import {{ lookupsFrom, personalGroup, systemLookups }} from "{(SRC / "platform/owner_group.ts").as_uri()}";\n')


def _typescript(tmp: Path, body: str) -> object:
    script = tmp / "check.mts"
    script.write_text(f'import * as lookup from "{(SRC / "platform/runner_lookup.ts").as_uri()}";\n{body}', encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout)


@pytest.mark.parametrize("layout", sorted(LAYOUTS))
def test_the_python_rule(layout):
    assert owner_group.personal_group(GID, _python(layout)) is LAYOUTS[layout][2]
    assert owner_group.personal_group(GID + 1, _python(layout)) is False, "not my primary group"


@NEEDS_TSX
@pytest.mark.parametrize("layout", sorted(LAYOUTS))
def test_the_typescript_rule(tmp_path, layout):
    body = _getent_js(layout) + (f"process.stdout.write(JSON.stringify([personalGroup({GID}, lookupsFrom(getent)), "
                                 f"personalGroup({GID + 1}, lookupsFrom(getent))]));\n")
    assert _typescript(tmp_path, body) == [LAYOUTS[layout][2], False]


@pytest.mark.parametrize("change", sorted(DISAGREES))
def test_the_python_rule_refuses_when_the_numbers_own_answer_disagrees(change):
    assert owner_group.personal_group(GID, _python("private", DISAGREES[change])) is False, change


@NEEDS_TSX
@pytest.mark.parametrize("change", sorted(DISAGREES))
def test_the_typescript_rule_refuses_when_the_numbers_own_answer_disagrees(tmp_path, change):
    body = _getent_js("private", DISAGREES[change]) + f"process.stdout.write(JSON.stringify(personalGroup({GID}, lookupsFrom(getent))));\n"
    assert _typescript(tmp_path, body) is False, change


@pytest.mark.parametrize("silent", SILENT)
def test_the_python_rule_refuses_when_a_listing_can_not_answer(silent):
    assert owner_group.personal_group(GID, _python("private", silent=silent)) is False


@NEEDS_TSX
@pytest.mark.parametrize("silent", SILENT)
def test_the_typescript_rule_refuses_when_a_listing_can_not_answer(tmp_path, silent):
    body = _getent_js("private", silent=silent) + f"process.stdout.write(JSON.stringify(personalGroup({GID}, lookupsFrom(getent))));\n"
    assert _typescript(tmp_path, body) is False


@NEEDS_TSX
@LINUX_ONLY
def test_the_typescript_getent_answers_as_this_machines_grp_and_pwd(tmp_path):
    """The real getent, by its fixed place: the number's answer and the listings match the standard library's."""
    body = (f'import {{ systemLookups }} from "{(SRC / "platform/owner_group.ts").as_uri()}";\n'
            f"const found = systemLookups();\n"
            f"process.stdout.write(JSON.stringify([found.group({GID}), found.groups()?.find((g) => g.gid === {GID}) ?? null, "
            f"found.users()?.find((u) => u.uid === {UID}) ?? null]));\n")
    one, listed, me = _typescript(tmp_path, body)
    real = grp.getgrgid(GID)
    assert one == listed == {"name": real.gr_name, "gid": GID, "members": list(real.gr_mem)}
    assert me == {"name": ME, "uid": UID, "gid": GID}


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
           (0o775, "another account's primary", False), (0o775, "a directory account's primary", False),
           (0o777, "private", False)]
FOLDER_IDS = ["0755", "0775 private", "0775 shared", "0775 two accounts", "0775 a directory account", "0777 private"]


@pytest.mark.parametrize("mode, layout, installed", FOLDERS, ids=FOLDER_IDS)
def test_python_lookup_installed_under_a_group_writable_folder(tmp_path, monkeypatch, mode, layout, installed):
    """Red on 9adbfda39f for 0775 private: every group-writable folder refused."""
    home = _installed(tmp_path, mode)
    monkeypatch.setattr(owner_group, "ACCOUNT_LOOKUPS", _python(layout))
    assert sdk_lookup.lookup_installed(home) is installed


@NEEDS_TSX
@pytest.mark.parametrize("mode, layout, installed", FOLDERS, ids=FOLDER_IDS)
def test_typescript_lookup_installed_under_a_group_writable_folder(tmp_path, mode, layout, installed):
    """Red on 9adbfda39f for 0775 private (live: Ubuntu's ~/.hermes/blackbox at 0775, OpenClaw judged by the plugin)."""
    home = _installed(tmp_path, mode)
    body = _getent_js(layout) + f"process.stdout.write(JSON.stringify(lookup.lookupInstalled({json.dumps(str(home))}, lookupsFrom(getent))));\n"
    assert _typescript(tmp_path, body) is installed


@NEEDS_TSX
def test_typescript_asks_each_getent_question_once_per_proof(tmp_path):
    """getent is a process: one proof asks each listing and the number's answer once, however many folders and files
    share the group; a second proof asks again (nothing is kept past it)."""
    home = _installed(tmp_path, 0o775)
    body = _getent_js("private", counted=True) + (
        f"const first = lookup.lookupInstalled({json.dumps(str(home))}, lookupsFrom(getent));\n"
        f"const once = [...asked].sort();\n"
        f"const second = lookup.lookupInstalled({json.dumps(str(home))}, lookupsFrom(getent));\n"
        f"process.stdout.write(JSON.stringify([first, once, second, asked.length]));\n")
    first, once, second, total = _typescript(tmp_path, body)
    assert first is True and second is True
    assert once == sorted(["group", "passwd", f"group {GID}"]), once
    assert total == 6
