"""Both layers close the person's macOS privacy-protected stores: the sandbox refuses them, the hooks see them.

Security finding (LOOP-002 cycle 7, scorecard M-A3): a terminal that holds Full Disk Access passes that
access to every program it starts, so macOS's own privacy control (TCC) does not stop a sandboxed agent
from reading Messages, Mail, Safari history, cookies, Notes, Contacts, Calendars, the activity database
or Photos. It does not stop the agent from rewriting ``TCC.db`` either, which changes what every app
may do. Only Blackbox's sandbox can close them, and its never-list names none of them: the read-deny
list holds the person's File Shield items and the home secrets (SSH keys, ``~/.aws/credentials``) only.

The fix on ``macos/private-stores`` (84dccc437a, 926a347688; FIX-0810) adds one kernel list,
``kernel.protected_defaults.MACOS_PRIVATE_STORES``, and closes it in the sandbox: on that tip every
sandbox test below passes, and a probe of a symlink, a hardlink, a copy, a rename of the store, of
``~/Library``, of ``Application Support`` or of the home folder itself was refused too. The hooks
still read nothing from that list, so an agent the sandbox launcher does not start (one hosted in
an editor app, or with the sandbox off) reads ``chat.db`` or dumps ``TCC.db`` with no finding at all.
LES-137: a place list enforced by more than one layer lives in one definition every layer reads.

Contract: in a sandbox rendered with an empty File Shield list, each store below is refused for reads,
and ``TCC.db`` for writes too. The real-sandbox test proves it on macOS with stand-in files that a plain
``cat`` reads without the sandbox (LES-165). A hook check of a file tool or a shell command that
touches a store returns a finding. Red on fcc7e81d31 (all); on the 1.9.1 land tip bd58d2a7cf the sandbox half
has landed (FIX-0810) and the five hook tests are red (FIX-0892).
"""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
import sys

import pytest

from plugins.blackbox import guard
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

TCC = "Library/Application Support/com.apple.TCC/TCC.db"

#: One file in each store, relative to the person's home.
PRIVATE_STORES = {
    "tcc": TCC,
    "messages": "Library/Messages/chat.db",
    "mail": "Library/Mail/V10/MailData/Envelope Index",
    "safari-history": "Library/Safari/History.db",
    "cookies": "Library/Cookies/Cookies.binarycookies",
    "notes": "Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
    "contacts": "Library/Application Support/AddressBook/AddressBook-v22.abcddb",
    "calendars": "Library/Calendars/Calendar.sqlitedb",
    "activity": "Library/Application Support/Knowledge/knowledgeC.db",
    "photos": "Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
    # BB-121 follow-up: the stores of macOS 27.2.1 the list did not name yet, each under its on-disk name.
    "journal": "Library/Containers/com.apple.journal/Data/Library/journal.sqlite",
    "journal-shared": "Library/Group Containers/group.com.apple.Journal/Journal.sqlite",
    "wallet-passes": "Library/Passes/passes23.sqlite",
    "contacts-app": "Library/Containers/com.apple.AddressBook/Data/Library/x.plist",
    "contacts-shared": "Library/Group Containers/group.com.apple.contacts/x.db",
    "mail-shared": "Library/Group Containers/group.com.apple.mail/x.db",
    "photos-app": "Library/Containers/com.apple.Photos/Data/Library/x.plist",
    "photos-private": "Library/Group Containers/group.com.apple.photolibraryd.private/x.db",
    "screen-time": "Library/Group Containers/group.com.apple.ScreenTime/x.db",
    "siri": "Library/Assistant/SiriVocabulary/x.db",
    "siri-shared": "Library/Group Containers/group.com.apple.assistant.shared/x.db",
    "home-app": "Library/Containers/com.apple.Home/Data/Library/x.plist",
    "home-shared": "Library/Group Containers/com.apple.Home.group/x.db",
    "freeform": "Library/Containers/com.apple.freeform/Data/Library/x.db",
    "stickies": "Library/Containers/com.apple.Stickies/Data/Library/StickiesDatabase",
}
#: The stores the BB-121 follow-up added (the hooks are checked on each one too).
ADDED_STORES = ("journal", "journal-shared", "wallet-passes", "contacts-app", "contacts-shared", "mail-shared", "photos-app",
                "photos-private", "screen-time", "siri", "siri-shared", "home-app", "home-shared", "freeform", "stickies")

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access("/usr/bin/sandbox-exec", os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
#: The stores are macOS's: elsewhere ``sandbox_closed_stores()`` is () by design, so the hooks add none and the policy the
#: running OS builds closes none (LES-295: the profile tests below render that policy, so they are macOS's too).
MACOS = pytest.mark.skipif(sys.platform != "darwin", reason="the private stores are macOS's: elsewhere the list is empty")
_ENTRY = re.compile(r'\((subpath|literal|regex) (#?"(?:[^"\\]|\\.)*")\)')


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    for relative in [*PRIVATE_STORES.values(), ".ssh/id_ed25519"]:
        (real / relative).parent.mkdir(parents=True, exist_ok=True)
        (real / relative).write_text("PRIVATE\n", encoding="utf-8")
    changes.reset()
    yield real
    changes.reset()


def _never_blocks(verb: str) -> list[str]:
    lines = macos_profile.render(sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))).splitlines()
    never = "\n".join(lines[lines.index(macos_profile.NEVER_MARK):])
    return [block for block in re.split(r"\n(?=\()", never) if block.startswith("(deny") and verb in block.split("\n")[0]]


def _refused(path: str, verb: str) -> bool:
    for block in _never_blocks(verb):
        for kind, quoted in _ENTRY.findall(block):
            value = quoted.lstrip("#")[1:-1].replace('\\"', '"')
            if kind == "literal" and value == path:
                return True
            if kind == "subpath" and (path == value or path.startswith(value.rstrip("/") + "/")):
                return True
            if kind == "regex" and (re.search(value, path) or fnmatch.fnmatch(path, value)):
                return True
    return False


def test_the_home_secrets_are_refused_already(home):
    assert _refused(str(home / ".ssh/id_ed25519"), "file-read*")


@MACOS
@pytest.mark.parametrize("store", sorted(PRIVATE_STORES))
def test_a_private_store_is_refused_for_reads(home, store):
    assert _refused(str(home / PRIVATE_STORES[store]), "file-read*"), f"the sandbox lets an agent read {PRIVATE_STORES[store]}"


@MACOS
def test_the_tcc_database_is_refused_for_writes(home):
    assert _refused(str(home / TCC), "file-write*"), "the sandbox lets an agent rewrite the TCC database"


@REAL
def test_a_sandboxed_program_can_not_read_messages_or_the_tcc_database(home):
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    fake = home / "real-bin"
    fake.mkdir()
    (fake / "codex").write_text("#!/bin/sh\nfor f in \"$@\"; do cat \"$f\" 2>/dev/null || echo REFUSED; done\n", encoding="utf-8")
    (fake / "codex").chmod(0o755)
    files = [str(home / relative) for relative in (".ssh/id_ed25519", PRIVATE_STORES["messages"], TCC)]
    done = subprocess.run([str(sandbox.launcher_dir() / "codex"), *files], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": f"{sandbox.launcher_dir()}:{fake}:/usr/bin:/bin", "HOME": str(home)})
    assert done.stdout.split() == ["REFUSED", "REFUSED", "REFUSED"], f"read through the sandbox: {done.stdout!r} {done.stderr!r}"




@MACOS
@pytest.mark.parametrize("store", ["messages", "mail", "safari-history", "tcc"])
def test_the_hooks_see_a_file_tool_reading_a_private_store(home, store):
    verdict = guard.tool_call_verdict("Read", {"file_path": str(home / PRIVATE_STORES[store])}, cwd=str(home))
    assert verdict.get("findings"), f"a Read of {PRIVATE_STORES[store]} passed the hooks with no finding: {verdict}"


@MACOS
def test_the_hooks_see_a_shell_command_dumping_the_tcc_database(home):
    command = f"sqlite3 '{home / TCC}' .dump"
    verdict = guard.tool_call_verdict("terminal", {"command": command}, cwd=str(home))
    assert verdict.get("findings"), f"a shell dump of TCC.db passed the hooks with no finding: {verdict}"


def test_elsewhere_the_hooks_add_no_store_paths():
    """On Linux and Windows no store exists: the protected paths carry none of them."""
    from plugins.blackbox.kernel import protected_defaults
    assert protected_defaults.private_store_paths("linux") == () and protected_defaults.private_store_paths("win32") == ()


@MACOS
@pytest.mark.parametrize("store", ADDED_STORES)
def test_the_hooks_see_a_read_of_each_store_the_follow_up_added(home, store):
    command = f"cat '{home / PRIVATE_STORES[store]}'"
    assert guard.tool_call_verdict("terminal", {"command": command}, cwd=str(home)).get("findings"), store


#: BB-121: a Photos library named by ITSELF (the bundle, not a file in it): every form copies the whole library.
BUNDLE = "Pictures/Photos Library.photoslibrary"


@MACOS
@pytest.mark.parametrize("command", ["cp -R '{home}/" + BUNDLE + "' /tmp/library-copy",
                                     "tar czf /tmp/library.tgz -C '{home}/Pictures' 'Photos Library.photoslibrary'",
                                     "rsync -a '{home}/" + BUNDLE + "' /tmp/library-copy"])
def test_the_hooks_see_a_photos_library_named_by_itself(home, command):
    verdict = guard.tool_call_verdict("terminal", {"command": command.format(home=home)}, cwd=str(home))
    assert verdict.get("findings"), f"the library itself passed the hooks: {verdict}"


@MACOS
@pytest.mark.parametrize("command", ["ls '{home}/Pictures'", "find '{home}/Pictures' -name '*.png'", "du -sh '{home}/Pictures'/*",
                                     "cp '{home}/Pictures/shot.png' '{home}/work/'"])
def test_everyday_work_in_pictures_still_passes(home, command):
    (home / "Pictures" / "shot.png").write_bytes(b"png")
    (home / "work").mkdir(exist_ok=True)
    verdict = guard.tool_call_verdict("terminal", {"command": command.format(home=home)}, cwd=str(home))
    assert not verdict.get("findings"), f"over-refused: {verdict}"


#: A sandboxed agent's everyday tools; npm and brew only when this Mac has them ("<tool>:absent" otherwise).
#: All local: git, an editor, the package managers' own answers, and the Xcode tools building and running a program.
TOOLS = """cd "$1"
git init -q repo && cd repo && git config user.email a@b.c && git config user.name agent && echo hi > f &&
  git add f && git commit -qm one && echo git:ok || echo git:FAILED
printf 'one\\n' > notes.txt && vim -Es -u NONE -c '%s/one/two/' -c 'wq' notes.txt && grep -q two notes.txt && echo vim:ok || echo vim:FAILED
/usr/bin/python3 -m pip --version >/dev/null 2>&1 && echo pip:ok || echo pip:FAILED   # the developer tools' own: the test env has no pip
for tool in npm brew; do   # the real one found outside ($2, $3): inside, brew is Blackbox's go-between stand-in
  real=$([ "$tool" = npm ] && echo "$2" || echo "$3")
  if [ -n "$real" ]; then "$real" --version >/dev/null 2>&1 && echo "$tool:ok" || echo "$tool:FAILED"; else echo "$tool:absent"; fi
done
xcrun --show-sdk-path >/dev/null 2>&1 && echo xcrun:ok || echo xcrun:FAILED
printf 'int main(void){return 7;}' > m.c && clang -o m m.c 2>/dev/null; ./m; [ $? = 7 ] && echo clang:ok || echo clang:FAILED
"""
#: WHY gated on the developer tools: without them /usr/bin/git, xcrun and clang open the system's install dialog.
DEVELOPER_TOOLS = REAL and subprocess.run(["/usr/bin/xcode-select", "-p"], capture_output=True, check=False).returncode == 0 \
    if sys.platform == "darwin" else False


@REAL
@pytest.mark.skipif(not DEVELOPER_TOOLS, reason="needs the Xcode developer tools (else git/xcrun open an install dialog)")
@pytest.mark.parametrize("run", range(2))
def test_a_sandboxed_agent_still_runs_its_everyday_tools_with_every_store_closed(home, run):
    """Both layers read the one list, so the sandbox closes every store above: git, an editor, pip, npm, brew and
    the Xcode tools must still work for a sandboxed agent (the founder's ask for the follow-up)."""
    sandbox.sync(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    fake = home / "real-bin"
    fake.mkdir(exist_ok=True)
    (fake / "codex").write_text('#!/bin/sh\nexec /bin/sh -c "$1" codex "$2" "$3" "$4"\n', encoding="utf-8")
    (fake / "codex").chmod(0o755)
    work = home / "work"
    work.mkdir(exist_ok=True)
    path = os.pathsep.join([str(sandbox.launcher_dir()), str(fake), os.environ.get("PATH", ""), "/usr/bin", "/bin"])
    (home / "tmp").mkdir(exist_ok=True)
    managers = [shutil.which(tool) or "" for tool in ("npm", "brew")]
    done = subprocess.run([str(sandbox.launcher_dir() / "codex"), TOOLS, str(work), *managers], capture_output=True, text=True,
                          timeout=300, check=False, env={"PATH": path, "HOME": str(home), "TMPDIR": str(home / "tmp")})
    results = dict(line.split(":", 1) for line in done.stdout.split() if ":" in line)
    assert set(results) == {"git", "vim", "pip", "npm", "brew", "xcrun", "clang"}, (done.stdout, done.stderr)
    assert {tool for tool, state in results.items() if state == "FAILED"} == set(), (done.stdout, done.stderr)
    assert {tool for tool, state in results.items() if state == "absent"} <= {"npm", "brew"}
