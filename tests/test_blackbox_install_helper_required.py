"""The system protection helper is a part of every Blackbox install (DEC-230, DEC-231).

* A NEW install has the helper or is not made: no question, the download checked before anything on the
  machine changes, the password asked first; whatever is missing stops it, undone, with the reason and what
  to do.
* An UPDATE never removes or weakens protection: what it had keeps running and the update goes on.
* One list says on which systems it is required; another repository or branch brings its own helper.
* BB-LINUX-109 (clean-machine round, 1.9): off umanitek main the release's helper is known only from the
  checkout, and the step after the checkout never compared versions again, so an older helper was
  downloaded and handed over (the helper refused it) and the person was told "no password". The checks
  run again once the checkout names its helper.

These run the installer's real main(), install record and rollback in a temporary HOME. sudo, the helper, the
download server and the machine's answers (systemd, administrator, terminal) are stand-ins: nothing runs as root.
"""

from __future__ import annotations

import hashlib
import re
import shlex
import subprocess
from pathlib import Path

import pytest

from tests.plugins._blackbox_installer_shell import functions_with_callees
from tests.test_blackbox_install_all_or_nothing import REPO, TEXT, _sandbox
from tests.test_blackbox_install_other_launcher import PROVIDED, QUIET, _install

HELPER = b"the released helper"
SHA = hashlib.sha256(HELPER).hexdigest()
ASSETS = [f"blackbox-netd-{system}-{arch}" for system in ("darwin", "linux") for arch in ("arm64", "x86_64")]
OURS = ["preflight_system_protection", "install_required_helper", "forget_helper_download", "linux_hooks_only_notice"]
MANIFEST = REPO / "plugins" / "blackbox" / "helper" / "release-manifest.txt"


def _values(sha: str, version: str = "9.9.9") -> str:
    return f"version {version}\n" + "".join(f"{sha}  {asset}\n" for asset in ASSETS)


@pytest.fixture()
def machine(tmp_path: Path) -> dict[str, Path]:
    paths = _sandbox(tmp_path)
    paths.update(commands=paths["home"] / ".local" / "bin", daemon=paths["home"] / "LaunchDaemons" / "netd.plist",
                 receipt=paths["home"] / "netd-installed", asked=tmp_path / "asked", served=tmp_path / "served", tmp=tmp_path / "private-tmp")
    paths["tmp"].mkdir()
    paths["served"].write_bytes(HELPER)
    return paths


def _helper_installed(machine: dict[str, Path], sha: str = "a" * 64) -> None:
    """A helper an earlier install put there."""
    machine["daemon"].parent.mkdir(parents=True, exist_ok=True)
    machine["daemon"].write_text("earlier helper", encoding="utf-8")
    machine["receipt"].write_text(f"sha256 {sha}\n", encoding="utf-8")


def _blackbox_installed(machine: dict[str, Path]) -> None:
    folder = machine["hermes"] / "blackbox" / "install-manifest"
    folder.mkdir(parents=True)
    (folder / "manifest.tsv").write_text("", encoding="utf-8")


def _run(machine: dict[str, Path], *, os_name: str = "macos", terminal: bool = True, admin: bool = True, password: bool = True,
         systemd: bool = True, server: bool = True, extra: str = "", uid: int = 501, **install):
    bin_dir, log = machine["bin"], shlex.quote(str(machine["asked"]))
    daemon, receipt = (shlex.quote(str(machine[name])) for name in ("daemon", "receipt"))
    (bin_dir / "curl").write_text(
        f'#!/bin/sh\necho "DOWNLOAD $*" >>{log}\n[ {int(server)} = 1 ] || exit 22\n'
        f'while [ "$1" != -o ]; do shift; done\ncat {shlex.quote(str(machine["served"]))} >"$2"\n', encoding="utf-8")
    # sudo: `-n true` is "no password needed" (never, here); an install leaves the helper's service and receipt.
    (bin_dir / "sudo").write_text(f"""#!/bin/sh
[ "$1" = -n ] && shift
case "$1" in -k) exit 0 ;; true) exit 1 ;; esac
for word in "$@"; do last="$word"; case "$word" in install|uninstall) verb="$word" ;; esac; done
echo "ROOT $verb" >>{log}
[ {int(password)} = 1 ] || exit 1
case "$verb" in
  install) mkdir -p "$(dirname {daemon})"; echo "new helper" >{daemon}; echo "sha256 {SHA}" >{receipt} ;;
  uninstall) rm -f {daemon} {receipt} ;;
esac
""", encoding="utf-8")
    for tool in ("curl", "sudo"):
        (bin_dir / tool).chmod(0o755)
    env = f"""
{functions_with_callees(TEXT, OURS, provided=(PROVIDED - set(OURS) - {"sudo_with_tty", "forget_sudo"}) | {"systemd_unavailable"})}
system_sudo() {{ printf '%s' {shlex.quote(str(bin_dir / "sudo"))}; }}
blackbox_terminal_here() {{ return {0 if terminal else 1}; }}
systemd_unavailable() {{ {'return 1' if systemd else 'echo "systemd is not installed"'}; }}
blackbox_has_dkg_state() {{ return 1; }}
id() {{ case "$1" in -Gn) echo "staff{' admin' if admin else ''}" ;; *) echo {uid} ;; esac; }}
TMPDIR={shlex.quote(str(machine["tmp"]))}
OS={os_name}
REPO_DIR=""
BLACKBOX_SYSTEM_PROTECTION=""
BLACKBOX_SYSTEM_PROTECTION_STATE=""
BLACKBOX_HELPER_FOLDER="" BLACKBOX_HELPER_CHECKED_SHA="" BLACKBOX_NEW_INSTALL=""
BLACKBOX_HELPER_PATH="" BLACKBOX_HELPER_SHA256=""
BLACKBOX_HELPER_RECEIPT={receipt}
BLACKBOX_HELPER_KEY_DIR="$HOME/key"
BLACKBOX_HELPER_SYSTEMS="macos linux"   # both, whatever the release ships: these tests bring their own values
{_mac_password_line()}
BLACKBOX_INSTALL_SCRIPT=""
REPO_URL="https://github.com/umanitek/agent-blackbox.git"
REPO_BRANCH=main
BLACKBOX_HELPER_RELEASE={shlex.quote(_values(SHA))}
{extra}
"""
    return _install(machine, env=env, **install)


def _mac_password_line() -> str:
    """The installer's own BLACKBOX_ADMIN_PROMPT for a Mac."""
    return next(line.strip().rstrip(";").strip() for line in TEXT.splitlines() if "BLACKBOX_ADMIN_PROMPT=\"Your Mac" in line)


def _asked(machine: dict[str, Path]) -> list[str]:
    return machine["asked"].read_text(encoding="utf-8").splitlines() if machine["asked"].exists() else []


def _files(home: Path) -> set[str]:
    return {str(path.relative_to(home)) for path in home.rglob("*")}


# ── A new install ───────────────────────────────────────────────────────────────────────────────

def test_a_new_install_checks_the_download_then_asks_for_the_password_then_begins(machine):
    result = _run(machine)
    said = result.stdout
    assert result.returncode == 0 and "INSTALLED" in said, said + result.stderr
    assert _asked(machine)[0].startswith("DOWNLOAD ") and _asked(machine)[1:] == ["ROOT install"]
    assert said.index("password is asked here in the terminal") < said.index("CLONED"), "the person is still there for the password"
    assert said.count("password") == 1 and "[Y/n]" not in said and "Skip" not in said, "one plain line, no question"
    assert machine["daemon"].read_text(encoding="utf-8") == "new helper\n"
    assert not list(machine["tmp"].iterdir()), "the private download folder is gone"


NOT_POSSIBLE = {
    "download-missing": ({"server": False}, "could not be downloaded", "Run this again"),
    "another-file": ({"tampered": True}, "could not be downloaded and checked", "Run this again"),
    "nobody-at-a-terminal": ({"terminal": False}, "nobody is at a terminal", "Open a terminal"),
    "not-an-administrator": ({"admin": False}, "not an administrator", "administrator's account"),
    "no-password": ({"password": False}, "was not installed (no password", "Run this again"),
    "linux-without-systemd": ({"os_name": "linux", "systemd": False}, "systemd is not installed", "a Linux that runs systemd"),
}


def _arranged(machine: dict[str, Path], how: dict) -> dict:
    how = dict(how)
    if how.pop("tampered", False):
        machine["served"].write_bytes(b"something else")
    return how


@pytest.mark.parametrize("case", NOT_POSSIBLE)
def test_a_new_install_that_can_not_have_the_helper_stops_and_leaves_nothing(machine, case):
    how, why, advice = NOT_POSSIBLE[case]
    before = _files(machine["home"])

    result = _run(machine, **_arranged(machine, how))

    assert result.returncode == 1 and "CLONED" not in result.stdout, result.stdout + result.stderr
    assert "required part" in result.stdout and why in result.stdout and advice in result.stdout, result.stdout
    assert _files(machine["home"]) == before and not list(machine["tmp"].iterdir())
    if case != "no-password":
        assert "ROOT install" not in _asked(machine), "nothing is asked of the administrator for an install that can not be"


def test_a_later_failure_of_a_new_install_takes_the_helper_away_again(machine):
    before = _files(machine["home"])
    result = _run(machine, fails_at_the_end=True, extra='BLACKBOX_HELPER_PROGRAM=blackbox-netd')
    assert result.returncode != 0 and _asked(machine)[-1] == "ROOT uninstall", result.stdout + result.stderr
    assert not machine["daemon"].exists() and not machine["root"].exists()
    assert _files(machine["home"]) - before <= {"LaunchDaemons"}, "the stand-in helper's own folder at most"


def test_the_command_that_is_printed_when_nobody_is_there_to_remove_it_works_as_it_stands(machine):
    """The password is needed again to take the helper away; without it, the person is given one command."""
    program = machine["home"] / "Library" / "Application Support" / "Blackbox" / "netd" / "blackbox-netd"
    sudo = machine["bin"] / "sudo"
    result = _run(machine, fails_at_the_end=True, extra=f"""BLACKBOX_HELPER_PROGRAM={shlex.quote(str(program))}
verify_install() {{ printf '#!/bin/sh\\n[ "$1" = -n ] && exit 1\\nfor word in "$@"; do echo "WORD $word"; done\\n' >{shlex.quote(str(sudo))}; return 1; }}""")
    assert result.returncode != 0 and machine["daemon"].exists()
    said = result.stdout + result.stderr
    command = re.search(r"remove it with: (.+)", said)
    assert command is not None, said
    ran = subprocess.run(["/bin/bash", "-c", command[1]], capture_output=True, text=True, check=False,
                         env={"PATH": f"{machine['bin']}:/usr/bin:/bin"})
    assert ran.stdout.splitlines() == [f"WORD {program}", "WORD uninstall"], (command[1], ran.stderr)


def test_the_key_of_a_helper_taken_away_again_goes_with_it(machine):
    result = _run(machine, fails_at_the_end=True, extra="""BLACKBOX_HELPER_PROGRAM=blackbox-netd
verify_install() { mkdir -p "$BLACKBOX_HELPER_KEY_DIR"; echo key >"$BLACKBOX_HELPER_KEY_DIR/plan.key"; return 1; }""")
    assert result.returncode != 0 and not (machine["home"] / "key").exists(), result.stdout + result.stderr


@pytest.mark.parametrize("same", [True, False], ids=["the-same", "another-version"])
def test_an_install_after_a_failed_one_accepts_the_helper_that_is_still_there(machine, same):
    """No Blackbox, but its helper: what a failed install leaves when nobody could give the password again."""
    _helper_installed(machine, SHA if same else "a" * 64)
    result = _run(machine, terminal=not same)
    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    assert _asked(machine) == [] if same else _asked(machine)[-1] == "ROOT install"


# ── An update ───────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("case", NOT_POSSIBLE)
def test_an_update_that_can_not_replace_the_helper_keeps_it_and_goes_on(machine, case):
    how, why, _advice = NOT_POSSIBLE[case]
    _blackbox_installed(machine)
    _helper_installed(machine)

    result = _run(machine, **_arranged(machine, how))

    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    assert "was not updated" in result.stdout and why in result.stdout and "still installed and running" in result.stdout
    assert machine["daemon"].read_text(encoding="utf-8") == "earlier helper" and "a" * 64 in machine["receipt"].read_text(encoding="utf-8")
    assert "ROOT uninstall" not in _asked(machine)


@pytest.mark.parametrize("case", NOT_POSSIBLE)
def test_an_update_of_a_blackbox_without_the_helper_goes_on_and_says_it_was_not_added(machine, case):
    how, why, _advice = NOT_POSSIBLE[case]
    _blackbox_installed(machine)
    result = _run(machine, **_arranged(machine, how))
    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    assert "was not added" in result.stdout and why in result.stdout


def test_an_update_replaces_an_older_helper_and_leaves_the_same_one_alone(machine):
    _blackbox_installed(machine)
    _helper_installed(machine)
    assert _run(machine).returncode == 0 and machine["daemon"].read_text(encoding="utf-8") == "new helper\n"
    machine["asked"].unlink()
    again = _run(machine, terminal=False)
    assert again.returncode == 0 and "up to date" in again.stdout and _asked(machine) == [], "nothing is downloaded or asked"


def test_a_failed_update_keeps_the_earlier_helper(machine):
    """The run fails later, for another reason: rollback leaves the helper that was there before."""
    _blackbox_installed(machine)
    _helper_installed(machine, SHA)
    result = _run(machine, fails_at_the_end=True)
    assert result.returncode != 0 and "ROOT uninstall" not in _asked(machine) and machine["daemon"].exists()


# ── Whose helper ────────────────────────────────────────────────────────────────────────────────

def test_the_installer_carries_the_release_manifests_own_values():
    """The one place they are written twice: a release changes both."""
    carried = re.search(r'^BLACKBOX_HELPER_RELEASE="([^"]*)"$', TEXT, re.MULTILINE)
    lines = [line for line in MANIFEST.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
    assert carried is not None and carried[1].splitlines() == lines


def _checkout_with(values: str) -> str:
    """resolve_repo as the launcher tests have it, with a checkout that names its own helper."""
    return f"""
REPO_BRANCH=mine
resolve_repo() {{
    echo CLONED
    REPO_DIR="$BLACKBOX_INSTALL_ROOT"
    mkdir -p "$REPO_DIR/plugins/blackbox/helper" "$REPO_DIR/.hermes/bin"
    echo "name: blackbox" >"$REPO_DIR/plugins/blackbox/plugin.yaml"
    printf '%s' {shlex.quote(values)} >"$REPO_DIR/plugins/blackbox/helper/release-manifest.txt"
}}
"""


def test_another_branch_installs_the_helper_its_own_checkout_names(machine):
    machine["served"].write_bytes(b"the branch's helper")
    result = _run(machine, extra=_checkout_with(_values(hashlib.sha256(b"the branch's helper").hexdigest(), "3.3.3")))
    assert result.returncode == 0 and "INSTALLED" in result.stdout, result.stdout + result.stderr
    assert "blackbox-helper-v3.3.3" in _asked(machine)[0] and _asked(machine)[1] == "ROOT install"


def test_another_branch_whose_helper_does_not_match_is_undone(machine):
    before = _files(machine["home"])
    result = _run(machine, extra=_checkout_with(_values("b" * 64)))
    assert result.returncode == 1 and "required part" in result.stdout and "ROOT install" not in _asked(machine)
    assert not machine["root"].exists() and _files(machine["home"]) == before


def test_a_release_published_during_the_install_does_not_stop_it(machine):
    """This release's own branch: the checkout already names the next helper; the checked one stays."""
    result = _run(machine, extra=_checkout_with(_values("b" * 64)).replace("REPO_BRANCH=mine\n", ""))
    assert result.returncode == 0 and _asked(machine)[1:] == ["ROOT install"], result.stdout + result.stderr


# ── Where it is required ────────────────────────────────────────────────────────────────────────

def test_a_system_taken_off_the_list_installs_without_it_and_says_so(machine):
    result = _run(machine, os_name="linux", systemd=False, terminal=False, extra='BLACKBOX_HELPER_SYSTEMS="macos"')
    assert "SKIPPED" not in result.stdout
    assert result.returncode == 0 and _asked(machine) == [], result.stdout + result.stderr
    assert "hooks only, without the agent sandbox" in result.stdout


ASSET_SYSTEM = {"macos": "darwin", "linux": "linux"}


def test_every_system_that_requires_the_helper_has_its_files_in_the_release():
    """A system on the list whose files the release does not name would stop every new install there. Linux goes on
    the list in the commit that adds its files."""
    systems = re.search(r'^BLACKBOX_HELPER_SYSTEMS="([^"]*)"', TEXT, re.MULTILINE)
    carried = re.search(r'^BLACKBOX_HELPER_RELEASE="([^"]*)"$', TEXT, re.MULTILINE)
    assert systems is not None and carried is not None and systems[1].split()
    for values in (carried[1], MANIFEST.read_text(encoding="utf-8")):
        named = {line.split()[1] for line in values.splitlines() if re.fullmatch(r"[0-9a-f]{64}  \S+", line)}
        for system in systems[1].split():
            assert {f"blackbox-netd-{ASSET_SYSTEM[system]}-{arch}" for arch in ("arm64", "x86_64")} <= named, system


def test_the_password_line_says_where_the_password_is_asked(machine):
    assert "Your Mac's password is asked here in the terminal" in _run(machine).stdout


def test_as_root_nothing_is_said_about_a_password(machine):
    said = _run(machine, uid=0, extra='sudo_with_tty() { "$(system_sudo)" "$@"; }').stdout   # the stand-in records it
    assert "password" not in said.lower() and "ROOT install" in _asked(machine), said


def test_an_older_helper_is_never_installed_over_a_newer_one(machine):
    _blackbox_installed(machine)
    _helper_installed(machine)
    machine["receipt"].write_text(f"sha256 {'a' * 64}\nversion 10.0.0\n", encoding="utf-8")
    result = _run(machine)
    assert result.returncode == 0 and _asked(machine) == [], result.stdout
    assert "Kept the newer system protection helper (10.0.0" in result.stdout and "9.9.9" in result.stdout


def test_a_downgrade_is_done_only_when_asked_for_by_name(machine):
    _blackbox_installed(machine)
    _helper_installed(machine)
    machine["receipt"].write_text(f"sha256 {'a' * 64}\nversion 10.0.0\n", encoding="utf-8")
    result = _run(machine, extra="BLACKBOX_HELPER_ALLOW_DOWNGRADE=1")
    assert result.returncode == 0 and _asked(machine)[-1] == "ROOT install", result.stdout


@pytest.mark.parametrize("os_name", ["macos", "linux"])
def test_a_branch_carrying_an_older_helper_keeps_the_newer_one_without_a_download(machine, os_name):
    """BB-LINUX-109: a fork, a branch or a local clone learns its helper only from the checkout."""
    _blackbox_installed(machine)
    _helper_installed(machine)
    machine["receipt"].write_text(f"sha256 {'a' * 64}\nversion 10.0.0\n", encoding="utf-8")
    result = _run(machine, os_name=os_name, extra=_checkout_with(_values(SHA, "9.9.9")))
    assert result.returncode == 0 and _asked(machine) == [], result.stdout + result.stderr
    assert "Kept the newer system protection helper (10.0.0 is installed; this Blackbox carries 9.9.9" in result.stdout
    assert "password" not in result.stdout.split("Kept the newer")[1].lower(), result.stdout


@pytest.mark.parametrize("os_name", ["macos", "linux"])
def test_a_branch_carrying_the_installed_helper_leaves_it_alone(machine, os_name):
    _blackbox_installed(machine)
    _helper_installed(machine, sha=SHA)
    result = _run(machine, os_name=os_name, extra=_checkout_with(_values(SHA, "9.9.9")))
    assert result.returncode == 0 and _asked(machine) == [], result.stdout + result.stderr
    assert "The system protection helper is installed and up to date." in result.stdout


def test_a_branch_downgrade_is_done_only_when_asked_for_by_name(machine):
    _blackbox_installed(machine)
    _helper_installed(machine)
    machine["receipt"].write_text(f"sha256 {'a' * 64}\nversion 10.0.0\n", encoding="utf-8")
    result = _run(machine, extra=_checkout_with(_values(SHA, "9.9.9")) + "BLACKBOX_HELPER_ALLOW_DOWNGRADE=1\n")
    assert result.returncode == 0 and _asked(machine)[-1] == "ROOT install", result.stdout + result.stderr


def test_an_install_without_the_helper_for_tests_says_so_loudly_and_leaves_a_mark(machine):
    result = _run(machine, extra="BLACKBOX_SYSTEM_PROTECTION=no")
    said = result.stdout
    assert result.returncode == 0 and _asked(machine) == [], said
    assert "SKIPPED" in said and "for tests only" in said
    assert (machine["hermes"] / "blackbox" / "system-protection-skipped").is_file()


def test_setup_with_nobody_at_a_terminal_says_which_command_to_run(machine):
    result = _run(machine, terminal=False, extra="BLACKBOX_SETUP_ONLY=true\nhermes_is_engine_runtime() { return 1; }")
    assert result.returncode == 1 and "Open a terminal and run: hermes blackbox setup" in result.stdout, result.stdout


def test_an_app_that_ships_its_own_engine_installs_the_helper_itself(machine):
    result = _run(machine, terminal=False, extra="BLACKBOX_SETUP_ONLY=true\nBLACKBOX_ENGINE_LINK=/Applications/Example.app/engine")
    assert result.returncode == 0 and _asked(machine) == [], result.stdout + result.stderr


def test_the_tests_only_option_is_named_nowhere_a_person_reads():
    usage = functions_with_callees(TEXT, ["usage"], provided=set())
    for text in (usage, *((REPO / name).read_text(encoding="utf-8") for name in ("README.md", "plugins/blackbox/README.md"))):
        assert "--no-system-protection" not in text and "BLACKBOX_SYSTEM_PROTECTION=" not in text


def test_the_launcher_tests_leave_this_step_out():
    assert set(OURS) <= {*QUIET}
