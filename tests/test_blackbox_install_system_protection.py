"""What the installer runs as root for the system protection helper (``blackbox-netd``, 2026-11-21).

Runs the real shell functions from scripts/blackbox-install.sh with a fake ``sudo`` that records what it was
asked to run: a file whose checksum does not match is never run as root, a matching one is handed to the
helper's own verified ``install`` with the plan-key hand-off, root runs only the copy whose checksum root
itself checked, and a failed upgrade never removes the helper the person already had (E2E 2026-11-21).
When an install must have the helper, and what it says: test_blackbox_install_helper_required.py.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "scripts" / "blackbox-install.sh"
PLUGIN_COPY = REPO_ROOT / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"
FUNCTIONS = (
    "helper_release_values", "helper_asset_name", "helper_manifest_version", "helper_manifest_sha256", "sha256_of",
    "helper_wanted", "helper_obstacle", "helper_advice", "helper_unavailable", "helper_already_in_place", "preflight_system_protection", "download_helper",
    "forget_helper_download", "install_required_helper", "fetch_helper_binary", "sudo_with_tty", "helper_as_root_script",
    "install_system_protection", "helper_installed_sha", "helper_expected_sha", "forget_sudo", "linux_hooks_only_notice",
)


def _function(name: str) -> str:
    text = INSTALL_SH.read_text(encoding="utf-8")
    one_line = re.search(rf"^{name}\(\) \{{ .*\}}$", text, re.MULTILINE)
    if one_line:
        return one_line.group(0) + "\n"
    match = re.search(rf"^{name}\(\)\s*\{{.*?^\}}\n", text, re.MULTILINE | re.DOTALL)
    assert match is not None, f"{name}() not found"
    return match.group(0)


def _run(tmp_path: Path, *, helper: bytes | None = None, sha: str = "", os_name: str = "macos",
         manifest: str | None = None, installed_sha: str | None = None, root_fails: bool = False,
         sudo_runs: str = "", download: bytes | None = None) -> tuple[str, list[str]]:
    """The check, then the install, as main() runs them. *installed_sha*: an update over a helper that is installed (its LaunchDaemon exists) with this receipt ("" = an
    installed helper from before receipts). *root_fails*: every command run as root fails.
    *download*: the bytes the release server answers with (a fake curl writes them to its -o file
    and logs the address it was asked for in tmp_path/curl-urls); without it there is no curl."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    calls = tmp_path / "sudo-calls"
    sudo = bin_dir / "sudo"
    # The fake logs its words without the script root is handed (`sh -c SCRIPT …`: many lines). With
    # *sudo_runs* (shell text run first — e.g. an agent swapping the file while sudo waits) it then
    # RUNS the command, as this user, so what root would do is exercised for real.
    record = ('out=""; skip=0\nfor word in "$@"; do\n  if [ "$skip" = 1 ]; then skip=0; continue; fi\n'
              '  if [ "$word" = "-c" ]; then skip=1; fi\n  out="$out $word"\ndone\n'
              f'printf "%s\\n" "${{out# }}" >> "{calls}"\n')
    runs = f'{sudo_runs}\n[ "$1" = "-n" ] && shift\n[ "$1" = "-k" ] && exit 0\nPATH=/usr/bin:/bin exec "$@"\n' if sudo_runs else ""
    sudo.write_text(f'#!/bin/sh\n{record}{runs}exit {1 if root_fails else 0}\n', encoding="utf-8")
    sudo.chmod(0o755)
    hermes = bin_dir / "hermes"
    hermes.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{tmp_path}/hermes-calls"\n', encoding="utf-8")
    hermes.chmod(0o755)
    # uname answers as the machine *os_name* names, whatever OS runs the test: the helper's asset is
    # picked by it (PR #63's Linux CI looked up a linux asset in a darwin-only manifest)
    uname = bin_dir / "uname"
    uname.write_text(f'#!/bin/sh\ncase "$1" in -s) echo {"Linux" if os_name == "linux" else "Darwin"} ;; '
                     f'-m) echo arm64 ;; *) echo {"Linux" if os_name == "linux" else "Darwin"} ;; esac\n', encoding="utf-8")
    uname.chmod(0o755)
    if download is not None:
        (tmp_path / "served").write_bytes(download)
        curl = bin_dir / "curl"
        curl.write_text('#!/bin/sh\nout=""; url=""\nwhile [ $# -gt 0 ]; do\n  case "$1" in -o) out="$2"; shift 2 ;; '
                        '--proto|--max-time) shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac\ndone\n'
                        f'printf "%s\\n" "$url" >> "{tmp_path}/curl-urls"\ncat "{tmp_path}/served" > "$out"\n', encoding="utf-8")
        curl.chmod(0o755)
    for tool in ("awk", "cat", "chmod", "cp", "grep", "id", "mktemp", "rm", "shasum", "tr"):
        for folder in ("/bin", "/usr/bin"):
            if Path(folder, tool).exists():
                (bin_dir / tool).symlink_to(Path(folder, tool))
                break
    helper_path = ""
    if helper is not None:
        helper_path = str(tmp_path / "downloaded-netd")
        Path(helper_path).write_bytes(helper)
    daemon = tmp_path / "no-such.plist"
    receipt = tmp_path / "netd-installed"
    if installed_sha is not None:
        daemon = tmp_path / "netd.plist"
        daemon.write_text("<plist/>", encoding="utf-8")
        if installed_sha:
            receipt.write_text(f"sha256 {installed_sha}\n", encoding="utf-8")
    repo = tmp_path / "repo"
    if manifest is not None:
        (repo / "plugins" / "blackbox" / "helper").mkdir(parents=True)
        (repo / "plugins" / "blackbox" / "helper" / "release-manifest.txt").write_text(manifest, encoding="utf-8")
    script = "\n".join([
        'heading() { printf "== %s\\n" "$1"; }', 'step() { printf -- "-> %s\\n" "$1"; }',
        'ok() { printf "OK %s\\n" "$1"; }', 'warn() { printf "WARN %s\\n" "$1"; }', 'err() { printf "ERR %s\\n" "$1"; }',
        f'OS="{os_name}"', 'BLACKBOX_SYSTEM_PROTECTION="" BLACKBOX_SYSTEM_PROTECTION_STATE="" BLACKBOX_SETUP_ONLY=false BLACKBOX_HELPER_SYSTEMS="macos linux"',
        'BLACKBOX_HELPER_FOLDER="" BLACKBOX_HELPER_CHECKED_SHA="" BLACKBOX_ADMIN_PROMPT="asks for your password"',
        f'BLACKBOX_HELPER_PATH="{helper_path}"', f'BLACKBOX_HELPER_SHA256="{sha}"',
        f'BLACKBOX_HELPER_DAEMON="{daemon}"', f'BLACKBOX_HELPER_RECEIPT="{receipt}"',
        f'BLACKBOX_HELPER_KEY_DIR="{tmp_path}/keys"',
        f'REPO_DIR="{repo}"', 'REPO_URL="https://example.invalid/blackbox.git" REPO_BRANCH=main', f'HERMES_HOME="{tmp_path}/hermes"', f'TMPDIR="{tmp_path}"', f'HERMES_BIN="{hermes}"',
        *(_function(name) for name in FUNCTIONS),
        'system_sudo() { printf sudo; }',   # the installer names sudo by its fixed place; here the fake on PATH stands in
        f'blackbox_was_installed() {{ return {0 if installed_sha is not None else 1}; }}',
        'helper_obstacle() { :; }',   # an administrator at a terminal
        'trap \'printf "STATE=%s\\n" "$BLACKBOX_SYSTEM_PROTECTION_STATE"\' EXIT',
        'preflight_system_protection', 'install_required_helper', 'linux_hooks_only_notice',
    ])
    done = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30,
                          env={"PATH": str(bin_dir), "HOME": str(tmp_path)}, start_new_session=True,
                          stdin=subprocess.DEVNULL, check=False)
    assert done.returncode == (1 if "STATE=missing" in done.stdout else 0), done.stdout + done.stderr   # these are new installs or upgrades
    ran = calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []
    return done.stdout + done.stderr, ran


def test_a_binary_whose_checksum_does_not_match_is_never_run_as_root(tmp_path):
    out, ran = _run(tmp_path, helper=b"tampered", sha="0" * 64)
    assert ran == [], "nothing ran as root"
    assert "does not match" in out and "STATE=missing" in out


def test_a_matching_binary_goes_to_the_helpers_own_verified_install(tmp_path):
    binary = b"the helper"
    sha = hashlib.sha256(binary).hexdigest()
    out, ran = _run(tmp_path, helper=binary, sha=sha)
    assert "STATE=installed" in out, out
    assert len(ran) == 2 and ran[1] == "-k", "the password sudo took is forgotten at once (an agent started next must not inherit it)"
    command = ran[0]
    # root is handed the file and the checksum to check on its OWN copy (helper_as_root_script), never the file to run
    assert re.search(rf"/bin/sh -c blackbox-netd \S+/blackbox-netd {sha} install ", command)
    assert f"--key-for {tmp_path}/keys --owner {os.getuid()}" in command
    assert command.startswith("-n "), "no terminal: only an already-cached sudo, never a hanging prompt"


def test_the_download_is_checked_against_the_manifest_committed_in_the_checkout(tmp_path):
    manifest = "# test\nversion 0.1.0\n" + "a" * 64 + "  blackbox-netd-darwin-arm64\n" + "b" * 64 + "  blackbox-netd-darwin-x86_64\n"
    script = "\n".join([*(_function(n) for n in ("helper_manifest_version", "helper_manifest_sha256")),
                        f"m={tmp_path}/m", "helper_manifest_version $m", "helper_manifest_sha256 $m blackbox-netd-darwin-x86_64",
                        "helper_manifest_sha256 $m blackbox-netd-linux"])
    (tmp_path / "m").write_text(manifest, encoding="utf-8")
    done = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30, check=True)
    assert done.stdout.splitlines() == ["0.1.0", "b" * 64]


def test_the_helper_download_names_only_this_machines_own_os_and_architecture():
    """Per-OS structure (2026-11-21): the installer fetches the one binary built for this machine's
    OS and chip — never another's — and none for a chip it has no build for."""
    def asset(system: str, machine: str) -> subprocess.CompletedProcess[str]:
        script = (f"uname() {{ case \"$1\" in -s) echo {system} ;; *) echo {machine} ;; esac; }}\n"
                  f"{_function('helper_asset_name')}\nhelper_asset_name")
        return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30, check=False)
    assert asset("Darwin", "arm64").stdout.strip() == "blackbox-netd-darwin-arm64"
    assert asset("Darwin", "x86_64").stdout.strip() == "blackbox-netd-darwin-x86_64"
    assert asset("Linux", "aarch64").stdout.strip() == "blackbox-netd-linux-arm64"
    assert asset("Linux", "x86_64").stdout.strip() == "blackbox-netd-linux-x86_64"
    unknown = asset("Linux", "riscv64")
    assert unknown.returncode != 0 and unknown.stdout == ""


def test_on_linux_a_checked_helper_is_installed_through_its_own_install_then_sudo_forgets(tmp_path):
    binary = b"the linux helper"
    out, ran = _run(tmp_path, os_name="linux", helper=binary, sha=hashlib.sha256(binary).hexdigest())
    assert "STATE=installed" in out and len(ran) == 2 and " install --key-for " in ran[0] and ran[1] == "-k", (out, ran)


def test_the_plugin_copy_matches_the_installer():
    assert PLUGIN_COPY.read_text(encoding="utf-8") == INSTALL_SH.read_text(encoding="utf-8")


def test_an_installed_helper_that_is_the_one_this_install_carries_is_left_alone(tmp_path):
    binary = b"the helper"
    sha = hashlib.sha256(binary).hexdigest()
    out, ran = _run(tmp_path, helper=binary, sha=sha, installed_sha=sha)
    assert ran == [] and "up to date" in out and "STATE=installed" in out, out


def test_an_installed_helper_that_differs_is_upgraded_without_asking_again(tmp_path):
    """The release path used to skip any installed helper, so an old binary was never replaced."""
    manifest = "version 0.2.0\n" + "".join(f"{'c' * 64}  blackbox-netd-darwin-{arch}\n" for arch in ("arm64", "x86_64"))
    for name, installed in (("older", "a" * 64), ("before-receipts", "")):
        folder = tmp_path / name
        folder.mkdir()
        out, ran = _run(folder, manifest=manifest, installed_sha=installed)
        # The download is the step that runs before root (there is no network here): reaching it
        # means the upgrade was started; nothing installed is touched when it fails.
        assert "Downloading the system protection helper" in out, out
        assert ran == [] and "STATE=kept" in out, out


def test_a_failed_upgrade_never_removes_the_helper_the_person_already_had(tmp_path):
    """E2E 2026-11-21: launchd refused the new helper and the rollback uninstalled the old one."""
    binary = b"the new helper"
    sha = hashlib.sha256(binary).hexdigest()
    out, ran = _run(tmp_path, helper=binary, sha=sha, installed_sha="a" * 64, root_fails=True)
    assert any(f" {sha} install " in command for command in ran), ran
    assert not any(command.rstrip().endswith(" uninstall") for command in ran), f"the old helper was removed: {ran}"
    assert "still installed and running" in out and "STATE=kept" in out, out


def test_a_first_install_that_fails_is_cleaned_up(tmp_path):
    binary = b"the helper"
    out, ran = _run(tmp_path, helper=binary, sha=hashlib.sha256(binary).hexdigest(), root_fails=True)
    assert ran[-2].rstrip().endswith(" uninstall") and ran[-1] == "-k" and "STATE=missing" in out, ran


# ---------------------------------------------------------------- what root runs is what root checked (security review 2026-12-03)

def _recording_helper(marker: Path, word: str) -> bytes:
    return f'#!/bin/sh\necho "{word} $*" >> "{marker}"\n'.encode()


def test_root_runs_its_own_checked_copy_of_the_helper(tmp_path):
    marker = tmp_path / "ran"
    binary = _recording_helper(marker, "GOOD")
    sha = hashlib.sha256(binary).hexdigest()
    out, _ran = _run(tmp_path, helper=binary, sha=sha, sudo_runs=":")
    assert "STATE=installed" in out, out
    ran = marker.read_text(encoding="utf-8")
    assert ran.startswith("GOOD install --from /var/tmp/blackbox-helper-root.") and f"--sha256 {sha} --key-for" in ran, ran
    assert not list(Path("/var/tmp").glob("blackbox-helper-root.*")), "root's copy is removed afterwards"


def test_a_helper_swapped_while_sudo_waits_is_never_run(tmp_path):
    """The download folder is the person's own and its checksum was checked as the person; sudo then
    waits for a password. A program put at that path in the meantime was run as root."""
    marker = tmp_path / "ran"
    binary = _recording_helper(marker, "GOOD")
    evil = _recording_helper(marker, "EVIL").decode()
    swap = f"for f in {tmp_path}/blackbox-helper.*/blackbox-netd; do printf '%s' '{evil}' > \"$f\"; done"
    out, _ran = _run(tmp_path, helper=binary, sha=hashlib.sha256(binary).hexdigest(), sudo_runs=swap)
    assert not marker.exists(), f"a swapped program ran: {marker.read_text(encoding='utf-8') if marker.exists() else ''}"
    assert "STATE=missing" in out and "changed after it was checked" in out, out


# ---------------------------------------------------------------- the Linux release path (BB-LINUX-046)

def _linux_manifest(sha: str) -> str:
    return f"version 0.2.0\n{sha}  blackbox-netd-linux-arm64\n{'c' * 64}  blackbox-netd-linux-x86_64\n"


def test_a_linux_release_download_that_does_not_match_the_manifest_is_never_run_as_root(tmp_path):
    """The trust anchor is the manifest in the checkout, not the download server: a server that
    answers with other bytes for the asset installs nothing."""
    released = b"the released linux helper"
    out, ran = _run(tmp_path, os_name="linux", manifest=_linux_manifest(hashlib.sha256(released).hexdigest()),
                    download=b"something else from the server")
    assert (tmp_path / "curl-urls").read_text(encoding="utf-8").splitlines() == [
        "https://example.invalid/blackbox/releases/download/blackbox-helper-v0.2.0/blackbox-netd-linux-arm64"]
    assert ran == [], "nothing ran as root"
    assert "does not match the manifest" in out and "STATE=missing" in out, out


def test_a_linux_release_download_that_matches_goes_to_the_helpers_own_verified_install(tmp_path):
    released = b"the released linux helper"
    sha = hashlib.sha256(released).hexdigest()
    out, ran = _run(tmp_path, os_name="linux", manifest=_linux_manifest(sha), download=released)
    assert "STATE=installed" in out and len(ran) == 2 and f" {sha} install --key-for " in ran[0] and ran[1] == "-k", (out, ran)
    assert "hooks only" not in out, out


def test_on_linux_a_release_without_a_helper_for_this_machine_stops_a_new_install(tmp_path):
    out, ran = _run(tmp_path, os_name="linux", manifest="version 0.1.0\n")
    assert ran == [] and "STATE=missing" in out and "carries no system protection helper for Linux arm64" in out, out


def test_the_helper_is_there_before_the_agents_are_attached():
    """KI-671: on Linux the sandbox's launcher comes with the helper, and attaching puts every agent in the
    sandbox only when the launcher is there."""
    main = _function("main")
    assert main.rindex("install_required_helper") < main.index("attach_all_agents")
