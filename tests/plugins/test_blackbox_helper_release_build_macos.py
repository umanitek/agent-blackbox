"""The macOS helper release build (plugins/blackbox/helper/release-build-macos.sh) and the check that a
release file names neither the machine nor the person that built it (release-check-private.sh).

The real scripts run with stand-ins for cargo, rustc, lipo, codesign, security and notarytool, so nothing is
compiled, signed or sent anywhere and no keychain is opened:

* one `<sha256>  <asset>` line per processor, the names the installer asks for, when both builds agree;
* a file that holds a home-folder path, the account's name or the machine's name is refused, and nothing
  is written; what is said never repeats the name;
* both processors' files get the same kind of signature; --sign takes a Developer ID certificate only, asks
  for nothing secret, and writes nothing unless Apple accepted the files.
"""

from __future__ import annotations

import getpass
import hashlib
import os
import shutil
import subprocess
from pathlib import Path

import pytest

HELPER = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "helper"
BUILD, CHECK = "release-build-macos.sh", "release-check-private.sh"
ASSETS = ["blackbox-netd-darwin-arm64", "blackbox-netd-darwin-x86_64"]
IDENTITY = "Developer ID Application: Example (TEAM123456)"

TOOLS = {
    "uname": "echo Darwin",
    "rustc": 'echo "rustc ${FAKE_RUST:-1.100.0} (x 2026-11-05)"',
    # Writes a "program" for the --target, holding FAKE_TEXT; FAKE_VARY makes each run differ.
    "cargo": r"""printf '%s\n' "$*|$CARGO_ENCODED_RUSTFLAGS" | tr '\037' ' ' >>"$FAKE_LOG"
for word in "$@"; do triple="$word"; done
mkdir -p "$CARGO_TARGET_DIR/$triple/release"
{ echo "program for $triple"; printf '%s\n' "${FAKE_TEXT:-/rustc/abc/library/core/src/panic.rs /Users/ /home/}"; [ -z "${FAKE_VARY:-}" ] || echo "$CARGO_TARGET_DIR" | cksum; } \
    >"$CARGO_TARGET_DIR/$triple/release/blackbox-netd" """,
    "lipo": 'case "$(head -n 1 "$2")" in *aarch64*) echo arm64 ;; *) echo x86_64 ;; esac',
    "codesign": r"""echo "codesign $*" >>"$FAKE_LOG"
case "$1" in --force) for word in "$@"; do file="$word"; done; echo "${FAKE_SIGNATURE:-signed}" >>"$file" ;; esac""",
    "security": f'echo "  1) ABC \\"{IDENTITY}\\""',
    "xcrun": 'echo "xcrun $*" >>"$FAKE_LOG"; echo "  status: ${FAKE_NOTARY:-Accepted}"',
    "scutil": 'echo "${FAKE_MACHINE_NAME:-Build Mac 07}"',
}


def _run(tmp_path: Path, *args: str, **env: str) -> tuple[subprocess.CompletedProcess[str], Path, str]:
    crate, bin_dir, out = tmp_path / "crate dir", tmp_path / "bin", tmp_path / "out"
    for folder in (crate, bin_dir):
        folder.mkdir(exist_ok=True)
    for name in (BUILD, CHECK):
        shutil.copy(HELPER / name, crate / name)
    for name, body in TOOLS.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    log = tmp_path / "log"
    done = subprocess.run(["/bin/bash", str(crate / BUILD), "--out", str(out), *args], capture_output=True, text=True, timeout=60,
                          check=False, stdin=subprocess.DEVNULL,
                          env={"PATH": f"{bin_dir}:/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(tmp_path), "TMPDIR": str(tmp_path),
                               "FAKE_LOG": str(log), **env})
    return done, out, log.read_text(encoding="utf-8") if log.exists() else ""


def test_two_equal_builds_give_one_line_per_processor(tmp_path):
    done, out, log = _run(tmp_path)
    assert done.returncode == 0, done.stderr
    assert done.stdout == "".join(f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n" for name in ASSETS)
    assert (out / "SHA256SUMS-darwin").read_text(encoding="utf-8") == done.stdout
    builds = [line for line in log.splitlines() if line.startswith("build ")]
    assert len(builds) == 4 and all("--release --locked" in line for line in builds)
    for renamed in (f"{(tmp_path / 'crate dir').resolve()}=helper", f"{tmp_path}/.cargo=cargo", f"{tmp_path}/.rustup=rustup"):
        assert all(f"--remap-path-prefix={renamed}" in line for line in builds), renamed


def test_both_processors_files_get_the_same_ad_hoc_signature(tmp_path):
    _done, _out, log = _run(tmp_path)
    signed = [line.rsplit(" ", 1) for line in log.splitlines() if line.startswith("codesign --force")]
    assert len(signed) == 2 and signed[0][0] == signed[1][0] and signed[0][0].endswith("--sign -")


@pytest.mark.parametrize("text, said", [
    ("/Users/someone/.cargo/registry/src/x.rs", "inside a home or per-user folder"),
    ("/home/someone/.cargo/x.rs", "inside a home or per-user folder"),
    ("C:\\Users\\someone\\x.rs", "inside a home or per-user folder"),
    ("/var/folders/wk/60s3h/T/x.rs", "inside a home or per-user folder"),
    ("/Users/Jos\u00e9 Garc\u00eda/x.rs", "inside a home or per-user folder"),
    ("/Volumes/someone's disk/x.rs", "inside a home or per-user folder"),
    ("built on Build Mac 07 today", "the machine's name"),
    ("cache_Build Mac 07_2", "the machine's name"),
])
def test_a_file_that_names_the_builder_is_refused(tmp_path, text, said):
    done, out, _log = _run(tmp_path, FAKE_TEXT=text)
    assert done.returncode != 0 and said in done.stderr and done.stdout == ""
    assert not list(out.glob("*")) if out.exists() else True
    assert "someone" not in done.stderr and "Build Mac 07" not in done.stderr, "the message does not repeat the name"


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be"])
def test_a_path_in_two_byte_text_is_found_too(tmp_path, encoding):
    file = tmp_path / "program"
    file.write_bytes(b"\x7fprogram\0" + "/Users/someone/x.rs".encode(encoding))
    assert _check(file).returncode == 1


def test_the_helpers_own_text_names_nobody(tmp_path):
    file = tmp_path / "program"
    file.write_bytes(b"/Users/\0/home/\0/Volumes/\0/Users//home/\0under /Users/ or /home/ or /Volumes/\0/Users/Shared/x\0"
                     b"/home/linuxbrew/.linuxbrew/bin\0/Users/*/Library\0/Users/<name>/Library\0/Users/{}/Library\0"
                     b"\x07/Users/\xc0\x06/.ssh/\xc0\0\x07/Users/\xc0'/Library/Preferences/x\0")   # Rust's own format texts
    assert _check(file).returncode == 0


def _check(path: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["/bin/bash", str(HELPER / CHECK), *args, str(path)], capture_output=True, text=True, timeout=30,
                          check=False, env=env)


#: The Linux helper's own texts lie side by side with no separator: its "/home" (the homes it watches) and then
#: "/usr/libexec/sshd-session" (the SSH programs it knows), exactly as both architectures' programs hold them.
SEEN_PAIR = b".config/fish/conf.d/home/usr/libexec/sshd-session/usr/libexec/sshd-auth"


@pytest.mark.parametrize(("text", "refused"), [
    (SEEN_PAIR, False),
    # Only that pair: a real home whose name is a system word is still one (a CI account called dev, run, nix…),
    (b"/home/dev/agent-blackbox/src/main.rs", True), (b"/home/run/x.rs", True), (b"/Users/media/x.rs", True),
    (b"/home/usr/src/x.rs", True),
    # a per-user temporary folder right after a home root is still found,
    (b"/home/var/folders/wk/60s3h/T/x.rs", True), (b"/Users/var/folders/wk/T/x.rs", True),
    # and so is anything after the seen pair.
    (SEEN_PAIR + b"/home/someone/x.rs", True), (b"/home/usr/libexec/sshd-session/var/folders/wk/T", True),
])
def test_only_the_seen_pair_after_a_home_root_is_the_programs_own_text(tmp_path, text, refused):
    """Found in the first real Linux release build (x86_64): that one pair refused a build that named nobody (FIX-1032)."""
    file = tmp_path / "program"
    file.write_bytes(b"\x7fELF\0" + text + b"\0")
    assert _check(file).returncode == (1 if refused else 0)


@pytest.mark.parametrize("given", ["env", "file"])
def test_other_build_machine_names_come_from_outside_the_repository(tmp_path, given):
    """The script names nobody: a build machine's other names come from BLACKBOX_RELEASE_PRIVATE_NAMES or a local file."""
    file = tmp_path / "program"
    file.write_bytes(b"\x7fELF\0built on bench-runner-07 by ci\0")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)}
    assert _check(file, env=env).returncode == 0, "not listed: not looked for"
    if given == "env":
        env["BLACKBOX_RELEASE_PRIVATE_NAMES"] = "someone else,bench-runner-07"
    else:
        names = tmp_path / ".config" / "blackbox" / "release-private-names"
        names.parent.mkdir(parents=True)
        names.write_text("# build machines\nsomeone else\nbench-runner-07\n", encoding="utf-8")
    done = _check(file, env=env)
    assert done.returncode == 1 and "a listed private name" in done.stderr and "bench-runner-07" not in done.stderr, done.stderr


def test_a_listed_name_is_looked_for_whatever_its_length(tmp_path):
    """The four-letter floor is for this account's own names; a name the person listed is always looked for."""
    file = tmp_path / "program"
    file.write_bytes(b"\x7fELF\0built by ci-07 as qat\0")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "BLACKBOX_RELEASE_PRIVATE_NAMES": "qat"}
    done = _check(file, env=env)
    assert done.returncode == 1 and "a listed private name" in done.stderr, done.stderr
    assert "WARNING" not in done.stderr


def test_a_listed_name_of_one_or_two_characters_is_warned_about_and_still_looked_for(tmp_path):
    file = tmp_path / "program"
    file.write_bytes(b"\x7fELF\0built by q\0")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "BLACKBOX_RELEASE_PRIVATE_NAMES": "q"}
    done = _check(file, env=env)
    assert done.returncode == 1 and done.stderr.count("WARNING") == 1 and "two characters" in done.stderr, done.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every file")
def test_a_file_that_can_not_be_read_is_refused(tmp_path):
    file = tmp_path / "program"
    file.write_bytes(b"/Users/someone/x.rs")
    file.chmod(0)
    assert _check(file).returncode == 2


def test_the_signed_file_is_the_one_that_is_checked(tmp_path):
    """What the signature adds is released too: here it adds the machine's name."""
    done, out, _log = _run(tmp_path, FAKE_SIGNATURE="signed on Build Mac 07")
    assert done.returncode != 0 and "the machine's name" in done.stderr and not list(out.glob("*")), done.stderr


@pytest.mark.skipif(len(getpass.getuser()) < 4 or getpass.getuser() == "root", reason="this account's name is too short or common to look for")
def test_the_accounts_own_name_is_refused(tmp_path):
    file = tmp_path / "program"
    file.write_bytes(b"\0\x01by " + getpass.getuser().encode() + b"\0")
    done = subprocess.run(["/bin/bash", str(HELPER / CHECK), str(file)], capture_output=True, text=True, timeout=30, check=False)
    assert done.returncode == 1 and "the account's name" in done.stderr and getpass.getuser() not in done.stderr


def test_the_check_needs_a_file_to_read(tmp_path):
    """A missing or empty file is never "names nobody"."""
    (tmp_path / "empty").touch()
    for name in ("missing", "empty"):
        done = subprocess.run(["/bin/bash", str(HELPER / CHECK), str(tmp_path / name)], capture_output=True, text=True, timeout=30, check=False)
        assert done.returncode == 2


@pytest.mark.parametrize("env", [{"FAKE_VARY": "1"}, {"FAKE_RUST": "1.99.0"}], ids=["builds-differ", "another-rust"])
def test_a_refused_build_leaves_no_earlier_result(tmp_path, env):
    out = tmp_path / "out"
    out.mkdir()
    for name in (*ASSETS, "SHA256SUMS-darwin", "kept.txt"):
        (out / name).write_text("earlier", encoding="utf-8")
    done, out, _log = _run(tmp_path, **env)
    assert done.returncode != 0 and done.stdout == "" and [path.name for path in out.iterdir()] == ["kept.txt"]


def test_signing_takes_a_distribution_certificate_and_waits_for_apple(tmp_path):
    wanted = {"BLACKBOX_SIGN_IDENTITY": IDENTITY, "BLACKBOX_NOTARY_PROFILE": "blackbox", "BLACKBOX_PUBLISH_NAME": IDENTITY,
              "FAKE_SIGNATURE": f"signed by {IDENTITY}"}
    done, out, log = _run(tmp_path, "--sign", **wanted)
    assert done.returncode == 0 and len(done.stdout.splitlines()) == 2, done.stderr
    assert log.count(f"--options runtime --timestamp --sign {IDENTITY}") == 2 and "--keychain-profile blackbox --wait" in log
    done, out, _log = _run(tmp_path, "--sign", FAKE_NOTARY="Invalid", **wanted)
    assert done.returncode != 0 and not list(out.glob("*")), "nothing is kept that Apple did not accept"


@pytest.mark.parametrize("env", [{}, {"BLACKBOX_SIGN_IDENTITY": "Apple Development: Someone (X)", "BLACKBOX_NOTARY_PROFILE": "p"},
                                 {"BLACKBOX_SIGN_IDENTITY": IDENTITY, "BLACKBOX_NOTARY_PROFILE": "p"},
                                 {"BLACKBOX_SIGN_IDENTITY": IDENTITY, "BLACKBOX_NOTARY_PROFILE": "p", "BLACKBOX_PUBLISH_NAME": "yes"},
                                 {"BLACKBOX_SIGN_IDENTITY": IDENTITY}, {"BLACKBOX_SIGN_IDENTITY": IDENTITY + "x", "BLACKBOX_NOTARY_PROFILE": "p"}],
                         ids=["nothing-set", "a-testing-certificate", "nobody-said-yes-to-the-name", "a-yes-that-names-nothing", "no-notary-profile", "not-in-the-keychain"])
def test_signing_without_what_it_needs_stops_before_building(tmp_path, env):
    done, _out, log = _run(tmp_path, "--sign", **env)
    assert done.returncode != 0 and "build --release" not in log


def test_the_published_name_is_shown_in_full_before_anything_is_built(tmp_path):
    done, _out, log = _run(tmp_path, "--sign", BLACKBOX_SIGN_IDENTITY=IDENTITY, BLACKBOX_NOTARY_PROFILE="p")
    assert done.returncode != 0 and IDENTITY in done.stderr and "everyone who downloads" in done.stderr and "build --release" not in log


def test_a_name_that_was_agreed_to_is_the_only_one_let_through(tmp_path):
    """The certificate of a person names them: it may, once they said so. A path never may."""
    file = tmp_path / "program"
    me = getpass.getuser()
    file.write_bytes(f"Developer ID Application: {me} (TEAM)".encode())
    assert _check(file, "--published-name", f"Developer ID Application: {me} (TEAM)").returncode == 0
    file.write_bytes(f"Developer ID Application: {me} (TEAM) /Users/{me}/x.rs".encode())
    assert _check(file, "--published-name", f"Developer ID Application: {me} (TEAM)").returncode == 1


def test_the_scripts_are_programs_and_hold_no_secret_option():
    for name in (BUILD, CHECK):
        assert os.access(HELPER / name, os.X_OK)
    text = (HELPER / BUILD).read_text(encoding="utf-8")
    assert not any(word in text for word in ("--password", "--apple-id", ".p12", "--key "))
