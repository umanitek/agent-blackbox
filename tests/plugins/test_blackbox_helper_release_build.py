"""The Linux helper release build (plugins/blackbox/helper/release-build-linux.sh, BB-LINUX-046).

The script builds the static Linux `blackbox-netd` for x86_64 and arm64 in one builder image pinned
by digest, twice per architecture, and prints the release-manifest lines only when both builds of
each are byte-identical. These tests run the real script against a fake `docker` that stands in for
the builder (it writes an ELF-shaped program to the mounted /out folder and logs how it was asked),
so the contract is checked without Docker, a network or a Linux machine:

* reproducible builds give one `<sha256>  blackbox-netd-linux-<arch>` line per architecture, the
  asset names the installer asks for, and a SHA256SUMS-linux file;
* two builds that differ, or a program for the wrong architecture, give no line at all;
* every build runs the digest-pinned image for its own platform, with the crate mounted read-only;
* no Docker engine is a clear refusal, never an empty manifest line;
* (review F1) an earlier run's binaries and SHA256SUMS-linux are cleared before building, and the
  output folder receives binaries only once EVERY architecture passed: a failed run leaves nothing
  a release could pick up; --allow-dirty prints no manifest line; a gitignored file in the crate
  (it is mounted into the builder like any other) counts as an uncommitted change;
* a build whose program names a home folder, or this machine or account, is refused, on the host
  (release-check-private.sh), with nothing written.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "plugins" / "blackbox" / "helper" / "release-build-linux.sh"
#: The privacy check the build runs on each program, beside it in the crate.
CHECK = SCRIPT.with_name("release-check-private.sh")

# The fake builder: `docker info` answers by FAKE_INFO_RC; `docker run` logs its words (one line per
# run) and writes /out/blackbox-netd: an ELF header for the machine its TRIPLE names (or FAKE_MACHINE),
# then a body that is the same every run unless FAKE_VARY makes each run differ.
FAKE_DOCKER = r"""#!/bin/sh
if [ "$1" = info ]; then exit "${FAKE_INFO_RC:-0}"; fi
{ printf '%s' "$*" | tr '\n' ' '; echo; } >> "$FAKE_LOG"
out=""; triple=""; prev=""
for word in "$@"; do
    case "$prev" in
        -v) case "$word" in *:/out) out="${word%:/out}" ;; esac ;;
        -e) case "$word" in TRIPLE=*) triple="${word#TRIPLE=}" ;; esac ;;
    esac
    prev="$word"
done
# A Docker VM shares only some of the host's folders (FAKE_SHARED): any other mount is an empty folder of its own.
case "$out" in "${FAKE_SHARED:-/}"*) ;; *) out="$(mktemp -d)" ;; esac
count=$(( $(cat "$FAKE_COUNTER" 2>/dev/null || echo 0) + 1 ))
echo "$count" > "$FAKE_COUNTER"
case "${FAKE_MACHINE:-$triple}" in
    x86_64*) machine='\076\000' ;;
    *) machine='\267\000' ;;
esac
{
    printf '\177ELF\002\001\001\000\000\000\000\000\000\000\000\000\002\000'
    printf "$machine"
    printf 'program for %s' "$triple"
    if [ -n "${FAKE_VARY:-}" ]; then printf ' run %s' "$count"; fi
    printf '%s' "${FAKE_TEXT:-}"
# FAKE_STUCK: leave a folder in /out that the person can not empty (as a root container's own folder would be).
if [ -n "${FAKE_STUCK:-}" ]; then mkdir -p "$out/stuck"; : > "$out/stuck/file"; chmod 500 "$out/stuck"; fi
} > "$out/blackbox-netd"
"""


GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1"}


def _crate_in_git(tmp_path: Path) -> Path:
    """A crate folder committed to its own git repository, ignoring target/ as the real crate does."""
    crate = tmp_path / "helper"
    crate.mkdir()
    shutil.copy(SCRIPT, crate / SCRIPT.name)
    shutil.copy(CHECK, crate / CHECK.name)
    (crate / ".gitignore").write_text("target/\nnotes.local\n", encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), **GIT_ENV}
    for command in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "crate"]):
        subprocess.run(["git", *command], cwd=crate, env=env, check=True, capture_output=True)
    (crate / "target").mkdir()
    (crate / "target" / "old-object").write_text("ignored build output", encoding="utf-8")
    return crate


def _run(tmp_path: Path, *args: str, **fake: str) -> tuple[subprocess.CompletedProcess[str], Path, list[str]]:
    """Runs a copy of the script from the crate folder: outside git (no commit check applies) unless
    a test made it with :func:`_crate_in_git` first."""
    crate = tmp_path / "helper"
    if not crate.exists():
        crate.mkdir()
        shutil.copy(SCRIPT, crate / SCRIPT.name)
        shutil.copy(CHECK, crate / CHECK.name)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker = bin_dir / "docker"
    docker.write_text(FAKE_DOCKER, encoding="utf-8")
    docker.chmod(0o755)
    log = tmp_path / "docker-runs"
    out = tmp_path / "out"
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(tmp_path), "TMPDIR": str(tmp_path), **GIT_ENV,
           "FAKE_LOG": str(log), "FAKE_COUNTER": str(tmp_path / "count"), **fake}
    done = subprocess.run(["/bin/bash", str(crate / SCRIPT.name), "--out", str(out), *args], capture_output=True,
                          text=True, timeout=60, env=env, stdin=subprocess.DEVNULL, check=False)
    runs = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
    return done, out, runs


def test_reproducible_builds_give_one_manifest_line_per_architecture(tmp_path):
    done, out, runs = _run(tmp_path)
    assert done.returncode == 0, done.stderr
    lines = done.stdout.splitlines()
    assert [line.split("  ")[1] for line in lines] == ["blackbox-netd-linux-x86_64", "blackbox-netd-linux-arm64"]
    for line in lines:
        sha, asset = line.split("  ")
        assert sha == hashlib.sha256((out / asset).read_bytes()).hexdigest()
    assert (out / "SHA256SUMS-linux").read_text(encoding="utf-8") == done.stdout
    assert len(runs) == 4, "each architecture is built twice"


def test_every_build_runs_the_pinned_image_for_its_own_platform_with_the_crate_read_only(tmp_path):
    _done, _out, runs = _run(tmp_path)
    for run, (platform, triple) in zip(runs, [("linux/amd64", "x86_64-unknown-linux-musl")] * 2
                                       + [("linux/arm64", "aarch64-unknown-linux-musl")] * 2):
        assert run.startswith("run --rm "), run
        assert f"--platform {platform} " in run and f"TRIPLE={triple}" in run, run
        assert "docker.io/library/rust:" in run and "@sha256:" in run, "the builder image is pinned by digest"
        assert f"{tmp_path}/helper:/src:ro" in run, "the crate is mounted read-only"
        assert "cargo build --release --locked" in run, run


def test_two_builds_that_differ_give_no_manifest_line(tmp_path):
    done, out, _runs = _run(tmp_path, FAKE_VARY="1")
    assert done.returncode != 0 and "not reproducible" in done.stderr, done.stderr
    assert done.stdout == "" and not (out / "SHA256SUMS-linux").exists()


def test_a_program_for_the_wrong_architecture_is_refused(tmp_path):
    done, _out, _runs = _run(tmp_path, "--arch", "arm64", FAKE_MACHINE="x86_64")
    assert done.returncode != 0 and "is not a 64-bit ELF for arm64" in done.stderr, done.stderr
    assert done.stdout == ""


def test_a_single_build_is_kept_but_gives_no_manifest_line(tmp_path):
    done, out, runs = _run(tmp_path, "--arch", "x86_64", "--once")
    assert done.returncode == 0 and done.stdout == "" and len(runs) == 1, done.stderr
    assert (out / "blackbox-netd-linux-x86_64").exists() and not (out / "SHA256SUMS-linux").exists()


def test_without_a_running_docker_engine_nothing_is_built(tmp_path):
    done, out, runs = _run(tmp_path, FAKE_INFO_RC="1")
    assert done.returncode != 0 and "engine is not running" in done.stderr, done.stderr
    assert runs == [] and done.stdout == "" and not out.exists()
    out.mkdir()
    (out / "SHA256SUMS-linux").write_text("from an earlier run", encoding="utf-8")
    done, out, runs = _run(tmp_path, FAKE_INFO_RC="1")
    assert done.returncode != 0 and not (out / "SHA256SUMS-linux").exists(), "a refused run leaves no old sums either"


def test_one_architecture_failing_leaves_no_binary_of_the_other_in_the_output(tmp_path):
    """Review F1: x86_64 built and was copied out before arm64 failed, so a failed run left a release
    asset behind. Nothing reaches the output folder until every architecture passed."""
    done, out, _runs = _run(tmp_path, FAKE_MACHINE="x86_64")   # x86_64 passes, arm64 is the wrong machine
    assert done.returncode != 0 and "is not a 64-bit ELF for arm64" in done.stderr, done.stderr
    assert not (out / "blackbox-netd-linux-x86_64").exists(), "a failed run leaves no asset"
    assert done.stdout == ""


def test_an_earlier_runs_binaries_and_sums_are_cleared_before_building(tmp_path):
    """Review F1: a failed (or --once) run left the previous run's binaries and SHA256SUMS-linux in
    place, where they read as this run's result."""
    out = tmp_path / "out"
    out.mkdir()
    for name in ("blackbox-netd-linux-x86_64", "blackbox-netd-linux-arm64", "SHA256SUMS-linux"):
        (out / name).write_text("from an earlier run", encoding="utf-8")
    (out / "kept.txt").write_text("not ours", encoding="utf-8")
    done, _out, _runs = _run(tmp_path, FAKE_VARY="1")
    assert done.returncode != 0 and "not reproducible" in done.stderr, done.stderr
    assert sorted(path.name for path in out.iterdir()) == ["kept.txt"], "only the script's own files are cleared"
    done, _out, _runs = _run(tmp_path, "--arch", "arm64", "--once")
    assert done.returncode == 0, done.stderr
    assert sorted(path.name for path in out.iterdir()) == ["blackbox-netd-linux-arm64", "kept.txt"]


def test_a_build_allowed_dirty_prints_no_manifest_line(tmp_path):
    """Review F1: --allow-dirty builds from uncommitted source, so its hashes match no commit."""
    crate = _crate_in_git(tmp_path)
    (crate / "build.rs").write_text("// uncommitted", encoding="utf-8")
    refused, _out, runs = _run(tmp_path)
    assert refused.returncode != 0 and "uncommitted changes" in refused.stderr and runs == [], refused.stderr
    done, out, runs = _run(tmp_path, "--allow-dirty")
    assert done.returncode == 0 and len(runs) == 4, done.stderr
    assert done.stdout == "" and not (out / "SHA256SUMS-linux").exists()
    assert (out / "blackbox-netd-linux-x86_64").exists() and "--allow-dirty" in done.stderr


def test_a_gitignored_file_mounted_into_the_builder_counts_as_uncommitted(tmp_path):
    """Review F1: the whole crate folder but target/ is mounted, ignored files included, so one could
    change the build (a build script reading it) while git status called the crate clean."""
    crate = _crate_in_git(tmp_path)
    clean, _out, runs = _run(tmp_path)
    assert clean.returncode == 0 and len(runs) == 4, "target/ is not mounted, so it never counts: " + clean.stderr
    (crate / "notes.local").write_text("ignored, but mounted", encoding="utf-8")
    (tmp_path / "docker-runs").unlink()
    refused, _out, runs = _run(tmp_path)
    assert refused.returncode != 0 and "notes.local" in refused.stderr and runs == [], refused.stderr


def test_a_build_that_names_a_home_folder_is_refused_and_nothing_is_written(tmp_path):
    """A program carries its source paths: one built in a home folder would publish the account's name."""
    done, out, _runs = _run(tmp_path, FAKE_TEXT="/home/builder/agent-blackbox/src/main.rs")
    assert done.returncode != 0 and "names the machine or person that built it" in done.stderr, done.stderr
    assert done.stdout == "" and not list(out.glob("blackbox-netd-linux-*")), "nothing reaches the output folder"


def test_a_clean_build_passes_the_privacy_check(tmp_path):
    done, _out, _runs = _run(tmp_path, FAKE_TEXT="helper/src/main.rs cargo/registry/src")
    assert done.returncode == 0, done.stderr


def test_the_work_folder_is_beside_the_output_so_a_docker_vm_that_shares_only_it_still_sees_the_builds(tmp_path):
    """On a Mac the builder runs in a VM that shares the home folder, not the system's temporary folder (LES-288):
    with its work folder there, every build "left no program"."""
    shared, elsewhere = tmp_path / "shared", tmp_path / "private-tmp"
    elsewhere.mkdir()
    done, _out, _runs = _run(tmp_path, "--out", str(shared / "out"), "--arch", "arm64", TMPDIR=str(elsewhere), FAKE_SHARED=str(shared))
    assert done.returncode == 0, done.stderr
    assert (shared / "out" / "blackbox-netd-linux-arm64").is_file() and not list((shared / "out").glob(".work*"))


def test_a_work_folder_that_can_not_be_removed_is_said_loudly(tmp_path):
    """A container that runs as root can leave what the person can not delete: the run says where, never silently."""
    done, out, _runs = _run(tmp_path, "--arch", "arm64", FAKE_STUCK="1")
    stuck = list(out.glob(".work.*"))
    for folder in stuck:
        for inner in folder.rglob("stuck"):
            inner.chmod(0o700)
    assert done.returncode == 0, done.stderr
    assert stuck and "could not remove its work folder" in done.stderr and str(stuck[0]) in done.stderr, done.stderr

