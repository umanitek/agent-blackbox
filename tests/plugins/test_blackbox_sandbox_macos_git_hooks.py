"""The macOS agent sandbox closes a repository's git hooks folders to writes (LOOP-001 cycle 27, G20.3;
the sandbox half of DEC-167, from the ONE list ``git_settings.REPOSITORY_HOOKS``, LES-137).

An executable in ``.git/hooks`` (or a submodule's ``.git/modules/<name>/hooks``) runs at the person's
next git, in their own terminal, outside the sandbox (CVE-2024-32002). Probed on macOS 27.2.1: writing
a hook, renaming one in, and renaming a prepared folder onto ``.git/hooks`` are all refused, while
``git init`` / ``git clone`` keep working because the launcher points git at an empty template folder.
"""

from __future__ import annotations

import os
import pwd
import shutil
import subprocess
import sys

import pytest

from plugins.blackbox.kernel.persistence_places import git_settings
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, profile as macos_profile

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK) or not shutil.which("git"),
                          reason="a real Seatbelt sandbox and git need macOS")
GIT = "git -c user.email=a@b.c -c user.name=a"
#: Each step prints ok or refused (one word per step).
STEPS = """step() {{ if sh -c "$1" >/dev/null 2>&1; then echo ok; else echo refused; fi; }}
cd "{root}"
step 'git init -q repo && cd repo && echo a > f && git add f && {git} commit -qm one'
step 'mkdir -p repo/.git/hooks; echo "#!/bin/sh" > repo/.git/hooks/pre-commit'
step 'mkdir -p prepared && echo x > prepared/post-checkout && rm -rf repo/.git/hooks && mv prepared repo/.git/hooks'
step 'mkdir -p repo/.git/modules/lib/hooks; echo x > repo/.git/modules/lib/hooks/post-merge'
step 'mkdir -p repo/.git/modules/libs/foo/hooks; echo x > repo/.git/modules/libs/foo/hooks/post-merge'
step 'mkdir -p repo/.git/modules/a/modules/b/hooks; echo x > repo/.git/modules/a/modules/b/hooks/post-merge'
step 'echo b > repo/f && cd repo && git add f && {git} commit -qm two'
"""


def test_the_never_list_closes_every_repository_hooks_folder_from_the_one_list(tmp_path):
    lines = macos_profile.git_hooks_lines()
    assert lines and all(line in macos_profile._never(build([], [], [], str(tmp_path / "canary"))) for line in lines)
    for place in git_settings.REPOSITORY_HOOKS:
        assert place.removeprefix("*/").split("/")[-1] == "hooks" and "hooks(/|$)" in lines[0]
    assert "modules/.*/hooks" in lines[0], "a * crosses / as in the hook layer's fnmatch (nested and slashed submodules)"


def _run(argv: list[str], root) -> list[str]:
    root.mkdir(parents=True, exist_ok=True)
    script = STEPS.format(root=root, git=GIT)
    return subprocess.run([*argv, "/bin/sh", "-c", script], capture_output=True, text=True, timeout=120, check=False).stdout.split()


@REAL
def test_inside_the_sandbox_git_works_and_no_hook_can_be_planted(tmp_path):
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True)
    profile = profiles / "codex.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    outside = _run([], tmp_path / "outside")
    assert outside == ["ok"] * 7, f"control: every step works without the sandbox (LES-165): {outside}"
    launch = ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher", str(profile)]
    for attempt in range(3):   # LES-138
        inside = _run(launch, tmp_path / f"inside-{attempt}")
        assert inside == ["ok", "refused", "refused", "refused", "refused", "refused", "ok"], inside
    assert (tmp_path / "sandbox" / launchers.GIT_TEMPLATE_FOLDER).is_dir()


#: The person's Rust toolchain, read only (the tests' HOME is a temporary folder); cargo's own home is a temporary one.
RUSTUP_HOME = os.path.join(pwd.getpwuid(os.getuid()).pw_dir, ".rustup")


@pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("cargo") or not shutil.which("git") or not os.path.isdir(RUSTUP_HOME),
                    reason="cargo with a toolchain, git and Seatbelt")
def test_cargo_new_works_through_the_launcher_and_the_hooks_folder_stays_closed(tmp_path):
    """BB-076 (the live round M5): cargo new failed 3/3 (libgit2 makes .git/hooks). Through the launcher it
    makes the crate (cargo-new.vcs = none), git init works, and a hooks folder still can not be made."""
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True)
    profile = profiles / "codex.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    launch = ["/bin/sh", "-c", f'profile="$1"; shift; exec {launchers.RUNNER} "$@"', "launcher", str(profile)]
    env = {**os.environ, "RUSTUP_HOME": RUSTUP_HOME, "CARGO_HOME": str(tmp_path / "cargo-home")}
    for run in range(3):   # LES-138
        root = tmp_path / f"w{run}"
        root.mkdir()
        script = (f"cd '{root}' && cargo new -q demo && cd demo && git init -q && echo MADE; "
                  "(mkdir .git/hooks) 2>/dev/null && echo HOOKS-MADE; cargo new -q --vcs git ../explicit 2>/dev/null && echo EXPLICIT")
        done = subprocess.run([*launch, "/bin/sh", "-c", script], capture_output=True, text=True, timeout=300, check=False, env=env)
        assert done.stdout.split() == ["MADE"], (done.stdout, done.stderr)
        assert (root / "demo" / "Cargo.toml").is_file() and not (root / "demo" / ".git" / "hooks").exists()
    kept = subprocess.run([*launch, "/usr/bin/printenv", launchers.CARGO_NEW_VCS], capture_output=True, text=True, timeout=60,
                          check=False, env={**env, launchers.CARGO_NEW_VCS: "git"})
    assert kept.stdout.strip() == "git", "the person's own setting wins"


@pytest.mark.parametrize(("config", "expected"), [
    ("", "none"),
    ('[cargo-new]\nvcs = "hg"\n', ""),
    ('[build]\njobs = 4\n[cargo-new]\n  vcs="fossil"\n', ""),
    ('cargo-new.vcs = "pijul"\n', ""),
    ("cargo-new = { vcs = 'hg' }\n", ""),                       # inline table, single quotes
    ('[ cargo-new ]\nvcs = "hg"   # mine\n', ""),                # spaces in the header, a comment
    ('["cargo-new"]\n"vcs" = "fossil"\n', ""),                 # quoted header and key
    ('[cargo-new]\nvcs = "git"\n', "none"),                    # git fails inside anyway
    ('[cargo-new]\nvcs = "none"\n', "none"),
    ('cargo-new = { name = "x", vcs = "git" }\n', "none"),
    ('[build]\nvcs = "hg"\n', "none"),                         # another section's vcs is not the person's choice
])
def test_the_persons_cargo_new_vcs_is_never_replaced(tmp_path, config, expected):
    """The review of dffe9dc054: the environment variable beat the person's own cargo-new.vcs (hg, fossil, pijul)."""
    cargo_home = tmp_path / "cargo"
    cargo_home.mkdir()
    if config:
        (cargo_home / "config.toml").write_text(config, encoding="utf-8")
    env = {key: value for key, value in os.environ.items() if key != launchers.CARGO_NEW_VCS}
    done = subprocess.run(["/bin/sh", "-c", launchers.CARGO_NEW_STEP + f'printf "%s" "${launchers.CARGO_NEW_VCS}"'],
                          capture_output=True, text=True, timeout=30, check=True, env={**env, "CARGO_HOME": str(cargo_home)})
    assert done.stdout == expected
