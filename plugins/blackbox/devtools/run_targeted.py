#!/usr/bin/env python3
"""Run a targeted list of Blackbox test files, safely: the team's one way in.

Usage (from the repository root, or any worktree of it)::

    python3 plugins/blackbox/devtools/run_targeted.py \\
        tests/plugins/test_blackbox_architecture.py \\
        'tests/plugins/test_blackbox_shields_*.py' -- -q --tb=short

Each argument before ``--`` is a test file or a glob, relative to the repository root.
QUOTE globs, so this script expands them, not the shell. Everything after ``--`` goes to
pytest unchanged.

It wraps ``scripts/run_tests.sh``, which Hermes owns and which runs the WHOLE repository
(about ten minutes) when its ``--files`` list is empty. That has happened when a zsh glob
came out empty (LES-146, LES-152). This wrapper:

1. **Expands the list itself and refuses** an empty list, a pattern that matches nothing
   (even when the others match), and anything that is not a ``test_*.py`` file. Then it
   prints the count.
2. **Pins the interpreter.** It sets ``HERMES_PYTHON`` to the team's ``.venv-test`` in the
   main checkout (or ``--python``), checks that interpreter has pytest and
   ``rdflib==7.6.0``, and stops the run unless the runner names that interpreter
   (LES-234). The runner ignores ``HERMES_PYTHON`` without saying so in two cases: when
   the shell was activated, or when the interpreter has no pytest.
3. **Prints every skip reason** at the end (LES-204). It also fails the run when a file
   skipped because a module could not be imported, because a skipped file has not passed.
4. **Keeps to three workers on a Mac people work on** (:data:`MAC_WORKERS`), whatever
   ``HERMES_TEST_WORKERS`` asks for; fewer is fine. Linux and a macOS VM use what is asked,
   or one worker per CPU. It prints the count it used.
5. **Carries ``BLACKBOX_LIVE_PROBES=1`` to the tests.** The runner wipes the environment, so the
   switch was dropped and live tests skipped in a green run. With the switch set, a test that
   still skips for it fails the run. Live tests act on the machine they run on, so the switch
   is refused on a Mac that is no VM, and so is any value but ``1``.

Exit status: 0 only when the runner passed, every file reported, and no skip came from a
missing module or, in a live run, for the live switch. 2 means the list, the interpreter or
the live switch was refused before anything ran.

This is a stdlib-only script, not a package: nothing in the plugin imports it.
"""
from __future__ import annotations

import argparse
import glob
import os
import platform
import signal
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Sequence

REFUSED = 2
RUNNER = Path("scripts") / "run_tests.sh"
TEAM_VENV = ".venv-test"
RDFLIB_VERSION = "7.6.0"  # what CI installs for the Blackbox lane
# The runner prints this line only when it really uses HERMES_PYTHON.
NAMED_PREFIX = "using HERMES_PYTHON: "
# Each of these lines means the runner has chosen another interpreter, or has already
# started without naming ours.
OTHER_INTERPRETER_MARKERS = (
    "re-running under run-in-hermes-env",
    "running per-file parallel test suite",
    "launching test runner",
)
# How a skip caused by a missing dependency reads (pytest.importorskip, ImportError).
MISSING_MODULE_MARKERS = ("could not import", "no module named")
PROBE_TIMEOUT_S = 60  # git and the interpreter probe answer in well under a second
WORKERS_VARIABLE = "HERMES_TEST_WORKERS"  # what the runner reads its worker count from
# WHY three: more slowed the Mac for the person and the other sessions on it, and a loaded
# machine makes timing tests fail that pass alone.
MAC_WORKERS = 3
LIVE_VARIABLE = "BLACKBOX_LIVE_PROBES"  # "1" turns the live tests on; they read no other value
# The runner forwards pytest arguments but not this variable: the plugin sets it in each test process.
LIVE_ARGUMENTS = ("-p", "tests.plugins._blackbox_live_probes")
# Once the runner closes its output it is exiting; this only bounds a wedged exit.
EXIT_TIMEOUT_S = 120


class Refused(Exception):
    """The run was refused before anything started. The message says why."""


@dataclass(frozen=True)
class Skip:
    """One skipped test: the file it is in, its name, and pytest's reason."""

    file: str
    test: str
    reason: str

    @property
    def missing_module(self) -> bool:
        return any(marker in self.reason.lower() for marker in MISSING_MODULE_MARKERS)

    @property
    def not_live(self) -> bool:
        """A live test that did not run: every one names the switch in its skip reason."""
        return LIVE_VARIABLE in self.reason


# ---------------------------------------------------------------- the list


def expand(patterns: Sequence[str], repo_root: Path) -> list[str]:
    """Expand *patterns* (files or globs, relative to *repo_root*) into repo-relative test files.

    Raises :class:`Refused` for an empty list, any pattern that matches nothing, or a match
    that is not a ``test_*.py`` file. Duplicates are kept once, in first-seen order.
    """
    if not patterns:
        raise Refused("no test files given (an empty list would run the WHOLE repository suite)")
    files: list[str] = []
    unmatched: list[str] = []
    for pattern in patterns:
        # WHY not glob(root_dir=...): that needs Python 3.10, and macOS's own python3 is older.
        found = glob.glob(os.path.join(glob.escape(str(repo_root)), pattern), recursive=True)
        matches = sorted(os.path.relpath(path, repo_root) for path in found)
        if not matches:
            unmatched.append(pattern)
        files.extend(matches)
    if unmatched:
        raise Refused("these patterns match no file: " + ", ".join(unmatched))
    not_tests = [f for f in files if not _is_test_file(repo_root / f)]
    if not_tests:
        raise Refused("not a test_*.py file: " + ", ".join(not_tests))
    return list(dict.fromkeys(files))


def _is_test_file(path: Path) -> bool:
    return path.is_file() and path.name.startswith("test_") and path.suffix == ".py"


# ---------------------------------------------------------------- the interpreter


def default_python(repo_root: Path) -> Path:
    """The team's ``.venv-test`` interpreter, in the MAIN checkout (worktrees have none).

    The main checkout is the parent of git's common directory, so a Foreman worktree finds
    the same environment as the checkout it was cut from.
    """
    common = subprocess.run(
        ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
        cwd=repo_root, capture_output=True, text=True, check=False, timeout=PROBE_TIMEOUT_S,
    ).stdout.strip()
    main_checkout = Path(common).parent if common else repo_root
    return main_checkout / TEAM_VENV / "bin" / "python"


def check_python(python: Path) -> None:
    """Refuse an interpreter that is missing, has no pytest, or has a different rdflib."""
    if not os.access(python, os.X_OK):
        raise Refused(f"test interpreter not found: {python} (pass --python)")
    probe = subprocess.run(
        [str(python), "-c", "import pytest, rdflib; print(rdflib.__version__)"],
        capture_output=True, text=True, check=False, timeout=PROBE_TIMEOUT_S,
    )
    if probe.returncode != 0:
        raise Refused(f"{python} cannot import pytest and rdflib (LES-204/234)")
    version = probe.stdout.strip()
    if version != RDFLIB_VERSION:
        raise Refused(f"{python} has rdflib {version}; the Blackbox lane needs {RDFLIB_VERSION}")


# ---------------------------------------------------------------- the workers


def workers(asked: Optional[str]) -> tuple[int, str]:
    """How many files run at once, and a note for the person when that is fewer than wanted.

    *asked* is ``HERMES_TEST_WORKERS`` (None or empty: one per CPU, the runner's own
    default). Raises :class:`Refused` when it is not a whole number above zero.
    """
    try:
        wanted = int(asked) if asked else (os.cpu_count() or 1)
    except ValueError:
        wanted = 0
    if wanted < 1:
        raise Refused(f"{WORKERS_VARIABLE} is not a number of workers: {asked}")
    if wanted > MAC_WORKERS and _is_a_persons_mac():
        return MAC_WORKERS, f" (not {wanted}: at most {MAC_WORKERS} on a Mac that is no VM)"
    return wanted, ""


def _is_a_persons_mac() -> bool:
    """True on a Mac that does not say it is a VM."""
    return platform.system() == "Darwin" and _vm_flag() != "1"


def _vm_flag() -> str:
    """macOS's own answer to "is this a VM?": "1" in a guest, "0" on a real Mac, "" when it does not say."""
    try:
        return subprocess.run(
            ["/usr/sbin/sysctl", "-n", "kern.hv_vmm_present"],
            capture_output=True, text=True, check=False, timeout=PROBE_TIMEOUT_S,
        ).stdout.strip()
    except OSError:
        return ""


# ---------------------------------------------------------------- the live switch


def live_probes(asked: Optional[str]) -> bool:
    """Whether this is a live run. *asked* is ``BLACKBOX_LIVE_PROBES`` (None, empty or "0": no).

    Raises :class:`Refused` for a value the tests do not read as on, and on a Mac that is no VM.
    """
    if asked in (None, "", "0"):
        return False
    if asked != "1":
        raise Refused(f"{LIVE_VARIABLE} is {asked!r}; the live tests read only 1")
    if _is_a_persons_mac():
        raise Refused(f"{LIVE_VARIABLE}=1 on a Mac that is no VM: live tests act on the machine; use a test VM")
    return True


# ---------------------------------------------------------------- the run


def runner_command(repo_root: Path, files: Sequence[str], passthrough: Sequence[str],
                   report_dir: Path) -> list[str]:
    """The ``run_tests.sh`` command, with a JUnit report per file under *report_dir*.

    WHY ``$TMPDIR`` in the report path: the runner gives each file's pytest process its
    own fresh ``TMPDIR`` and passes no other variable of ours through its clean
    environment. pytest expands variables in ``--junitxml``, so each file writes its own
    report and none overwrites another.
    """
    report = f"--junitxml={report_dir}${{TMPDIR}}.xml"
    # xunit1 writes each case's ``file``, so a report is matched to its file exactly.
    return [str(repo_root / RUNNER), "--files", ":".join(files), "--", *passthrough,
            "-o", "junit_family=xunit1", report]


def run(command: Sequence[str], python: Path, repo_root: Path, worker_count: int) -> int:
    """Run the runner with *worker_count* workers, echo its output, and stop it if it does not name *python*.

    Returns the runner's exit status. Raises :class:`Refused` when the runner picked
    another interpreter.
    """
    env = dict(os.environ, HERMES_PYTHON=str(python))
    env[WORKERS_VARIABLE] = str(worker_count)
    # WHY: the runner prefers an activated environment over HERMES_PYTHON, without a word.
    env.pop("__HERMES_ACTIVATED", None)
    proc = subprocess.Popen(command, cwd=repo_root, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, start_new_session=True)
    named = False
    assert proc.stdout is not None
    for line in proc.stdout:
        print(line, end="", flush=True)
        if not named and NAMED_PREFIX + str(python) in line:
            named = True
        elif not named and any(marker in line for marker in OTHER_INTERPRETER_MARKERS):
            _stop(proc)
            raise Refused(f"the runner did not name {python} as HERMES_PYTHON; stopped it (LES-234)")
    status = proc.wait(timeout=EXIT_TIMEOUT_S)
    if not named:
        raise Refused(f"the runner never named {python} as HERMES_PYTHON (LES-234)")
    return status


def _stop(proc: subprocess.Popen) -> None:
    """Stop the runner this script started, with its whole process group.

    POSIX only, like the bash runner it wraps (run_tests.sh does not run on Windows).
    """
    try:
        os.killpg(proc.pid, signal.SIGTERM)  # windows-footgun: ok -- wraps a bash script, POSIX only
    except ProcessLookupError:
        pass
    try:
        proc.wait(timeout=EXIT_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)  # windows-footgun: ok -- as above
        proc.wait(timeout=EXIT_TIMEOUT_S)


# ---------------------------------------------------------------- the reports


def read_reports(report_dir: Path) -> tuple[set[str], list[Skip]]:
    """Read every JUnit report under *report_dir*: the files that reported, and every skip."""
    reported: set[str] = set()
    skips: list[Skip] = []
    for report in sorted(report_dir.rglob("*.xml")):
        for case in ET.parse(report).getroot().iter("testcase"):
            file = case.get("file") or _file_from_classname(case.get("classname", ""))
            reported.add(file)
            for skipped in case.findall("skipped"):
                reason = skipped.get("message") or (skipped.text or "").strip()
                skips.append(Skip(file, case.get("name", ""), reason))
    return reported, skips


def _file_from_classname(classname: str) -> str:
    """``tests.plugins.test_x.TestY`` → ``tests/plugins/test_x.py`` (pytest's default naming)."""
    parts = classname.split(".")
    while parts and not parts[-1].startswith("test_"):
        parts.pop()
    return "/".join(parts) + ".py" if parts else classname


def summarise(files: Sequence[str], reported: Iterable[str], skips: Sequence[Skip],
              selecting: bool = False, live: bool = False) -> list[str]:
    """Print the skip reasons and return the problems that make the run not green.

    A file that wrote no report is could-not-tell, and that is a problem, unless *selecting*
    is set (``-k``/``-m`` was passed). With a selection, a file whose tests were all
    deselected is expected to stay silent, so it gets a warning instead. In a *live* run a test
    that skipped for the live switch is a problem too: it was asked for and did not run.
    """
    print(f"\n▶ skip reasons ({len(skips)} skipped)")
    for skip in skips:
        print(f"  SKIPPED {skip.file}::{skip.test} — {skip.reason}")
    problems = [f"skipped for a missing module: {s.file}::{s.test}" for s in skips if s.missing_module]
    if live:
        problems += [f"live test skipped in a live run: {s.file}::{s.test}" for s in skips if s.not_live]
    silent = sorted(set(files) - set(reported))
    if silent and selecting:
        print("  note: no tests selected in: " + ", ".join(silent))
    elif silent:
        problems.append("no report from (could not tell): " + ", ".join(silent))
    return problems


# ---------------------------------------------------------------- entry


def main(argv: Optional[Sequence[str]] = None, repo_root: Optional[Path] = None) -> int:
    """Parse *argv*, check the list and the interpreter, run, and report. Returns the exit status."""
    args = _parse(argv)
    root = (repo_root or Path.cwd()).resolve()
    try:
        files = expand(args.patterns, root)
        print(f"▶ {len(files)} test file(s):")
        for file in files:
            print(f"  {file}")
        worker_count, note = workers(os.environ.get(WORKERS_VARIABLE))
        print(f"▶ workers: {worker_count}{note}")
        live = live_probes(os.environ.get(LIVE_VARIABLE))
        if live:
            print(f"▶ live run: {LIVE_VARIABLE}=1 is handed to every test process")
        passthrough = [*args.passthrough, *(LIVE_ARGUMENTS if live else ())]
        python = Path(args.python) if args.python else default_python(root)
        check_python(python)
        with tempfile.TemporaryDirectory(prefix="bb-targeted-") as reports:
            status = run(runner_command(root, files, passthrough, Path(reports)), python, root,
                         worker_count)
            reported, skips = read_reports(Path(reports))
    except Refused as refusal:
        print(f"✗ refused: {refusal}", file=sys.stderr)
        return REFUSED
    selecting = any(arg in ("-k", "-m") or arg.startswith(("-k=", "-m=")) for arg in args.passthrough)
    problems = summarise(files, reported, skips, selecting, live)
    for problem in problems:
        print(f"✗ {problem}", file=sys.stderr)
    return status or (1 if problems else 0)


def _parse(argv: Optional[Sequence[str]]) -> argparse.Namespace:
    argv = list(sys.argv[1:] if argv is None else argv)
    passthrough: list[str] = []
    if "--" in argv:
        cut = argv.index("--")
        argv, passthrough = argv[:cut], argv[cut + 1:]
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("patterns", nargs="*", help="test files or quoted globs, repo-relative")
    parser.add_argument("--python", help=f"test interpreter (default: the main checkout's {TEAM_VENV})")
    args = parser.parse_args(argv)
    args.passthrough = passthrough
    return args


if __name__ == "__main__":
    sys.exit(main())
