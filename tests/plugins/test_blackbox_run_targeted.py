"""The targeted-test wrapper refuses lists that would run the whole suite, pins its interpreter
shows skip reasons, carries the live switch and keeps to three workers on a Mac people work on (``plugins/blackbox/devtools/run_targeted.py``).

Why: three times on 2026-12-12 an empty zsh glob handed ``scripts/run_tests.sh`` an empty
``--files`` list, and it ran the WHOLE repository suite (LES-146, LES-152). The runner also
ignores ``HERMES_PYTHON`` without a word (LES-234), and it hides skip reasons (LES-204).

Each run here goes to a stand-in ``scripts/run_tests.sh`` in a temporary repository. Nothing
runs the real suite.
"""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "devtools" / "run_targeted.py"

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the stand-in runner is a bash script")


def _load():
    spec = importlib.util.spec_from_file_location("bb_run_targeted", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


run_targeted = _load()

# The stand-in runner. It names HERMES_PYTHON only when FAKE_NAMES=1, as the real one does
# when it honours it, and otherwise announces another interpreter. On a run it writes one
# JUnit report through the --junitxml path the wrapper gave it (with ${TMPDIR} expanded),
# holding one skip with FAKE_SKIP_REASON.
FAKE_RUNNER = r"""#!/usr/bin/env bash
echo "args: $*" > "$PWD/runner-args.txt"
echo "${HERMES_TEST_WORKERS:-unset}" > "$PWD/runner-workers.txt"
if [ "${FAKE_NAMES:-}" = 1 ]; then
  echo "▶ not activated — using HERMES_PYTHON: $HERMES_PYTHON"
else
  echo "▶ environment missing or stale — re-running under run-in-hermes-env"
fi
echo "▶ launching test runner"
for arg in "$@"; do
  case "$arg" in --junitxml=*) report="${arg#--junitxml=}";; esac
done
export TMPDIR=/r-one
report="$(eval echo "$report")"
mkdir -p "$(dirname "$report")"
cat > "$report" <<XML
<testsuites><testsuite name="pytest">
<testcase classname="tests.plugins.test_blackbox_alpha" name="test_ok" file="tests/plugins/test_blackbox_alpha.py"/>
<testcase classname="tests.plugins.test_blackbox_alpha" name="test_skip" file="tests/plugins/test_blackbox_alpha.py">
<skipped type="pytest.skip" message="${FAKE_SKIP_REASON:-not on this host}"/></testcase>
</testsuite></testsuites>
XML
exit 0
"""


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A repository with two Blackbox test files, a helper module and the stand-in runner."""
    tests = tmp_path / "tests" / "plugins"
    tests.mkdir(parents=True)
    (tests / "test_blackbox_alpha.py").write_text("def test_ok():\n    pass\n", encoding="utf-8")
    (tests / "test_blackbox_beta.py").write_text("def test_ok():\n    pass\n", encoding="utf-8")
    (tests / "_clock.py").write_text("", encoding="utf-8")
    runner = tmp_path / "scripts" / "run_tests.sh"
    runner.parent.mkdir()
    runner.write_text(textwrap.dedent(FAKE_RUNNER), encoding="utf-8")
    runner.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("BLACKBOX_LIVE_PROBES", raising=False)   # set when this file is itself part of a live run
    # The interpreter check is covered on its own below. Here it accepts anything.
    monkeypatch.setattr(run_targeted, "check_python", lambda python: None)
    return tmp_path


def _main(repo: Path, *argv: str) -> int:
    return run_targeted.main(["--python", sys.executable, *argv], repo_root=repo)


# ---------------------------------------------------------------- refusals: nothing runs


@pytest.mark.parametrize("argv", [
    pytest.param([], id="empty list"),
    pytest.param(["tests/plugins/test_blackbox_nothing_*.py"], id="glob matching nothing"),
    pytest.param(["tests/plugins/test_blackbox_alpha.py", "tests/plugins/test_blackbox_gone_*.py"],
                 id="one pattern of two unmatched"),
    pytest.param(["tests/plugins"], id="a folder"),
    pytest.param(["tests/plugins/_clock.py"], id="not a test file"),
])
def test_a_list_that_could_run_the_whole_suite_is_refused_before_the_runner_starts(repo, capsys, argv):
    assert _main(repo, *argv) == run_targeted.REFUSED
    assert not (repo / "runner-args.txt").exists(), "the runner must not start"
    assert "refused" in capsys.readouterr().err


# ---------------------------------------------------------------- a good list


def test_globs_are_expanded_counted_and_handed_over_as_files(repo, capsys, monkeypatch):
    monkeypatch.setenv("FAKE_NAMES", "1")
    _main(repo, "tests/plugins/test_blackbox_*.py", "--", "-q")
    out = capsys.readouterr().out
    assert "2 test file(s)" in out
    args = (repo / "runner-args.txt").read_text(encoding="utf-8")
    assert "--files tests/plugins/test_blackbox_alpha.py:tests/plugins/test_blackbox_beta.py" in args


def test_skip_reasons_are_printed_at_the_end(repo, capsys, monkeypatch):
    monkeypatch.setenv("FAKE_NAMES", "1")
    monkeypatch.setenv("FAKE_SKIP_REASON", "needs a Linux kernel")
    _main(repo, "tests/plugins/test_blackbox_alpha.py")
    assert "SKIPPED tests/plugins/test_blackbox_alpha.py::test_skip — needs a Linux kernel" in capsys.readouterr().out


def test_a_run_where_every_file_reported_and_nothing_is_missing_is_green(repo, monkeypatch):
    monkeypatch.setenv("FAKE_NAMES", "1")
    assert _main(repo, "tests/plugins/test_blackbox_alpha.py") == 0


def test_a_skip_for_a_missing_module_is_not_green(repo, monkeypatch):
    monkeypatch.setenv("FAKE_NAMES", "1")
    monkeypatch.setenv("FAKE_SKIP_REASON", "could not import 'rdflib': No module named 'rdflib'")
    assert _main(repo, "tests/plugins/test_blackbox_alpha.py") != 0


def test_a_file_that_wrote_no_report_is_not_green(repo, capsys, monkeypatch):
    monkeypatch.setenv("FAKE_NAMES", "1")
    assert _main(repo, "tests/plugins/test_blackbox_*.py") != 0
    assert "test_blackbox_beta.py" in capsys.readouterr().err


# ---------------------------------------------------------------- the interpreter (LES-234)


def test_a_runner_that_does_not_name_the_pinned_interpreter_is_stopped(repo, capsys):
    assert _main(repo, "tests/plugins/test_blackbox_alpha.py") == run_targeted.REFUSED
    assert "HERMES_PYTHON" in capsys.readouterr().err


def test_an_interpreter_that_does_not_exist_is_refused(tmp_path):
    with pytest.raises(run_targeted.Refused):
        run_targeted.check_python(tmp_path / "no-such-python")


# ---------------------------------------------------------------- the workers


@pytest.mark.parametrize("system, guest, asked, used", [
    pytest.param("Darwin", "0", None, 3, id="a Mac, the default"),
    pytest.param("Darwin", "0", "8", 3, id="a Mac, asked for more"),
    pytest.param("Darwin", "0", "1", 1, id="a Mac, asked for fewer"),
    pytest.param("Darwin", "", None, 3, id="a Mac that does not say"),
    pytest.param("Darwin", "1", None, 10, id="a macOS test VM"),
    pytest.param("Linux", "0", None, 10, id="Linux, the default"),
    pytest.param("Linux", "0", "6", 6, id="Linux, asked for"),
])
def test_a_mac_people_work_on_gets_three_workers_at_most(repo, capsys, monkeypatch, system, guest, asked, used):
    monkeypatch.setenv("FAKE_NAMES", "1")
    monkeypatch.setattr(run_targeted.platform, "system", lambda: system)
    monkeypatch.setattr(run_targeted, "_vm_flag", lambda: guest)
    monkeypatch.setattr(run_targeted.os, "cpu_count", lambda: 10)
    monkeypatch.delenv("HERMES_TEST_WORKERS", raising=False)
    if asked:
        monkeypatch.setenv("HERMES_TEST_WORKERS", asked)
    assert _main(repo, "tests/plugins/test_blackbox_alpha.py") == 0
    assert (repo / "runner-workers.txt").read_text(encoding="utf-8").strip() == str(used)
    assert f"workers: {used}" in capsys.readouterr().out


@pytest.mark.parametrize("asked", ["0", "-2", "many"])
def test_a_worker_count_that_is_no_count_is_refused(repo, monkeypatch, asked):
    monkeypatch.setenv("HERMES_TEST_WORKERS", asked)
    assert _main(repo, "tests/plugins/test_blackbox_alpha.py") == run_targeted.REFUSED
    assert not (repo / "runner-args.txt").exists(), "the runner must not start"


# ---------------------------------------------------------------- the live switch (LES-302)

CANARY = "tests/plugins/test_blackbox_live_probes_reach.py"
LIVE_SKIP = "real devices: runs only with BLACKBOX_LIVE_PROBES=1 (test VMs)"


@pytest.fixture
def live(repo, monkeypatch):
    """The stand-in repository on a test VM, with the switch set."""
    monkeypatch.setenv("FAKE_NAMES", "1")
    monkeypatch.setenv("BLACKBOX_LIVE_PROBES", "1")
    monkeypatch.setattr(run_targeted.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(run_targeted, "_vm_flag", lambda: "1")
    return repo


def test_a_live_test_that_skips_in_a_live_run_is_not_green(live, capsys, monkeypatch):
    monkeypatch.setenv("FAKE_SKIP_REASON", LIVE_SKIP)
    assert _main(live, "tests/plugins/test_blackbox_alpha.py") == 1
    assert "live test skipped in a live run: tests/plugins/test_blackbox_alpha.py::test_skip" in capsys.readouterr().err


def test_a_live_run_with_an_unrelated_skip_is_green(live):
    assert _main(live, "tests/plugins/test_blackbox_alpha.py") == 0


@pytest.mark.parametrize("asked", [None, "", "0"])
def test_without_the_switch_a_live_test_may_skip_and_nothing_is_handed_over(live, monkeypatch, asked):
    monkeypatch.setenv("FAKE_SKIP_REASON", LIVE_SKIP)
    monkeypatch.delenv("BLACKBOX_LIVE_PROBES")
    if asked is not None:
        monkeypatch.setenv("BLACKBOX_LIVE_PROBES", asked)
    assert _main(live, "tests/plugins/test_blackbox_alpha.py") == 0
    assert "_blackbox_live_probes" not in (live / "runner-args.txt").read_text(encoding="utf-8")


@pytest.mark.parametrize("asked, guest", [
    pytest.param("1", "0", id="a Mac people work on"),
    pytest.param("1", "", id="a Mac that does not say"),
    pytest.param("true", "1", id="a value the tests do not read"),
])
def test_a_live_run_that_must_not_or_can_not_work_is_refused(live, capsys, monkeypatch, asked, guest):
    monkeypatch.setenv("BLACKBOX_LIVE_PROBES", asked)
    monkeypatch.setattr(run_targeted, "_vm_flag", lambda: guest)
    assert _main(live, "tests/plugins/test_blackbox_alpha.py") == run_targeted.REFUSED
    assert "BLACKBOX_LIVE_PROBES" in capsys.readouterr().err
    assert not (live / "runner-args.txt").exists(), "the runner must not start"


def test_the_arguments_handed_over_switch_a_real_live_test_on_in_a_wiped_environment(live):
    """Real pytest, started as the runner starts it: no variable of ours, only the arguments the wrapper gave."""
    _main(live, "tests/plugins/test_blackbox_alpha.py")
    handed = (live / "runner-args.txt").read_text(encoding="utf-8").split(" -- ", 1)[1].split()
    arguments = [a for a in handed if not a.startswith("--junitxml")]
    wiped = {"PATH": "/usr/bin:/bin", "HOME": str(live), "TMPDIR": str(live)}
    ran = subprocess.run([sys.executable, "-m", "pytest", CANARY, "-q", *arguments], cwd=SCRIPT.parents[3], env=wiped,
                         capture_output=True, text=True, encoding="utf-8", timeout=120, check=False)
    assert "1 passed" in ran.stdout and "skipped" not in ran.stdout, ran.stdout + ran.stderr


def test_a_live_test_skipped_for_another_reason_still_names_the_switch(tmp_path):
    """Two skipif marks: pytest reports the first alone, which would hide the live test from the wrapper."""
    probe = tmp_path / "test_probe.py"
    probe.write_text(textwrap.dedent("""
        import os
        import pytest
        COMPILER = pytest.mark.skipif(True, reason="needs a compiler")
        LIVE = pytest.mark.skipif(os.environ.get("BLACKBOX_LIVE_PROBES") != "1", reason="only with BLACKBOX_LIVE_PROBES=1")

        @COMPILER
        @LIVE
        def test_live():
            pass

        @COMPILER
        def test_not_live():
            pass
        """), encoding="utf-8")
    report = tmp_path / "report.xml"
    subprocess.run([sys.executable, "-m", "pytest", str(probe), "-q", "-p", "no:cacheprovider", *run_targeted.LIVE_ARGUMENTS,
                    "-o", "junit_family=xunit1", f"--junitxml={report}"], cwd=SCRIPT.parents[3],
                   env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "TMPDIR": str(tmp_path)},
                   capture_output=True, text=True, encoding="utf-8", timeout=120, check=False)
    _files, skips = run_targeted.read_reports(tmp_path)
    assert {skip.test: skip.not_live for skip in skips} == {"test_live": True, "test_not_live": False}
