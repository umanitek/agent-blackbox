"""pytest plugin: hand ``BLACKBOX_LIVE_PROBES=1`` to a test process whose environment the runner wiped.

``scripts/run_tests.sh`` starts every test with a clean environment and forwards only its own list of names, so the
switch never arrived and live tests skipped inside a run that read as green. The runner does forward pytest arguments:
``plugins/blackbox/devtools/run_targeted.py`` adds ``-p tests.plugins._blackbox_live_probes`` when the person set the
switch. pytest imports a ``-p`` plugin before it collects a test file, so a ``skipif`` read at import sees it too.

It also names the switch in the reason of every live test that still skips. pytest gives only the first ``skipif`` that
holds: a live test without its compiler or on another system would name that alone, and the wrapper, which looks for the
switch, would call the run green.

Never load this from a conftest: the live tests act on the machine they run on (test VMs only).
"""
import os

import pytest

SWITCH = "BLACKBOX_LIVE_PROBES"
os.environ[SWITCH] = "1"


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    report = (yield).get_result()
    live = any(SWITCH in str(mark.kwargs.get("reason", "")) for mark in item.iter_markers("skipif"))
    if live and report.skipped and isinstance(report.longrepr, tuple) and SWITCH not in report.longrepr[2]:
        path, line, reason = report.longrepr
        report.longrepr = (path, line, f"{reason} (a live test, and {SWITCH}=1 is set)")
