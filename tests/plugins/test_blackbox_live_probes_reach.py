"""The canary for live runs: it can pass only when ``BLACKBOX_LIVE_PROBES=1`` reached the test process.

Name it in any live run, first, on a test VM::

    BLACKBOX_LIVE_PROBES=1 python3 plugins/blackbox/devtools/run_targeted.py \\
        tests/plugins/test_blackbox_live_probes_reach.py <the live test files>

It touches nothing. Without the switch it skips, like every live test; with it, a skip makes the wrapper's run not
green (``test_blackbox_run_targeted.py``).
"""
import os

import pytest

AT_IMPORT = os.environ.get("BLACKBOX_LIVE_PROBES")


@pytest.mark.skipif(AT_IMPORT != "1", reason="the canary of live runs: only with BLACKBOX_LIVE_PROBES=1 (test VMs)")
def test_the_switch_is_there_at_import_and_while_a_test_runs():
    assert AT_IMPORT == "1"
    assert os.environ.get("BLACKBOX_LIVE_PROBES") == "1"
