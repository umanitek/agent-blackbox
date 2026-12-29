"""node for a test that runs JavaScript, or why not: skipped with the reason on a machine without it, failed in CI
(``CI`` set), where a skip would hide a client half no one ran. Test support only.

Usage::

    from _node_check import node
    subprocess.run([node(), "--input-type=module", "-e", script], ...)
"""

from __future__ import annotations

import os
import shutil

import pytest


def node() -> str:
    found = shutil.which("node")
    if found is None:
        if os.environ.get("CI"):
            pytest.fail("node is not installed in CI: this test's JavaScript half can not run")
        pytest.skip("node not installed (CI fails here instead)")
    return found
