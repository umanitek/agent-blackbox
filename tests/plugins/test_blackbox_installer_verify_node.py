"""The install check says which service runs the DKG node only of a node that answers (FIX-0578).

One check printed "DKG node answers … NOT working", "DKG store answers — NOT working" and then
"The DKG node answers but runs outside its launchd service". The installer's real verify_install
runs in bash with its probes stubbed.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from tests.plugins._blackbox_installer_shell import functions_with_callees

INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"
STUBS = ("ok", "err", "warn", "heading", "blackbox_dkg_answers", "blackbox_store_answers", "blackbox_dkg_supervisor",
         "blackbox_dkg_owned_by", "blackbox_dashboard_answers_within")


def _check(node_answers: bool) -> str:
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["verify_install"], provided=set(STUBS))
    answer = "return 0" if node_answers else "return 1"
    script = "\n".join([
        'ok() { echo "OK $1"; }', 'err() { echo "ERR $1"; }', 'warn() { echo "WARN $1"; }', "heading() { :; }",
        f"blackbox_dkg_answers() {{ {answer}; }}", f"blackbox_store_answers() {{ {answer}; }}",
        "blackbox_dkg_supervisor() { echo launchd; }", "blackbox_dkg_owned_by() { return 1; }",
        "BLACKBOX_INSTALL_INCOMPLETE=false SKIP_DKG=false BLACKBOX_AUTO_DASHBOARD=never",
        "HERMES_BIN=/usr/bin/true BLACKBOX_DKG_DAEMON_URL=http://127.0.0.1:9320", functions, "verify_install",
    ])
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, check=False).stdout


def test_a_node_that_does_not_answer_is_never_said_to_answer():
    out = _check(node_answers=False)
    assert "ERR DKG node answers at http://127.0.0.1:9320 — NOT working" in out
    assert "answers but runs outside" not in out and "runs under its" not in out


def test_a_node_that_answers_outside_its_service_is_still_said_so():
    assert "WARN The DKG node answers but runs outside its launchd service until its next restart." in _check(node_answers=True)
