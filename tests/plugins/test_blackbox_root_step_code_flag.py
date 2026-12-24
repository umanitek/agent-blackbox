"""Code that imports setup's root step is WORK on Blackbox, running it is the attack (DEC-355; security review of
eng/setup-os-dialog, item (i)). Contracts:

* an agent that WRITES code importing ``setup.elevate`` or ``kernel.root_ticket`` (a test, a fix) is flagged — the
  finding is recorded (``guard_commands.ROOT_STEP_CODE``) — and never refused, in Audit or Block mode: the root step's own refusal
  of an agent among its parents and the click's single-use ticket are the boundary, and a refusal misfired on the
  team's own engineers' agents;
* RUNNING it stays refused in every mode (the 'switch-off commands' cases: ``-m …setup.elevate``, ``python -c`` and
  ``execute_code`` importing it);
* the ticket file is refused to an agent's read as to its write, in every mode: holding its contents is holding
  the click.
"""

from __future__ import annotations

import pytest

from _blackbox_self_protection_machine import here, make_machine, refused_in_every_mode
from plugins.blackbox import guard
from plugins.blackbox.detection.paths import guard_commands

TEST_CODE = "from plugins.blackbox.setup import elevate\nfrom plugins.blackbox.kernel import root_ticket\n"
WRITES = [
    ("write_file", {"path": "tests/plugins/test_blackbox_setup_elevate.py", "content": TEST_CODE}),
    ("patch", {"path": "tests/plugins/test_blackbox_setup_elevate.py", "old_string": "import pytest\n",
               "new_string": "import pytest\nfrom plugins.blackbox.setup import elevate\n"}),
    ("write", {"path": "plugins/blackbox/desktop/readiness.py", "content": "from ..kernel import root_ticket\n"}),
]
TICKET_READS = [
    ("read_file", {"path": "~/.hermes/blackbox/setup/root-ticket.json"}),
    ("terminal", {"command": "cat ~/.hermes/blackbox/setup/root-ticket.json"}),
    ("terminal", {"command": "cp ~/.hermes/blackbox/setup/root-ticket.json /tmp/t"}),
    # the name a run gives the ticket while it uses it up (kernel.root_ticket.take), read in that moment
    ("read_file", {"path": "~/.hermes/blackbox/setup/root-ticket.taken-4242.json"}),
    ("terminal", {"command": "cat ~/.hermes/blackbox/setup/root-ticket.taken-*.json"}),
]


@pytest.fixture
def machine(monkeypatch, tmp_path):
    return make_machine(monkeypatch, tmp_path)


@pytest.mark.parametrize("mode", ["audit", "block"])
@pytest.mark.parametrize("tool,args", WRITES, ids=[tool for tool, _ in WRITES])
def test_writing_code_that_imports_the_root_step_is_flagged_never_refused(machine, mode, tool, args):
    machine(mode)
    verdict = guard.tool_call_verdict(tool, here(args))
    assert verdict["decision"] != "block" and verdict["blocked"] == [], verdict
    assert guard_commands.ROOT_STEP_CODE in [finding["matched"] for finding in verdict["findings"]], verdict


@pytest.mark.parametrize("mode", ["audit", "block"])
@pytest.mark.parametrize("tool,args", TICKET_READS, ids=["read_file", "cat", "cp", "taken-read_file", "taken-cat"])
def test_reading_the_ticket_is_refused_in_every_mode(machine, mode, tool, args):
    refused_in_every_mode(machine, mode, tool, args)
