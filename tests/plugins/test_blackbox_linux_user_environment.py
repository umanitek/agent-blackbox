"""The user manager's environment kept clean (Linux; review of audit #14, LES-238). The helper reads
each running user manager's environment every cycle and unsets LD_PRELOAD, LD_AUDIT, LD_LIBRARY_PATH,
BASH_ENV and ENV (but a key the person's own environment.d sets), reporting a HIGH event. The
command rules can never list every route (a built-up bus name, another D-Bus library); this is the
lasting control.

Contracts: the plugin takes the helper's two event kinds with their user and keys, shows them as
HIGH alerts naming what was set, and its key list is the helper's WATCHED list (drift, LES-137).
"""

from __future__ import annotations

import re
import time
from pathlib import Path

from plugins.blackbox.shields.network.monitor import system_report
from plugins.blackbox.shields.network.respond import system_alerts

HELPER = Path(__file__).resolve().parents[2] / "plugins/blackbox/helper/src/platform/linux/enforce/user_environment.rs"


def test_a_restored_user_environment_is_a_high_alert_naming_what_was_set():
    now = time.time()
    for kind, words in (("user-environment-restored", "put it back"), ("user-environment-restore-failed", "could not"),
                        ("user-environment-changed", "check it is yours"), ("user-environment-in-service", "running program")):
        event = system_report._event({"kind": kind, "ts": now, "user": "me", "keys": ["LD_PRELOAD", "BASH_ENV"], "pid": 4242}, now)
        assert event["user"] == "me" and event["keys"] == ["LD_PRELOAD", "BASH_ENV"]
        assert system_alerts.severity(event) == "high"
        text = system_alerts.text_of(event)
        assert "LD_PRELOAD, BASH_ENV" in text and "me" in text and words in text, text


def test_the_plugin_reads_exactly_the_keys_the_helper_puts_back():
    watched = re.search(r"pub const WATCHED: &\[&str\] = &\[([^\]]*)\]", HELPER.read_text(encoding="utf-8")).group(1)
    assert tuple(re.findall(r'"([^"]+)"', watched)) == system_report.USER_ENVIRONMENT_KEYS
