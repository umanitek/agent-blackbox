"""The hook runner's folder as on any day but an upgrade's, for tests that need a BROKEN Blackbox to let the agent work.

While an upgrade is under way what can not be judged is refused (``kernel.upgrade_window``), and every file a test has just
written is "just changed": a file's change time can not be set back. So the folder's own copy of the module is told that
nothing counts as recent, and to wait less. Call it after the last ``install_runner``, which writes that copy anew.
"""

from __future__ import annotations

from pathlib import Path


#: How long the files must have been left alone, instead of the product's 2 s. WHY not 0: it is also the slack between the
#: clock and a file's change time, which was measured 15 ms behind on a busy virtual machine; with none, a replacement
#: right after the load began went unseen once.
STILL_SECONDS = 0.5


def long_installed(runner_folder: Path) -> None:
    window = Path(runner_folder) / "upgrade_window.py"
    text = window.read_text(encoding="utf-8")
    for name, value, told in (("RECENT_SECONDS", "60.0", 0.0), ("STILL_SECONDS", "2.0", STILL_SECONDS)):
        assert f"{name} = {value}" in text, f"kernel/upgrade_window no longer says {name} = {value}"
        text = text.replace(f"{name} = {value}", f"{name} = {told}")
    window.write_text(text, encoding="utf-8")
