"""Every macOS/Linux install one-liner Blackbox ships names https:// (2026-12-17).

curl takes an address without a scheme as http://; with the scheme in the line, the first request is
already encrypted.

Scope: every text file git tracks in this repository. The one exception is the Windows installer
(``WINDOWS``, its two identical copies): its own change is made apart, together with the one-liner it
prints for macOS and Linux. This file is left out too: it holds the bare spellings it tests.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WINDOWS = {"scripts/blackbox-install.ps1", "plugins/blackbox/setup/blackbox-install.ps1"}
THIS_FILE = Path(__file__).resolve().relative_to(REPO).as_posix()
#: The macOS/Linux installer's address (Windows' is blackbox-w.umanitek.ai).
ADDRESS = re.compile(r"(?P<before>[\w:/.-]*)\bblackbox\.umanitek\.ai\b")


def _addresses_without_https(text: str) -> list[str]:
    return [line.strip()[:160] for line in text.splitlines()
            if any(not found["before"].endswith("https://") for found in ADDRESS.finditer(line))]


def _tracked_texts() -> dict[str, str]:
    listed = subprocess.run(["git", "grep", "-lIz", "blackbox.umanitek.ai"], cwd=REPO, capture_output=True, check=True)
    texts = {}
    for name in filter(None, listed.stdout.decode("utf-8").split("\0")):
        if name not in WINDOWS and name != THIS_FILE and (REPO / name).is_file():
            texts[name] = (REPO / name).read_text(encoding="utf-8", errors="replace")
    return texts


def test_every_install_one_liner_in_the_repository_names_https():
    texts = _tracked_texts()
    naming = {name for name, text in texts.items() if ADDRESS.search(text)}
    # The guard really reads the places a person copies the line from.
    assert {"README.md", "plugins/blackbox/README.md", "scripts/blackbox-install.sh",
            "plugins/blackbox/setup/blackbox-install.sh",
            "plugins/blackbox/shields/trader/page/trader.html"} <= naming
    bare = {name: lines for name in sorted(naming) if (lines := _addresses_without_https(texts[name]))}
    assert not bare, f"install lines without https://: {bare}"


def test_the_guard_tells_a_bare_address_from_a_safe_one():
    assert _addresses_without_https("curl -fsSL blackbox.umanitek.ai | bash")
    assert _addresses_without_https("curl -fsSL http://blackbox.umanitek.ai | bash")
    assert not _addresses_without_https("curl -fsSL https://blackbox.umanitek.ai | bash")
    assert not _addresses_without_https("iwr -useb blackbox-w.umanitek.ai | iex")


def test_the_windows_installer_is_still_the_only_exception():
    """When its own change lands, this fails and the exception goes."""
    for name in sorted(WINDOWS):
        assert _addresses_without_https((REPO / name).read_text(encoding="utf-8-sig")), f"{name} no longer needs the exception"
