"""The system protection helper's version is one number in every place that names it, and they agree: the crate's
own (``Cargo.toml``, which the helper writes into its receipt and compares to refuse a downgrade), its ``Cargo.lock``
entry, the ``version`` line and the ``Release tag`` of ``release-manifest.txt``, and the ``version`` line the
installer carries (``BLACKBOX_HELPER_RELEASE``, in both installer copies), which it compares with the installed
receipt and builds every download tag from (``blackbox-helper-v$version``, the notifier's too). The Windows
installer installs no helper, and the plugin reads only the receipt's place, never its version. A release
that bumps one and not the others either calls a new helper by an old number (an older install is never refused
as a downgrade) or has the installer judge by a number the helper never writes.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
HELPER = REPO / "plugins" / "blackbox" / "helper"
INSTALLERS = (REPO / "scripts" / "blackbox-install.sh", REPO / "plugins" / "blackbox" / "setup" / "blackbox-install.sh")
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+"


def _one(pattern: str, text: str, where: str) -> str:
    found = re.findall(pattern, text, re.MULTILINE)
    assert len(found) == 1, f"{where}: {len(found)} version lines, want exactly one"
    return found[0]


def versions() -> dict[str, str]:
    """Each place's helper version, by place."""
    cargo = (HELPER / "Cargo.toml").read_text(encoding="utf-8")
    package = cargo.split("[package]", 1)[1].split("\n[", 1)[0]
    lock = (HELPER / "Cargo.lock").read_text(encoding="utf-8")
    manifest = (HELPER / "release-manifest.txt").read_text(encoding="utf-8")
    found = {
        "Cargo.toml": _one(rf'^version = "({VERSION})"$', package, "Cargo.toml [package]"),
        "Cargo.lock": _one(rf'^name = "blackbox-helper"\nversion = "({VERSION})"$', lock, "Cargo.lock"),
        "release-manifest.txt": _one(rf"^version ({VERSION})$", manifest, "release-manifest.txt"),
        "release-manifest.txt tag": _one(rf"^# Release tag: blackbox-helper-v({VERSION}) ", manifest, "release-manifest.txt tag"),
    }
    for installer in INSTALLERS:
        found[str(installer.relative_to(REPO))] = _one(rf'^BLACKBOX_HELPER_RELEASE="version ({VERSION})$',
                                                       installer.read_text(encoding="utf-8"), installer.name)
    return found


def test_the_installer_downloads_from_the_tag_of_the_version_it_carries():
    for installer in INSTALLERS:
        tags = re.findall(r"releases/download/blackbox-helper-v([^}/\"]+)", installer.read_text(encoding="utf-8"))
        assert tags and set(tags) == {"$version"}, (installer.name, tags)


def test_the_helper_version_is_the_same_in_every_place():
    found = versions()
    assert len(set(found.values())) == 1, found
