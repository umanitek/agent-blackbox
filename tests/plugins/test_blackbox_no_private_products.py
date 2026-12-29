"""The public core names no private product (LES-121, the project's Safety rule, 2026-11-22).

Blackbox's own tracked files — the plugin, its tests, the Blackbox installers, the OpenClaw
bridge, Blackbox's README and docs, its own CI workflow — speak only of generic "add-ons" (registered beside the
plugin through the extension point) and "companion apps". They never name a private product,
its package or link scheme, its download page, its private documents or how it works inside.
Nor do they name the project's founder: not the first name, the surname or the GitHub handle, in
code, comments, tests, docs or generated files (a person's name is personal data; a decision is
cited as a "product decision" with its date, a sample user is "alex"). Files kept exactly as a
third party publishes them (:data:`THIRD_PARTY`) are read for product names only.
Hermes-owned paths (the Hermes host this repository forks, ``apps/desktop`` among them) are not
Blackbox's and are not read.

The forms themselves, Blackbox's paths and the third-party files are defined ONCE, in
``plugins/blackbox/devtools/private_names.py``; the pre-push guard reads the same definition for
each push's messages and added lines.

Contracts:
- no forbidden form appears in any of Blackbox's own tracked files, and no form of the founder's
  name either, outside :data:`THIRD_PARTY`;
- each forbidden form is caught (a sample of each, assembled the same way, matches);
- the forms that are fine — the public Hermes Desktop app, Docker Desktop, Remote Desktop, a
  wallet's "Desktop app" label, the ``~/Desktop`` folder, a "desktop session" — do not match.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _load_private_names():
    """The private-name rule, loaded by path: ``devtools`` is a folder of scripts, not a package."""
    spec = importlib.util.spec_from_file_location(
        "bb_private_names", ROOT / "plugins" / "blackbox" / "devtools" / "private_names.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


private_names = _load_private_names()
OWN_PATHS, THIRD_PARTY = private_names.OWN_PATHS, private_names.THIRD_PARTY
# The pieces the samples below are assembled from, so this file carries none of the words either.
_BRAND, _PRODUCTS, _APP = private_names._BRAND, private_names._PRODUCTS, private_names._APP
_FIRST, _SURNAME, _ZONE, _HANDLE = (private_names._FIRST, private_names._SURNAME, private_names._ZONE,
                                    private_names._HANDLE)

#: Folders never read when the tree is walked without git (build output, caches).
SKIPPED_FOLDERS = frozenset({"__pycache__", "node_modules", "target", ".venv", ".pytest_cache"})


def _own_files() -> list[Path]:
    """Blackbox's own tracked files (git), or the same paths walked when there is no git."""
    try:
        listed = subprocess.run(["git", "ls-files", "-z", "--", *OWN_PATHS], cwd=ROOT, capture_output=True,
                                check=True, timeout=60).stdout.decode("utf-8").split("\0")
        return [ROOT / name for name in listed if name]
    except (OSError, subprocess.SubprocessError):
        found: list[Path] = []
        for spec in OWN_PATHS:
            for top in ROOT.glob(spec):
                if top.is_file():
                    found.append(top)
                    continue
                for folder, subfolders, names in os.walk(top):
                    subfolders[:] = [name for name in subfolders if name not in SKIPPED_FOLDERS]
                    found += [Path(folder) / name for name in names]
        return found


def _mentions(text: str, *, founder: bool = True) -> list[tuple[int, str]]:
    return private_names.mentions(text, founder=founder)


def test_blackboxs_own_files_name_no_private_product():
    files = _own_files()
    assert len(files) > 500, "the file list is Blackbox's whole tree"
    offending = []
    for path in files:
        try:
            text = path.read_bytes().decode("utf-8", errors="ignore")
        except OSError:
            continue
        relative = path.relative_to(ROOT).as_posix()
        offending += [f"{relative}:{number}: {name}" for number, name in
                      _mentions(text, founder=relative not in THIRD_PARTY)]
    assert not offending, "the public core must name no private product and not the founder:\n" + "\n".join(offending[:50])


def test_every_blackbox_test_file_is_read():
    """Every tracked ``test_blackbox_*`` file under ``tests/``, in any folder, is one the guard reads.

    WHY: the guard proves completeness only within the paths it lists (LES-207). Blackbox tests
    also live in ``tests/scripts/``, ``tests/scripts/install/`` and ``tests/integration/``; a new
    folder of them must join ``OWN_PATHS`` or this test fails.
    """
    listed = subprocess.run(["git", "ls-files", "-z", "--", "tests"], cwd=ROOT, capture_output=True,
                            check=False, timeout=60)
    if listed.returncode != 0:
        pytest.skip("no git checkout: the tracked test files cannot be listed")
    blackbox_tests = {name for name in listed.stdout.decode("utf-8").split("\0")
                      if Path(name).name.startswith("test_blackbox_")}
    assert blackbox_tests, "the repository holds Blackbox test files"
    read = {path.relative_to(ROOT).as_posix() for path in _own_files()}
    unread = sorted(blackbox_tests - read)
    assert not unread, "Blackbox test files the private-name guard does not read:\n" + "\n".join(unread)


@pytest.mark.parametrize("sample", [
    _BRAND.capitalize() + " " + _APP,
    _BRAND + "_" + _PRODUCTS[0],
    _BRAND + "-" + _PRODUCTS[0] + "://open",
    _BRAND.capitalize() + " " + _PRODUCTS[1].capitalize(),
    _BRAND.capitalize() + " " + _PRODUCTS[2].capitalize(),
    _PRODUCTS[1].capitalize() + " Core",
    _PRODUCTS[2] + " core",
    "the " + _APP + " add-on",
    "https://" + _BRAND + "command.com/" + _PRODUCTS[0] + "/download/macos",
    "see docs/security/" + "appro" + "vals.md",
    "its 2" + "50 ms live collector",
    "without " + _APP + " installed",
    _APP + "'s engine",
    "the " + _APP + " app's key",
    "(" + _FIRST.capitalize() + ", 2026-10-17)",
    _FIRST + "@example.com",
    "/home/" + _FIRST + "/project",
    _FIRST.capitalize() + " " + _SURNAME.capitalize(),
    "github.com/" + _HANDLE.capitalize() + "-Chill" + _ZONE.capitalize() + "/agent-blackbox",
])
def test_each_forbidden_form_is_caught(sample):
    assert _mentions(sample), sample


@pytest.mark.parametrize("sample", [
    "Blackbox inside Hermes " + _APP + ": the page it shows",
    "Hermes " + _APP + "'s 30 s request limit",
    "opening someone's Docker " + _APP,
    "Remote " + _APP + " and file sharing",
    "Chrome Remote" + _APP + "Host.app",
    '"label": "' + _APP + ' app"',
    "Electrum · " + _APP + " app",
    "cp notes.md ~/" + _APP,
    "the person's desktop session",
    "an add-on registered beside the plugin, or a companion app",
    'group == "[' + _APP + ' Entry]"',   # the freedesktop.org desktop-file group (XDG's own name)
    "Ra" + _FIRST + " and K" + _FIRST,           # a word that only holds the name is not the name
    "(product decision, 2026-10-17)",
    "/home/alex/project",
])
def test_the_public_forms_are_left_alone(sample):
    assert not _mentions(sample), sample
