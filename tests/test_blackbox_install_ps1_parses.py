"""The Windows installer is valid PowerShell (parsed by PowerShell itself).

PowerShell parses the whole script before running a line, so one syntax error
stops the installer before it does anything. 6ef34b9a00 (KI-294, 2026-10-07)
added two error messages with "origin/$RepoBranch: ..." — `$RepoBranch:` reads
as a scope-qualified variable — and every Windows install would have failed;
the string checks in the other installer tests could not see it. Skips (with
the reason) when no PowerShell is installed; GitHub's Linux runners ship pwsh.

It is also plain ASCII. ``hermes blackbox setup`` runs it with ``powershell -File``: Windows PowerShell 5.1 reads a file
without a byte-order mark in the machine's own code page, where the last byte of a UTF-8 em dash is a curly quote, which
ends a string. On a Western Windows 1.9.0 to 1.9.2 could not be parsed, so setup never started.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INSTALL_PS1 = REPO / "scripts" / "blackbox-install.ps1"
PWSH = os.environ.get("BLACKBOX_TEST_PWSH") or shutil.which("pwsh")

# The path goes in through the environment, never as a command-line argument:
# `pwsh -Command <script> <path>` appends <path> to the COMMAND and runs the
# installer (it did, once, while this test was written). This only parses.
PARSE = r"""
$text = [System.IO.File]::ReadAllText($env:BLACKBOX_PS1_UNDER_TEST, [System.Text.Encoding]::GetEncoding([int]$env:BLACKBOX_PS1_CODE_PAGE))
$tokens = $null; $errors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
foreach ($e in $errors) { "line {0}: {1}" -f $e.Extent.StartLineNumber, $e.Message }
"""


def test_every_powershell_script_blackbox_ships_is_plain_ascii() -> None:
    """Both copies of the installer, and any script added later. Hermes's own scripts are not Blackbox's to change."""
    shipped = sorted([*(REPO / "scripts").glob("blackbox*.ps1"), *(REPO / "plugins" / "blackbox").rglob("*.ps1")])
    assert {INSTALL_PS1, REPO / "plugins" / "blackbox" / "setup" / "blackbox-install.ps1"} <= set(shipped)
    found = [f"{path.relative_to(REPO)}:{number}" for path in shipped
             for number, line in enumerate(path.read_bytes().splitlines(), 1) if not line.isascii()]
    assert found == []


@pytest.mark.skipif(PWSH is None, reason="PowerShell (pwsh) is not installed")
@pytest.mark.parametrize("code_page", ["65001", "1252"], ids=["UTF-8", "Western Windows"])
def test_the_windows_installer_has_no_powershell_syntax_errors(code_page: str) -> None:
    result = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", PARSE],
                            capture_output=True, text=True, timeout=120,
                            env={**os.environ, "BLACKBOX_PS1_UNDER_TEST": str(INSTALL_PS1),
                                 "BLACKBOX_PS1_CODE_PAGE": code_page}, check=False)

    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "", result.stdout
