"""The installers allow exactly the install scripts the pinned DKG package's tree needs (BB-007).

npm 12 runs no install script that the project's package.json does not allow. DKG 10.1.2 brought
esbuild into its tree with a postinstall; the allow lists still named only the three packages
10.1.0 needed, so every fresh install on npm 12 stopped at the DKG node and rolled back.

The fixture `tests/fixtures/blackbox_dkg_install_scripts.json` records the pinned package's real
tree (npm's `hasInstallScript` lockfile flag). These tests hold three things together, offline:
the fixture is for the pin the installers use, and both installers' lists name exactly its
packages. A DKG pin bump fails here until the fixture is re-recorded, so a new install script
can not slip in unnoticed.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = json.loads((ROOT / "tests" / "fixtures" / "blackbox_dkg_install_scripts.json").read_text(encoding="utf-8"))
INSTALLERS = (ROOT / "scripts", ROOT / "plugins" / "blackbox" / "setup")


def _sh_values(install_sh: Path, *names: str) -> dict[str, list[str]]:
    """The values bash itself gives the installer's top-level assignments of `names`."""
    lines = [line for line in install_sh.read_text(encoding="utf-8").splitlines()
             if line.split("=", 1)[0] in names]
    script = "\n".join(lines) + "\n" + "\n".join(
        f'printf "{name}\\t%s\\n" "${{{name}[@]}}"' for name in names)
    out = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=True).stdout
    values: dict[str, list[str]] = {name: [] for name in names}
    for row in out.splitlines():
        name, value = row.split("\t", 1)
        values[name].append(value)
    return values


def _ps1_value(install_ps1: Path, name: str) -> list[str]:
    match = re.search(rf"^\${name}\s*=\s*(.+)$", install_ps1.read_text(encoding="utf-8"), re.MULTILINE)
    assert match is not None, f"${name} not found in {install_ps1}"
    return re.findall(r'"([^"]*)"', match[1])


def _needed() -> list[str]:
    return sorted(entry["name"] for entry in FIXTURE["install_scripts"])


def test_the_fixture_is_for_the_dkg_package_the_installers_pin():
    for folder in INSTALLERS:
        sh = _sh_values(folder / "blackbox-install.sh",
                        "BLACKBOX_DKG_DEFAULT_PACKAGE", "BLACKBOX_DKG_DEFAULT_INTEGRITY")
        assert sh["BLACKBOX_DKG_DEFAULT_PACKAGE"] == [FIXTURE["package"]], folder
        assert sh["BLACKBOX_DKG_DEFAULT_INTEGRITY"] == [FIXTURE["integrity"]], folder
        ps1 = folder / "blackbox-install.ps1"
        assert _ps1_value(ps1, "DkgDefaultPackage") == [FIXTURE["package"]], folder
        assert _ps1_value(ps1, "DkgDefaultIntegrity") == [FIXTURE["integrity"]], folder


def test_both_installers_allow_exactly_the_install_scripts_the_pinned_tree_has():
    for folder in INSTALLERS:
        sh = _sh_values(folder / "blackbox-install.sh", "BLACKBOX_DKG_ALLOW_SCRIPTS")
        assert sorted(sh["BLACKBOX_DKG_ALLOW_SCRIPTS"]) == _needed(), folder
        assert sorted(_ps1_value(folder / "blackbox-install.ps1", "DkgAllowScripts")) == _needed(), folder
