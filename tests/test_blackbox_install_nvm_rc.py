"""The installer, run from a clone (``./scripts/blackbox-install.sh``) on a machine without Node, installs Node through
nvm instead of stopping (the 1.9.1 Linux round on the final candidate; BB-LINUX issue, the installer's nvm step).

``ensure_node`` sources ``$NVM_DIR/nvm.sh`` under ``set -e``. Sourced plainly, nvm runs its own ``nvm use`` against the
``.nvmrc`` of the folder it is in: the repository's (Hermes' file, naming Node 26). That Node is not installed yet, so
nvm returns 3, the source returns 3, and ``set -e`` ended the whole installer, whose rollback then put the machine
back with no reason shown. Measured with the real nvm on Ubuntu 24.04; the one-liner run from the home folder was
not affected. The fix sources it with nvm's own ``--no-use``; the ``nvm install`` / ``nvm use`` after it choose Node.

These drive the real ``ensure_node`` body with a stand-in ``nvm.sh`` that answers as nvm does when sourced (its
automatic use, 3 when the ``.nvmrc``'s Node is missing, nothing with ``--no-use``), from a folder with an ``.nvmrc``.
"""

from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
INSTALLERS = (ROOT / "scripts" / "blackbox-install.sh", ROOT / "plugins" / "blackbox" / "setup" / "blackbox-install.sh")

#: nvm.sh as it behaves when sourced: unless --no-use, it uses the Node an .nvmrc above the current folder names, and
#: returns 3 when that Node is not installed (nvm_auto use -> nvm use --silent).
FAKE_NVM = """
nvm() {
  case "$1" in
    install) : > "$NVM_DIR/installed" ;;
    use) [ -f "$NVM_DIR/installed" ] || return 3 ;;
  esac
}
if [ "${1:-}" != "--no-use" ] && [ -f .nvmrc ] && [ ! -f "$NVM_DIR/installed" ]; then
  return 3
fi
"""


def _body(text: str, name: str) -> str:
    match = re.search(rf"^{re.escape(name)}\(\)\s*\{{\s*\n(?P<body>.*?)^\}}", text, re.MULTILINE | re.DOTALL)
    assert match is not None, f"{name}() not found"
    return match["body"]


def _ensure_node(installer: Path, tmp_path: Path, *, with_nvm_already: bool) -> subprocess.CompletedProcess:
    clone, nvm_dir = tmp_path / "clone", tmp_path / ".nvm"
    clone.mkdir()
    (clone / ".nvmrc").write_text("26\n", encoding="utf-8")
    nvm_dir.mkdir()
    fetched = nvm_dir / "nvm.sh"
    if with_nvm_already:
        fetched.write_text(FAKE_NVM, encoding="utf-8")
    script = f"""
set -euo pipefail
ok() {{ echo "OK $*"; }}
warn() {{ echo "WARN $*"; }}
step() {{ echo "STEP $*"; }}
_node_manual_hint() {{ echo "HINT"; }}
_use_installed_node() {{ return 1; }}
_node_ok() {{ [ -f "$NVM_DIR/installed" ]; }}
node() {{ echo v26.0.0; }}
npm() {{ echo 11.0.0; }}
install_nvm_verified() {{ cp {shlex.quote(str(tmp_path / "nvm.sh.src"))} "$NVM_DIR/nvm.sh"; }}
NODE_MAJOR=22
SKIP_DKG=false
OS=linux
export NVM_DIR={shlex.quote(str(nvm_dir))}
ensure_node() {{
{_body(installer.read_text(encoding="utf-8"), "ensure_node")}
}}
ensure_node
echo "RESULT HAS_NODE=$HAS_NODE"
"""
    (tmp_path / "nvm.sh.src").write_text(FAKE_NVM, encoding="utf-8")
    return subprocess.run(["bash", "-c", script], cwd=clone, capture_output=True, text=True, encoding="utf-8",
                          timeout=60, check=False)


@pytest.mark.parametrize("installer", INSTALLERS, ids=["scripts", "plugin setup"])
@pytest.mark.parametrize("with_nvm_already", [False, True], ids=["nvm installed now", "nvm there from an earlier run"])
def test_from_a_clone_with_an_nvmrc_and_no_node_the_installer_installs_node_and_goes_on(installer, tmp_path, with_nvm_already):
    done = _ensure_node(installer, tmp_path, with_nvm_already=with_nvm_already)
    assert done.returncode == 0 and "RESULT HAS_NODE=true" in done.stdout, (done.returncode, done.stdout, done.stderr)


def test_both_installer_copies_stay_identical():
    first, second = (path.read_text(encoding="utf-8") for path in INSTALLERS)
    assert first == second
