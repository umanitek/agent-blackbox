"""Without git the network pre-flight says "install git", not "check the internet" (FIX-0573).

On a machine with no git (a fresh Ubuntu install has none), `git ls-remote` failed for want of git and
the pre-flight reported "Cannot reach branch … Check the internet connection", sending the person
the wrong way. The installer's real functions run in bash with a PATH that holds no git.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

from tests.plugins._blackbox_installer_shell import functions_with_callees

INSTALL_SH = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "setup" / "blackbox-install.sh"


def test_without_git_the_preflight_says_install_git(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("awk", "dirname", "pwd", "cat"):
        found = shutil.which(tool, path="/usr/bin:/bin")
        if found:
            (bin_dir / tool).symlink_to(found)
    functions = functions_with_callees(INSTALL_SH.read_text(encoding="utf-8"), ["preflight_network"],
                                       provided={"err", "ok", "step", "install_uses_local_checkout"})
    script = (f"err() {{ echo \"ERR $1\"; }}\nok() {{ echo \"OK $1\"; }}\nstep() {{ echo \"STEP $1\"; }}\n"
              "install_uses_local_checkout() { return 1; }\n"
              f"OS=linux\nBLACKBOX_SETUP_ONLY=false\nSKIP_DKG=true\nREPO_URL=https://example.invalid/r.git\nREPO_BRANCH=main\n"
              f"{functions}\npreflight_network\n")
    done = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": str(bin_dir)})
    assert done.returncode == 1
    assert "ERR git not found." in done.stdout and "apt install git" in done.stdout
    assert "Cannot reach branch" not in done.stdout
