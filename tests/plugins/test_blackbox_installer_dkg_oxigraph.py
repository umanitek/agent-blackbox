"""The DKG node's Oxigraph store starts on a glibc Linux that has musl's loader (BB-LINUX-052).

Live round 3 (2026-12-10): on an Ubuntu 24.04 droplet with ``musl-tools`` installed (any Rust
developer's machine has it), the engine install rolled back. The DKG node (10.1.2) decides "musl"
from ``/lib/ld-musl-<arch>.so.1`` alone, refuses its own pinned glibc Oxigraph ("No
glibc-compatible prebuilt Oxigraph 0.5.8 for this musl host") and wants an ``oxigraph`` on PATH.

Contracts, each red on the base 01b09908ea (the functions and the folder did not exist):

* a glibc Linux with a musl loader is recognised as one the node mistakes for musl; a plain glibc
  Linux and a real musl Linux are not;
* there, the installer puts the node's OWN pinned Oxigraph (fetched and checked by the DKG
  package's own resolver, handed its own asset) as ``oxigraph`` in the node's PATH folder; on any
  other Linux the folder is removed;
* every start of the node puts that folder on its PATH: the installer's own start, and a restart
  Blackbox makes itself (``sync/managed_node.py``), which names the same folder.

The installer's functions run in a throwaway bash with stand-ins for ``uname``, ``getconf`` and
``ldd``; the DKG package is a stand-in module with the real one's two exports.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox.kernel.config import BlackboxConfig
from plugins.blackbox.sync import managed_node
from tests.plugins._blackbox_installer_shell import functions_with_callees

INSTALL_SH = Path(__file__).resolve().parents[2] / "scripts" / "blackbox-install.sh"
TEXT = INSTALL_SH.read_text(encoding="utf-8")
PROVIDED = ("step", "ok", "warn", "err", "heading", "BLACKBOX_DKG_OXIGRAPH_PATH_DIR", "BLACKBOX_DKG_CLI_DIR")

#: The stand-in DKG module: resolveOxigraphBinary "downloads" a runnable oxigraph into cacheDir
#: only when handed an asset (as the real one skips its musl guess only then).
FAKE_MODULE = """
export function resolveOxigraphAsset() { return { asset: 'oxigraph_v0.5.8_aarch64_linux_gnu', fileName: 'oxigraph-v0.5.8' }; }
export async function resolveOxigraphBinary(opts) {
  const fs = await import('node:fs');
  if (!opts.asset) throw new Error('No glibc-compatible prebuilt Oxigraph 0.5.8 for this musl host.');
  const target = opts.cacheDir + '/' + opts.asset.fileName;
  fs.writeFileSync(target, '#!/bin/sh\\necho "oxigraph 0.5.8"\\n', { mode: 0o755 });
  return { path: target, source: 'bundled', version: '0.5.8' };
}
"""


def _lib(tmp_path: Path, *loaders: str) -> Path:
    lib = tmp_path / "lib"
    lib.mkdir(exist_ok=True)
    for loader in loaders:
        (lib / loader).write_text("", encoding="utf-8")
    return lib


def _run(tmp_path: Path, names: list[str], call: str, *, glibc: bool = True,
         system: str = "Linux") -> subprocess.CompletedProcess[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    tools = {
        "uname": f"echo {system}",
        "getconf": 'echo "glibc 2.39"' if glibc else "exit 1",
        "ldd": "echo 'ldd (Ubuntu GLIBC 2.39-0ubuntu8.6) 2.39'" if glibc else "echo 'musl libc (aarch64)' >&2; exit 1",
    }
    for name, body in tools.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    node = shutil.which("node")
    path = f"{bin_dir}:{Path(node).parent if node else ''}:/usr/bin:/bin"
    script = f"""
set -euo pipefail
PATH={shlex.quote(path)}
step() {{ echo "step: $*"; }}
ok() {{ echo "ok: $*"; }}
warn() {{ echo "warn: $*"; }}
err() {{ echo "err: $*"; }}
heading() {{ :; }}
BLACKBOX_DKG_OXIGRAPH_PATH_DIR={shlex.quote(str(tmp_path / ".dkg" / "oxigraph-on-path"))}
BLACKBOX_DKG_CLI_DIR={shlex.quote(str(tmp_path / "dkg"))}
{functions_with_callees(TEXT, names, provided=PROVIDED)}
{call}
"""
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, check=False)


def _fake_dkg_package(tmp_path: Path) -> None:
    module = tmp_path / "dkg" / "node_modules" / "@origintrail-official" / "dkg" / "dist" / "daemon" / "oxigraph-binary.js"
    module.parent.mkdir(parents=True)
    module.write_text(FAKE_MODULE, encoding="utf-8")


@pytest.mark.parametrize("loaders, glibc, mistaken", [
    (("ld-linux-aarch64.so.1", "ld-musl-aarch64.so.1"), True, True),    # Ubuntu arm64 + musl-tools
    (("ld-linux-x86-64.so.2", "ld-musl-x86_64.so.1"), True, True),      # Ubuntu x86_64 + musl-tools
    (("ld-linux-aarch64.so.1",), True, False),                           # plain Ubuntu
    (("ld-musl-aarch64.so.1",), False, False),                           # Alpine: really musl
])
def test_a_glibc_linux_with_musls_loader_is_the_one_the_node_mistakes_for_musl(tmp_path, loaders, glibc, mistaken):
    lib = _lib(tmp_path, *loaders)
    done = _run(tmp_path, ["dkg_mistakes_this_linux_for_musl"],
                f"dkg_mistakes_this_linux_for_musl {shlex.quote(str(lib))} && echo MISTAKEN || echo FINE", glibc=glibc)
    assert done.returncode == 0, done.stderr
    assert done.stdout.strip() == ("MISTAKEN" if mistaken else "FINE")


def test_there_the_nodes_own_pinned_oxigraph_is_put_on_its_path_and_runs(tmp_path):
    if shutil.which("node") is None:
        pytest.skip("needs node (the installer runs the DKG package's own resolver with it)")
    _fake_dkg_package(tmp_path)
    lib = _lib(tmp_path, "ld-linux-aarch64.so.1", "ld-musl-aarch64.so.1")
    done = _run(tmp_path, ["provide_dkg_oxigraph_on_path"], f"provide_dkg_oxigraph_on_path {shlex.quote(str(lib))}")
    assert done.returncode == 0, done.stdout + done.stderr
    oxigraph = tmp_path / ".dkg" / "oxigraph-on-path" / "oxigraph"
    assert os.access(oxigraph, os.X_OK), done.stdout
    ran = subprocess.run([str(oxigraph), "--version"], capture_output=True, text=True, check=True)
    assert ran.stdout.strip() == "oxigraph 0.5.8"


@pytest.mark.parametrize("loaders, system", [(("ld-linux-aarch64.so.1",), "Linux"),
                                             (("ld-linux-aarch64.so.1", "ld-musl-aarch64.so.1"), "Darwin")])
def test_elsewhere_the_folder_is_removed_and_nothing_is_fetched(tmp_path, loaders, system):
    stale = tmp_path / ".dkg" / "oxigraph-on-path"
    stale.mkdir(parents=True)
    (stale / "oxigraph").write_text("", encoding="utf-8")
    lib = _lib(tmp_path, *loaders)
    done = _run(tmp_path, ["provide_dkg_oxigraph_on_path"], f"provide_dkg_oxigraph_on_path {shlex.quote(str(lib))}",
                system=system)
    assert done.returncode == 0, done.stderr
    assert not stale.exists()


def test_an_oxigraph_that_cannot_be_fetched_is_said_and_returns_failure(tmp_path):
    if shutil.which("node") is None:
        pytest.skip("needs node (the installer runs the DKG package's own resolver with it)")
    lib = _lib(tmp_path, "ld-linux-aarch64.so.1", "ld-musl-aarch64.so.1")   # no DKG package at all
    done = _run(tmp_path, ["provide_dkg_oxigraph_on_path"], f"provide_dkg_oxigraph_on_path {shlex.quote(str(lib))} || echo FAILED")
    assert done.stdout.strip().endswith("FAILED"), done.stdout
    assert "warn: Could not fetch the DKG node's pinned Oxigraph" in done.stdout


def test_the_installers_own_node_start_has_the_folder_on_its_path(tmp_path):
    dkg = tmp_path / "dkg-cli"
    dkg.write_text('#!/bin/sh\necho "PATH=$PATH"\n', encoding="utf-8")
    dkg.chmod(0o755)
    node_dir = tmp_path / "node-bin"
    node_dir.mkdir()
    (node_dir / "node").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (node_dir / "node").chmod(0o755)
    settings = " ".join(f"{name}=x" for name in (
        "BLACKBOX_DKG_HOME", "BLACKBOX_DKG_ACCEPT_STORE_RESET", "BLACKBOX_DKG_STORE_RESET_MARKER",
        "BLACKBOX_DKG_STORE_QUEUE_LIMIT", "BLACKBOX_DKG_LIST_CONTEXT_GRAPHS_PROJECTION",
        "BLACKBOX_DKG_DURABLE_SYNC_ENABLED", "BLACKBOX_DKG_SYNC_GLOBAL_MAX_INFLIGHT",
        "BLACKBOX_DKG_SYNC_GLOBAL_QUEUE_LIMIT", "BLACKBOX_DKG_CATCHUP_MAX_CONCURRENT_PEERS",
        "BLACKBOX_DKG_STORE_QUEUE_WAIT_TIMEOUT_MS", "BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED",
        "BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED", "BLACKBOX_DKG_NODE_OPTIONS"))
    done = _run(tmp_path, ["blackbox_dkg"],
                f"PATH={shlex.quote(str(node_dir))}:$PATH; {settings} BLACKBOX_DKG_BIN={shlex.quote(str(dkg))}; blackbox_dkg start")
    assert done.returncode == 0, done.stderr
    path = next(line for line in done.stdout.splitlines() if line.startswith("PATH="))[len("PATH="):]
    assert str(tmp_path / ".dkg" / "oxigraph-on-path") in path.split(":")


def test_a_restart_blackbox_makes_has_the_same_folder_on_its_path(tmp_path, monkeypatch):
    monkeypatch.setattr(managed_node, "_managed_dkg_node_executable", lambda cfg: None)
    dkg_home = tmp_path / ".dkg"
    folder = dkg_home / managed_node.OXIGRAPH_PATH_FOLDER
    folder.mkdir(parents=True)
    env = managed_node._dkg_sync_environment(BlackboxConfig(dkg_home=str(dkg_home), dkg_bin=str(tmp_path / "dkg")))
    assert str(folder) in env["PATH"].split(os.pathsep)
    # …and it is the folder the installer fills (one name, two readers): the installer's own
    # top-level assignment, evaluated with this DKG home
    line = next(text for text in TEXT.splitlines() if text.startswith("BLACKBOX_DKG_OXIGRAPH_PATH_DIR="))
    said = subprocess.run(["bash", "-c", f'BLACKBOX_DKG_HOME={shlex.quote(str(dkg_home))}; {line}; echo "$BLACKBOX_DKG_OXIGRAPH_PATH_DIR"'],
                          capture_output=True, text=True, check=True)
    assert Path(said.stdout.strip()) == folder
