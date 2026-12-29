"""The client is imported as ``blackbox`` (DEC-281: ``import blackbox; bb = blackbox.connect()``), and that top-level
name never shadows or breaks the Blackbox plugin, which loads as ``plugins.blackbox`` (the repository) and as
``hermes_plugins.blackbox`` (Hermes' loader and ``load_blackbox``).

Contracts:
- with the client importable, ``import blackbox`` is the client (its ``connect``), and the plugin's two copies
  are other modules that still load and work (their ``register`` and the engine's contract);
- the order does not matter: plugin first, then client, in a fresh process, gives the same three modules;
- nothing inside the plugin imports a top-level ``blackbox``: the plugin's ``__init__`` loads with the client
  importable and leaves ``sys.modules["blackbox"]`` to it.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from _blackbox_loader import load_blackbox

REPO = Path(__file__).resolve().parents[2]
CLIENT = REPO / "plugins" / "blackbox" / "sdk" / "python"
if str(CLIENT) not in sys.path:
    sys.path.insert(0, str(CLIENT))

import blackbox

import plugins.blackbox as repository_copy


def test_import_blackbox_is_the_client_and_the_plugin_copies_are_apart():
    hermes_copy = load_blackbox()
    assert Path(blackbox.__file__).parent == CLIENT / "blackbox" and callable(blackbox.connect)
    assert len({id(blackbox), id(repository_copy), id(hermes_copy)}) == 3
    assert callable(repository_copy.register) and callable(hermes_copy.register)
    from plugins.blackbox.engine import contract
    assert contract.ROUTES and sys.modules["blackbox"] is blackbox


def test_the_plugin_first_then_the_client_in_a_fresh_process():
    script = (
        f"import sys; sys.path[:0] = [{str(REPO)!r}, {str(CLIENT)!r}]\n"
        "import plugins.blackbox as plugin\n"
        "from plugins.blackbox.engine import contract\n"
        "import blackbox\n"
        "assert blackbox is not plugin and callable(blackbox.connect) and callable(plugin.register)\n"
        f"assert sys.modules['blackbox'].__file__.startswith({str(CLIENT)!r})\n"
        "print('ok', len(contract.ROUTES))\n"
    )
    result = subprocess.run([sys.executable, "-c", script], cwd=REPO, capture_output=True, text=True, timeout=120,
                            check=False)
    assert result.returncode == 0 and result.stdout.startswith("ok"), result.stdout + result.stderr
