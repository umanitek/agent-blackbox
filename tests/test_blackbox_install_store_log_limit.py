"""The installers name a size at which the DKG node clears its Oxigraph store's write-ahead log (BB-490).

DKG 10.1.2 reopens the store for its log's size only when ``store.options.walRestartThresholdBytes`` names one; without
it the log grows until the node restarts, and can fill the disk. Each installer's OWN config writer runs here, on a
temporary node folder: the one in ``blackbox-install.sh`` and the one in ``blackbox-install.ps1``. No node is started.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KEY, LIMIT = "walRestartThresholdBytes", 2_147_483_648
#: Each installer, and the lines its config writer stands between.
WRITERS = {"blackbox-install.sh": ("\nensure_blackbox_dkg_config() {", "<<'PYEOF'\n", "\nPYEOF\n"),
           "blackbox-install.ps1": ("\nfunction Ensure-BlackboxDkgConfig", "@'\n", "\n'@")}


def _writer(installer: str) -> str:
    function, opens, closes = WRITERS[installer]
    text = (ROOT / "scripts" / installer).read_text(encoding="utf-8")
    start = text.index(opens, text.index(function)) + len(opens)
    return text[start:text.index(closes, start)]


@pytest.fixture(params=sorted(WRITERS))
def write(request, tmp_path):
    """``write(store, backend)``: the node's ``store`` settings after this installer wrote its config, and what it said."""
    script = tmp_path / "writer.py"
    script.write_text(_writer(request.param), encoding="utf-8")
    home = tmp_path / "dkg"
    home.mkdir()

    def run(store: object = None, backend: str = "oxigraph-server") -> tuple[dict, str]:
        if store is not None:
            (home / "config.json").write_text(json.dumps({"store": store}), encoding="utf-8")
        url = "http://127.0.0.1:10080/bigdata/namespace/n/sparql" if backend == "blazegraph" else "-"
        done = subprocess.run([sys.executable, "-I", str(script), str(home), "9320", backend, url, "true", "g", "g", "10080", "4", "8"],
                              capture_output=True, text=True, timeout=60, check=False)
        assert done.returncode == 0, done.stdout + done.stderr
        return json.loads((home / "config.json").read_text(encoding="utf-8"))["store"], done.stdout.split()[-1]
    return run


def test_a_new_node_gets_the_limit(write):
    assert write() == ({"backend": "oxigraph-server", "options": {"port": 10080, KEY: LIMIT}}, "changed")


def test_an_existing_node_gets_it_once_and_every_other_option_stays(write):
    options = {"port": 7890, "readyTimeoutMs": 120000, "memoryMaxMiB": 3072, "own": {"a": [1]}}
    store, said = write({"backend": "oxigraph-server", "options": options})
    assert store["options"] == {**options, KEY: LIMIT} and said == "changed", "changed: the node is restarted to read it"
    assert write() == (store, "unchanged")


@pytest.mark.parametrize("own", [1, 8 * 1024**3, 0, None, "off"])
def test_a_value_the_person_set_stays(write, own):
    """0, null and a text leave DKG's reopen off: that is a choice too."""
    options = {"port": 7890, KEY: own}
    assert write({"backend": "oxigraph-server", "options": options})[0]["options"] == options


def test_a_blazegraph_store_gets_no_oxigraph_option(write):
    assert KEY not in write(backend="blazegraph")[0]["options"]


@pytest.mark.parametrize("installer", sorted(WRITERS))
def test_both_copies_of_each_installer_are_the_same(installer):
    assert (ROOT / "scripts" / installer).read_bytes() == (ROOT / "plugins" / "blackbox" / "setup" / installer).read_bytes()
