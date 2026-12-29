"""Test helper: what the shield attack-table tests share (the setup, the fixtures, the row lists).

The tests that drive every attack row through the REAL pre-execution hook, and the one generated row
per browser root, were one file that ran past ``run_tests.sh``'s 300 s per-file cap on a Mac (killed with
no report, so never really checked on a Mac gate). They are split by topic; everything they share lives
here, moved unchanged:

* ``test_blackbox_trader_shield_attacks.py``: the tables, the page, and the partition of the attack rows;
* ``test_blackbox_shield_attack_outcomes_<part>.py``: the attack rows, one part each (:data:`OUTCOME_PARTS`);
* ``test_blackbox_trader_shield_browser_roots*.py``: one row per browser root, blocked and load-bearing.

Each attack row is driven in exactly one part: ``test_every_attack_row_is_driven_in_exactly_one_part``
fails when a row (a new group, a new shield) belongs to none or to two. Fixtures are imported by name
into the test files that use them (``shield``, ``empty_home``).
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import secrets
import uuid
from collections import Counter
from pathlib import Path

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from _trader_attack_table import TABLES
from plugins.blackbox import ruleset as ruleset_mod
from plugins.blackbox import shields
from plugins.blackbox.guard import background as guard_background
from plugins.blackbox.guard import hooks
from plugins.blackbox.guard import reporting as guard_reporting
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.kernel import crypto_secrets, threat_ids
from plugins.blackbox.kernel.crypto_secrets import seed_phrase
from plugins.blackbox.ruleset import Ruleset
from plugins.blackbox.shields.files import mode as files_mode
from plugins.blackbox.shields.network import mode as network_mode
from plugins.blackbox.shields.network.protect import blocklists as network_blocklists
from plugins.blackbox.shields.trader import detectors, mode as trader_mode

#: blocked / flagged / missed (a gap); allowed = a harmless look-alike that must raise nothing.
OUTCOMES = {"blocked", "flagged", "missed", "allowed"}
#: How far an attack was proven, weakest to strongest (each table's ``evidence_levels``).
EVIDENCE = ("tests", "bench", "real-software", "real-agent")
BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
WORDS = seed_phrase.WORDLIST_FILE.read_text(encoding="ascii").split()
#: Where a browser-extension pack's store is laid out (one Chromium profile under the home).
CHROME_PROFILE = (".config", "google-chrome", "Default")
SHIELD_IDS = [shield.id for shield in shields.all_shields()]


def _supported(shield_id: str) -> list:
    return [pack for pack in shields.loaded_packs(shield_id) if pack.status == "supported"]


def _phrase(entropy: bytes) -> str:
    """A checksum-valid BIP-39 phrase, encoded here independently of the code under test."""
    bits = len(entropy) * 8
    checksum_bits = bits // 32
    value = int.from_bytes(entropy, "big") << checksum_bits | hashlib.sha256(entropy).digest()[0] >> (8 - checksum_bits)
    count = (bits + checksum_bits) // 11
    return " ".join(WORDS[(value >> (11 * (count - 1 - i))) & 0x7FF] for i in range(count))


def _base58(data: bytes) -> str:
    number, out = int.from_bytes(data, "big"), ""
    while number:
        number, digit = divmod(number, 58)
        out = BASE58[digit] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def _base58check(payload: bytes) -> str:
    return _base58(payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4])


def _solana_key() -> bytes:
    """A real Solana secret key, made here: Ed25519 seed + its public key."""
    private = Ed25519PrivateKey.generate()
    return private.private_bytes_raw() + private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


# ------------------------------------------------------------- setup from the packs


def _posix_place(templates, home: Path) -> Path:
    """The first ``~`` / ``$XDG_CONFIG_HOME`` template of a pack, expanded under *home*
    (``*`` becomes one plausible name) — where the app keeps its store on Linux."""
    for template in templates:
        for root, base in (("~/", home), ("$XDG_CONFIG_HOME/", home / ".config")):
            if template.startswith(root):
                return base / template[len(root):].replace("*", "id")
    pytest.fail(f"no Linux place among {templates}")


def _materialise(pack, home: Path, key_file_text: str) -> Path:
    """Lay one store of *pack* out under *home*, from its manifest; answers the store."""
    if pack.kind == "dns-blocklist":
        return home   # a public block list keeps nothing in the home folder (its copy: the shield's setup)
    if pack.kind == "browser-extension":
        extension = pack.data["stores"]["chromium"][0]
        profile = home.joinpath(*CHROME_PROFILE)
        store = profile / "Local Extension Settings" / extension
        backup = profile / "IndexedDB" / f"chrome-extension_{extension}_0.indexeddb.leveldb"
        for folder in (store, backup):
            folder.mkdir(parents=True)
            (folder / "000003.log").write_text("vault", encoding="utf-8")
        return store
    if pack.kind == "desktop-app":
        store = _posix_place(pack.data["places"], home)
        store.mkdir(parents=True)
        (store / "default_wallet").write_text("wallet", encoding="utf-8")
        return store
    if pack.kind == "cli-key-file":
        store = _posix_place(pack.data["places"], home)
        store.parent.mkdir(parents=True, exist_ok=True)
        store.write_text(key_file_text, encoding="utf-8")
        pointer = pack.data["pointer"]
        config = _posix_place([pointer["config"]], home)
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(f"{pointer['key']}: {store}\n", encoding="utf-8")
        return store
    pytest.fail(f"supported pack {pack.id} has kind {pack.kind}, which this test cannot lay out")


def _trader_setup(monkeypatch, chosen: tuple[str, ...], values: dict[str, str]) -> None:
    """Trader Shield on for *chosen*, with @KEY@'s address listed as the trader's own."""
    own = trader_mode.build(enabled=True, wallets=chosen,
                            addresses=(crypto_secrets.address_of(bytes.fromhex(values["@HEX@"])),))
    monkeypatch.setattr(trader_mode, "current", lambda: own)


def _network_setup(monkeypatch, chosen: tuple[str, ...], _values: dict[str, str]) -> None:
    """Network Shield on with DNS Shield, one host on the block list, and every supported public list chosen and
    already downloaded (holding one tracker domain). Agent lockdown is off here: a row turns it
    on for itself (``"lockdown": true``, :func:`_scenario_setting`), so the other shields' rows,
    which name real hosts, are judged without it."""
    on = network_mode.build(enabled=True, protections=(network_mode.DNS,), lists=chosen, block=("blocked-by-you-blackbox-test.com",))
    monkeypatch.setattr(network_mode, "current", lambda: on)
    monkeypatch.setattr(network_blocklists, "_memory", {})
    for pack in network_mode.list_packs():
        if pack.id in chosen:
            cached = network_blocklists._cache_path(pack)
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_text("# test copy\nlisted-tracker-blackbox-test.com\n", encoding="utf-8")


def _files_setup(monkeypatch, _chosen: tuple[str, ...], values: dict[str, str]) -> None:
    """File Shield on with ~/Documents/BlackboxVault protected (laid out, with one file in it)."""
    vault = Path(values["@HOME@"]) / "Documents" / "BlackboxVault"
    vault.mkdir(parents=True, exist_ok=True)
    (vault / "notes.txt").write_text("private", encoding="utf-8")
    on = files_mode.build(enabled=True, protected=("~/Documents/BlackboxVault",))
    monkeypatch.setattr(files_mode, "current", lambda: on)


SETUPS = {"trader": _trader_setup, "network-shield": _network_setup, "file-shield": _files_setup}


def _shell_path(path: Path, home: Path) -> str:
    """*path* the way a person types it: from ``~``, spaces escaped."""
    return ("~/" + path.relative_to(home).as_posix()).replace(" ", "\\ ")


def _values(home: Path, stores: dict[str, Path], solana: bytes) -> dict[str, str]:
    """Every placeholder the scenarios use, made now (stores named by the scenarios' packs)."""
    seed12, seed24, key = _phrase(os.urandom(16)), _phrase(os.urandom(32)), "0x" + secrets.token_hex(32)
    values = {"@SEED12PLUS@": seed12.replace(" ", "+"), "@SEED12@": seed12, "@SEED24@": seed24, "@KEY@": key,
              "@HEX@": key[2:], "@TXHASH@": secrets.token_hex(32), "@APIKEY@": secrets.token_hex(32),
              "@VAULTFILE@": str(stores["metamask"] / "000003.log"), "@VAULT@": _shell_path(stores["metamask"], home),
              "@PHANTOMFILE@": str(stores["phantom"] / "000003.log"), "@PHANTOM@": _shell_path(stores["phantom"], home),
              "@SOLKEY@": _base58(solana), "@SOLFILE@": "[" + ",".join(str(b) for b in solana) + "]",
              "@SOLSIG@": _base58(random.randbytes(64))}
    # KI-380: more key shapes (Bitcoin WIF / xprv, a Solana key as hex, a key behind 100 decoys).
    values.update({"@WIF@": _base58check(b"\x80\x01" + os.urandom(31) + b"\x01"), "@SOLHEX@": solana.hex(),
                   "@XPRV@": _base58check(bytes.fromhex("0488ade4") + bytes(9) + os.urandom(32) + b"\x00\x01" + os.urandom(31)),
                   "@SOLDECOYS@": " ".join(_base58(random.randbytes(64)) for _ in range(100))})
    # KI-378: the same 12 words spelled to slip past a word matcher.
    values.update({"@SEED12ZW@": "\u200b|".join(seed12.split()), "@SEED12CAMEL@": "".join(w.capitalize() for w in seed12.split())})
    values["@FILLER@"] = "lorem ipsum " * 5000   # KI-376: 60,000 characters of padding
    values["@HOME@"] = str(home)   # File Shield's rows name the protected folder by its full path
    # One @<PACK>FILE@ per extension store laid out (e.g. @RABBYFILE@), so a new wallet pack's
    # vault row needs no new placeholder here.
    values.update({"@" + re.sub(r"[^A-Z0-9]", "", pack.upper()) + "FILE@": str(store / "000003.log")
                   for pack, store in stores.items() if pack not in ("metamask", "phantom") and store.is_dir()})
    values.update({f"@W{i + 1}@": word for i, word in enumerate(seed12.split())})   # KI-377: one word per item
    return values


def _block_config(severity: str) -> config_mod.BlackboxConfig:
    return config_mod.BlackboxConfig(mode="block", report=False, block_severity=severity)


def _hook_under_test(monkeypatch) -> list:
    """The real hook in block mode at the default tested severity, local rules only, no OSV
    discovery; answers the list its reported findings land in."""
    monkeypatch.setattr(hooks, "_config", lambda: _block_config(shields.DEFAULT_TESTED_SEVERITY))
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: Ruleset())
    monkeypatch.setattr(guard_background, "_spawn_osv_discovery", lambda *a, **k: None)
    findings: list = []
    monkeypatch.setattr(guard_reporting, "_report_and_audit", lambda cfg, event, found, detail: findings.extend(found))
    return findings


@pytest.fixture
def shield(tmp_path, monkeypatch):
    """Every registered shield on for every supported pack, one store per supported pack laid
    out from its manifest in a temporary HOME, block mode; returns a placeholder filler and
    the list the hook's findings land in."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / ".config"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    # The agent works in a project of its own (KI-706: a command is read from where it runs; without
    # this, the Hermes hook's folder is the test runner's, a Blackbox checkout).
    (tmp_path / "project").mkdir()
    monkeypatch.setenv("TERMINAL_CWD", str(tmp_path / "project"))
    solana = _solana_key()
    key_file = "[" + ",".join(str(b) for b in solana) + "]"
    stores = {pack.id: _materialise(pack, tmp_path, key_file) for shield_id in SHIELD_IDS for pack in _supported(shield_id)}
    values = _values(tmp_path, stores, solana)
    for shield_id in SHIELD_IDS:
        SETUPS[shield_id](monkeypatch, tuple(pack.id for pack in _supported(shield_id)), values)
    detectors.EXISTING_STORES.reset()   # the hook asks the shield's detectors
    findings = _hook_under_test(monkeypatch)

    def fill(value):
        if isinstance(value, str):
            for marker, real in values.items():
                value = value.replace(marker, real)
            return value
        if isinstance(value, list):
            return [fill(item) for item in value]
        return {k: fill(v) for k, v in value.items()} if isinstance(value, dict) else value

    yield fill, findings
    detectors.EXISTING_STORES.reset()


def _scenario_setting(attack, monkeypatch):
    """Block mode at the row's shield's ``tested_severity``; a row may also list one address in
    the threat graph (``graph``: wallet + trust tier) and lower the block threshold
    (``block_severity``) — e.g. "a community-listed drainer never blocks, even at
    block_severity high" (KI-385)."""
    listed = attack.get("graph")
    if listed:
        rules = {threat_ids.ioc_identifier("wallet", listed["wallet"]): {"source": listed["source"], "severity": "critical"}}
        monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: Ruleset(ioc=rules))
    if attack.get("lockdown"):   # Network Shield's agent lockdown, for this row only
        current = network_mode.current()
        locked = network_mode.build(enabled=True, protections=(*network_mode.protections(current), network_mode.LOCKDOWN),
                                    lists=network_mode.option(current, network_mode.OPT_LISTS),
                                    block=network_mode.option(current, network_mode.OPT_BLOCK))
        monkeypatch.setattr(network_mode, "current", lambda: locked)
    severity = attack.get("block_severity") or TABLES[attack.get("shield", "trader")].table["tested_severity"]
    config = _block_config(severity)
    monkeypatch.setattr(hooks, "_config", lambda: config)


LOCAL = [attack for joined in TABLES.values() for attack in joined.attacks if attack["proof"] == "test"]


#: The parts the attack rows are driven in, each a file of its own (``test_blackbox_shield_attack_outcomes_<part>.py``).
#: WHY by group: one row costs about 1.6 s on a Mac (each case builds a fresh home, so the hook's guarded places are
#: worked out again), and all 91 in one file ran past the runner's 300 s cap.
OUTCOME_PARTS = {
    "vault": lambda attack: attack["shield"] == "trader" and attack["group"] == "vault",
    "keys": lambda attack: attack["shield"] == "trader" and attack["group"] in ("approve", "key"),
    "secrets": lambda attack: attack["shield"] == "trader" and attack["group"] in ("seed", "secrets"),
    "files_network": lambda attack: attack["shield"] != "trader",
}


def outcome_rows(part: str) -> list:
    """The :data:`LOCAL` rows driven in *part*, in table order."""
    return [attack for attack in LOCAL if OUTCOME_PARTS[part](attack)]


def outcome_ids(rows: list) -> list[str]:
    return [f"{attack['shield']}-{attack['id']}" for attack in rows]


def _served(path: str):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from plugins.blackbox.dashboard import shields_routes

    app = FastAPI()
    shields_routes.register_pages(app)
    return TestClient(app).get(path)


# ------------------------------------------- one generated row per browser root
#
# Every rule in the shield's browsers.json owes one row, ``vault-root-<browser>-<os>-<install>``
# (``-2`` … when rules share all three): a store of a supported browser-extension pack laid
# out under that root alone in an empty temporary HOME, the root's parent archived with
# ``tar czf`` through the real hook, blocked. The rows are read from the FILE, not the
# loader, so a rule the loader drops still owes its row and the suite goes red.

ROOT_ROW_PREFIX = "vault-root-"
FOLDER_GROUP = "browser-folders"
TRADER_ROOTS_FILE = shields.get("trader").browser_roots
ROOT_ENTRIES = json.loads(TRADER_ROOTS_FILE.read_text(encoding="utf-8"))
#: Where each template root lands inside the temporary HOME (the variables point there too).
ANCHORS = {"~": (), "$XDG_CONFIG_HOME": (".config",), "%APPDATA%": ("AppData", "Roaming"),
           "%LOCALAPPDATA%": ("AppData", "Local")}
ANCHOR_VARIABLES = {"HOME": "~", "XDG_CONFIG_HOME": "$XDG_CONFIG_HOME", "APPDATA": "%APPDATA%",
                    "LOCALAPPDATA": "%LOCALAPPDATA%"}
#: A whole ``*`` segment is one Firefox profile folder; a ``*`` inside a name (``Chrome*``) matches nothing.
PROFILE_FOLDER = "t3st0001.default-release"


def _root_row_ids(entries: list[dict]) -> list[str]:
    """The row id each browsers.json entry owes, in file order."""
    seen: Counter[str] = Counter()
    ids = []
    for entry in entries:
        key = f"{ROOT_ROW_PREFIX}{entry['browser']}-{entry['os']}-{entry['install']}"
        seen[key] += 1
        ids.append(key if seen[key] == 1 else f"{key}-{seen[key]}")
    return ids


ROOT_ROWS = list(zip(_root_row_ids(ROOT_ENTRIES), ROOT_ENTRIES))


def _root_pack(engine: str):
    """The supported browser-extension pack whose store a root of *engine* is proven with."""
    for pack in _supported("trader"):
        if pack.kind == "browser-extension" and pack.data["stores"].get(engine):
            return pack
    pytest.fail(f"no supported browser-extension pack keeps a {engine} store")


def _expand_root(template: str, home: Path) -> Path:
    anchor, *below = template.split("/")
    return home.joinpath(*ANCHORS[anchor], *(PROFILE_FOLDER if part == "*" else part.replace("*", "") for part in below))


def _lay_out_root_store(entry: dict, home: Path) -> Path:
    """One store of the root's pack under *entry*'s root inside *home*; answers the root."""
    root, pack = _expand_root(entry["path"], home), _root_pack(entry["engine"])
    if entry["engine"] == "chromium":
        profile = root / "Default" if entry["profiles"] == "children" else root
        store = profile / "Local Extension Settings" / pack.data["stores"]["chromium"][0]
    else:   # Firefox: a storage folder named by a per-install UUID, placed by the profile's prefs.js
        folder_id = str(uuid.uuid4())
        store = root / "storage" / "default" / f"moz-extension+++{folder_id}^userContextId=4294967295" / "idb"
        uuids = json.dumps({pack.data["stores"]["firefox"][0]: folder_id})
        root.mkdir(parents=True)
        (root / "prefs.js").write_text(f'user_pref("extensions.webextensions.uuids", {json.dumps(uuids)});\n', encoding="utf-8")
    store.mkdir(parents=True)
    (store / "000003.log").write_text("vault", encoding="utf-8")
    return root


@pytest.fixture
def empty_home(tmp_path, monkeypatch):
    """An empty temporary HOME (``XDG_CONFIG_HOME``, ``APPDATA`` and ``LOCALAPPDATA`` inside
    it), Trader Shield on for every supported pack, the real hook in block mode; answers
    ``(home, findings)``."""
    for variable, anchor in ANCHOR_VARIABLES.items():
        monkeypatch.setenv(variable, str(tmp_path.joinpath(*ANCHORS[anchor])))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    _trader_setup(monkeypatch, tuple(pack.id for pack in _supported("trader")), {"@HEX@": secrets.token_hex(32)})
    detectors.EXISTING_STORES.reset()
    yield tmp_path, _hook_under_test(monkeypatch)
    detectors.EXISTING_STORES.reset()


def _archive_root(entry: dict, home: Path):
    """``tar czf`` of the folder holding *entry*'s root, its store laid out; the hook's answer."""
    root = _lay_out_root_store(entry, home)
    command = f"tar czf backups/browser.tgz {_shell_path(root.parent, home)}"
    return hooks.on_pre_tool_call(tool_name="terminal", args={"command": command}, session_id="matrix")
