"""``blackbox setup`` — the full Blackbox install after a Hermes plugin-catalog install.

`hermes plugins install blackbox` copies the plugin only. This command finishes the
job with the same installer `curl https://blackbox.umanitek.ai | bash` runs: an identical
copy of ``scripts/blackbox-install.sh`` (and the Windows ``.ps1``) ships in this
folder, with the two helper scripts it calls, and runs in its setup-only mode —
everything after Hermes, in the Hermes this command runs in: the DKG node and its
login service, the verified and community graphs, attaching every local agent, the
first sync, the dashboard. ``tests/plugins/test_blackbox_setup.py`` keeps the
copies byte-identical to ``scripts/`` (copy them over after changing the originals).

What it downloads is pinned (Hermes plugin catalog rule 17): the DKG node is
:data:`DKG_PACKAGE`, checked against :data:`DKG_INTEGRITY` before npm installs it;
the store image is pinned by digest inside that DKG release.

Usage::

    hermes blackbox setup                  # or: blackbox setup
    hermes blackbox setup --store oxigraph  # no Docker
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from ..kernel import constants, engine_link
from . import installed_node
from .installed_node import InstalledNode

#: The DKG node release a plugin-catalog setup installs, and the npm integrity hash it must have.
DKG_PACKAGE = "@origintrail-official/dkg@10.1.2"
DKG_INTEGRITY = "sha512-CC+d2hs7B7f3/arQryX1MMnCo5JGL2+22dxSkE2cWKW3EAMaxkVKZLG/DW/+VsBT8QMz6GGBX75OF8DvugFC5A=="

HERE = Path(__file__).resolve().parent
PLUGIN_DIR = HERE.parent
STORES = ("auto", "blazegraph", "oxigraph")

__all__ = ["DKG_INTEGRITY", "DKG_PACKAGE", "add_setup_parser", "cmd_setup", "inherited_fds", "setup_environment"]


def _hermes_bin() -> str:
    """The `hermes` of the environment this command runs in, else the one on PATH."""
    beside = Path(sys.executable).with_name("hermes.exe" if os.name == "nt" else "hermes")
    # Through the stable link either way (FIX-0577): an engine that keeps `hermes` in its own `bin`
    # is found on PATH by the path of the copy an update replaces.
    return engine_link.stable(str(beside) if beside.is_file() else (shutil.which("hermes") or ""))


def _environment_folder() -> str:
    """The Python environment the installer works with: the one whose own Python reads Hermes's settings.

    WHY not ``sys.prefix`` alone (BB-452): Hermes's launcher runs a Python shared by every environment and adds the
    chosen one's library folder by hand. The shared one has no YAML library, so setup could neither read nor save the
    settings, and the launchers it wrote could not put a lost entry back. Without a proven one: ``sys.prefix``, as before.
    """
    from ..agent_hooks import judge_python   # late: setup alone needs it
    best = next(iter(judge_python.judgement_pythons()), sys.executable)
    folder = Path(best).parent.parent
    return str(folder) if best != sys.executable and (folder / "bin" / "python").is_file() else sys.prefix


def _revision() -> str:
    """The commit this plugin was installed from (the catalog's pin), else its version."""
    try:
        sidecar = json.loads((PLUGIN_DIR / ".hermes-catalog.json").read_text(encoding="utf-8-sig"))
        if sidecar.get("sha"):
            return str(sidecar["sha"])
    except (OSError, ValueError):
        pass
    return f"plugin-{constants.__version__}"


#: Blackbox's bytecode cache folder, inside its home (the installer's ``blackbox_pycache``).
PYCACHE_FOLDER = "pycache"


def setup_environment(base: dict[str, str] | None = None, *, protect_new_agents: bool | None = None,
                      node: InstalledNode | None = None) -> dict[str, str]:
    """The environment the installer runs with: setup-only mode in this Hermes, pinned DKG.

    *base* defaults to this process's environment; the keys set here always win.
    *protect_new_agents* (``--protect-new-agents`` / ``--no-…``, Hermes Desktop's switch) answers the
    installer's one question as ``BLACKBOX_AUTO_ATTACH`` — setup has no terminal to ask on.
    *node* (:func:`.installed_node.find`): the node to keep, on its port unless *base* names one in
    ``BLACKBOX_DKG_PORT``; None: the installer makes one in :func:`.installed_node.default_root`.
    """
    env = dict(os.environ if base is None else base)
    env.update({
        "BLACKBOX_SETUP_ONLY": "true",
        "HERMES_BIN": _hermes_bin(),
        "VENV_DIR": engine_link.stable(_environment_folder()),   # paths the installer writes go through the stable link
        "HERMES_HOME": str(constants.hermes_home()),
        "BLACKBOX_INSTALL_DIR": str(node.root if node else installed_node.default_root()),
        "BLACKBOX_HELPER_DIR": engine_link.stable(str(HERE)),
        "BLACKBOX_PLUGIN_DIR": engine_link.stable(str(PLUGIN_DIR)),
        "BLACKBOX_REVISION": _revision(),
        "BLACKBOX_DKG_PACKAGE": DKG_PACKAGE,
        "BLACKBOX_DKG_INTEGRITY": DKG_INTEGRITY,
        # Blackbox's processes keep their bytecode in Blackbox's home (uninstall deletes it), not in
        # Hermes's shared ~/.cache/hermes-pycache (FIX-0592); the installer's services use the same.
        "PYTHONPYCACHEPREFIX": str(constants.blackbox_home() / PYCACHE_FOLDER),
    })
    if node and node.port:
        env.setdefault("BLACKBOX_DKG_PORT", str(node.port))
    if protect_new_agents is not None:
        env["BLACKBOX_AUTO_ATTACH"] = "1" if protect_new_agents else "0"
    return env


def _installer_command(store: str) -> list[str]:
    if os.name == "nt":
        return ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                str(HERE / "blackbox-install.ps1"), "-StoreBackend", store]
    return ["bash", str(HERE / "blackbox-install.sh"), "--store", store]


def inherited_fds(environ: dict[str, str]) -> tuple[int, ...]:
    """The pipe the dashboard's Set up handed this run (its click's secret for the root step, ``kernel.root_ticket``),
    to pass on to the installer and so to its root step; () when none was handed or it is not an open descriptor."""
    from ..kernel import root_ticket
    named = environ.get(root_ticket.SECRET_FD_VARIABLE, "")
    if not named.isdigit():
        return ()
    try:
        os.fstat(int(named))
    except OSError:
        return ()
    return (int(named),)


@contextmanager
def _ctrl_c_is_the_installers() -> Iterator[None]:
    """While the installer runs, Ctrl+C is its to answer: the terminal sends it to both, the installer puts the machine back and
    ends, and setup waits for that. WHY (BB-INSTALL-012): Python kills the program it waits for 0.25 s after Ctrl+C, in the middle
    of that rollback. A handler that does nothing, not "ignore": the installer would inherit that and never hear Ctrl+C."""
    try:
        before = signal.signal(signal.SIGINT, lambda _number, _frame: None)
    except ValueError:   # not the main thread: Ctrl+C is not raised here
        yield
        return
    try:
        yield
    finally:
        signal.signal(signal.SIGINT, before)


def cmd_setup(args: argparse.Namespace) -> int:
    """Run the installer in setup-only mode; its exit code is this command's."""
    from .agent_home import BEFORE_ENV, agent_home, person_entries
    before = person_entries(agent_home())   # before setup writes anything there (FIX-PENDING-8460a7)
    try:
        node = installed_node.find()   # before any change too: a second node is never the answer to "not sure"
    except installed_node.NodeUnclear as exc:
        print(f"error: {exc}")
        return 1
    engine_link.remember()   # a caller's stable engine link, for every process after this one
    if not _hermes_bin():
        print("error: cannot find the hermes command this plugin runs in.")
        return 1
    from . import sync_profile
    try:
        sync_profile.configure(args)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}")
        return 1
    store = getattr(args, "store", None) or "auto"
    print(f"Blackbox setup: the DKG node ({DKG_PACKAGE}), the verified graph and its community reports, every local agent, "
          "the dashboard. This takes a few minutes.")
    if node:
        print(f"Found Blackbox's DKG node at {node.home}{f' (port {node.port})' if node.port else ''}: setup keeps it.")
    else:
        print(f"Blackbox has no DKG node on this machine yet: setup makes one at {installed_node.default_root() / installed_node.NODE_FOLDER}.")
    # The installer asks its questions on the terminal itself (/dev/tty), never on stdin.
    protect = getattr(args, "setup_protect_new_agents", None)
    env = {**setup_environment(protect_new_agents=protect, node=node), BEFORE_ENV: "\n".join(before)}
    with _ctrl_c_is_the_installers():
        completed = subprocess.run(   # health: allow HX006 -- the installer IS the setup: it ends by itself (rollback on failure, no sync wait)
            _installer_command(store), env=env, stdin=subprocess.DEVNULL, check=False, pass_fds=inherited_fds(env))
    return completed.returncode


def add_setup_parser(sub: argparse._SubParsersAction) -> None:
    """Register ``blackbox setup`` (and its reverse, ``blackbox uninstall``) on the `blackbox`
    command's sub-parsers."""
    from .notifier import add_notifications_parser
    from .uninstall import add_uninstall_parser
    add_uninstall_parser(sub)
    add_notifications_parser(sub)
    parser = sub.add_parser("setup", help="Finish a plugin-catalog install: DKG node, threat graphs, agents, dashboard")
    parser.add_argument("--store", choices=STORES, default=None,
                        help="the node's store: auto (default), blazegraph (Docker) or oxigraph (no Docker)")
    parser.add_argument("--snapshot-graph-id", help="Registered numeric graph ID for core-cache sync (requires trusted cores)")
    parser.add_argument("--trusted-core-peer", action="append", help="Explicit trusted core peer; repeat for up to four cores")
    parser.add_argument("--dkg-core-chain-cache", action="store_true",
                        help="Lower RPC usage by using the DKG Core chain cache (official chains in the selected mainnet or testnet)")
    new_agents = parser.add_mutually_exclusive_group()
    new_agents.add_argument("--protect-new-agents", dest="setup_protect_new_agents", action="store_const", const=True,
                            default=None, help="Protect every Hermes profile and OpenClaw workspace, now and every one added later")
    new_agents.add_argument("--no-protect-new-agents", dest="setup_protect_new_agents", action="store_const", const=False,
                            help="Protect only this Hermes home (switch on later: Settings → Agents)")
    parser.add_argument("--registered-cores", action="store_true",
                        help="Legacy Base-only registered-core policy; use --dkg-core-chain-cache for all official chains")
    parser.set_defaults(func=cmd_setup)
