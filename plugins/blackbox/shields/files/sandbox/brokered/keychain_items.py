"""``keychain``: a sandboxed agent's ``security`` command, run by Blackbox OUTSIDE the sandbox, one keychain item at a
time (sandbox permissions ``keychain`` and ``keychain-items``; DEC-257).

* The ``keychain`` permission's three modes (security review G6): ``block`` refuses every item here, the agent's own
  sign-in included; ``ask`` ("own items only") and ``allow`` ("open") serve an agent type's own sign-in without asking
  (:data:`OWN_ITEMS`: Claude Code keeps its sign-in in the keychain and reads it with ``security find-generic-password
  … -w -s <its item>``).
* Any other item is decided by ``keychain-items`` for THAT item, by what is done to which kind of item
  (:func:`target_of`, ``read/generic/<name>``, security review B1): asked once per item, an allow opens exactly that, and
  only a read of a generic password may be allowed for good.
* What reads no secret item (:data:`PASS_THROUGH`: signing identities, certificates, trust settings, which keychains
  exist) is never Blackbox's to judge: the sandbox's ``security`` stand-in hands it straight to the system's
  ``security`` inside the sandbox, under the sandbox's own keychain rule, as before the stand-in (security review
  A2; :func:`pass_through` is the one rule the stand-in renders). One that reaches this endpoint is told to run
  directly. Setting the search list or the default keychain (``-s``, ``-d`` on those) is not reading.
* Only reading, saving and deleting one named item in the default keychain is served (:data:`SERVED`, a closed list
  of subcommands and options); dumping, exporting, unlocking, certificates, another keychain file and widening an
  item's trust (``-T``, ``-A``) are refused in every mode (:data:`NEVER_WORDS`).
* The asker is the process holding the connection (:class:`.asking.Asking`): the body never names the agent.
* Running ``security`` outside the sandbox is the platform's (``platform.run_security(argv) -> (code, out, err)``,
  macOS: ``/usr/bin/security``, each part bounded); a machine whose platform has none answers 501, saying so
  (LES-160), before anyone is asked.
* The value comes back in this reply only — no job keeps it (a job's lines stay readable by its id) — and the audit
  row names the item and the subcommand, never a value or the command line.

**Security cost:** the item may be another tool's password or token.

Usage::

    API_WRITES["keychain"](context, {"argv": ["find-generic-password", "-w", "-s", "my-tool"], "cwd": "/…"})
    # {"exit": 0, "out": "…\\n", "err": ""}; 423 while the person is asked; 403 refused; 400 not one item
"""

from __future__ import annotations

from typing import Any, Callable, Mapping, Optional

from ..... import audit
from .....kernel import agent_hosts
from .....kernel.agent_hosts import product_name
from .....kernel.display_safety import non_ascii_beside
from ....shield_api import ShieldApiError, ShieldContext
from .. import permissions, platform
from ..permissions import TARGET_ITEM, Mode, canonical_target
from .asking import Asking, decide

PERMISSION = "keychain-items"
WHOLE = "keychain"
#: The own sign-in of each agent type: read without asking while the keychain is allowed.
#: Each agent's own items: the agent catalogue's ONE definition (``kernel.agent_hosts.keychain_items``, BB-114).
OWN_ITEMS = agent_hosts.keychain_items.OWN_SERVICES
#: The options that take a value (the item's attributes), and the bare ones each subcommand accepts.
VALUED = frozenset({"-a", "-s", "-l", "-D", "-c", "-C", "-j", "-G", "-p", "-P", "-r", "-t", "-d"})
SERVED: dict[str, frozenset[str]] = {
    "find-generic-password": frozenset({"-w", "-g"}), "find-internet-password": frozenset({"-w", "-g"}),
    "add-generic-password": frozenset({"-U"}), "add-internet-password": frozenset({"-U"}),
    "delete-generic-password": frozenset(), "delete-internet-password": frozenset(),
}
#: Saving takes the value after ``-w``: read as a value, never shown, recorded or put in a question.
SAVES = frozenset({"add-generic-password", "add-internet-password"})
#: Refused in every mode, whatever the permissions say.
NEVER_WORDS = ("dump", "export", "unlock", "certificate", "identity", "partition", "import", "trust", "keychain")
#: Options that let other programs read the item without asking: refused in every mode.
TRUST_WIDENING = frozenset({"-T", "-A"})
NEVER = "Blackbox never lets an agent dump, export or unlock your keychain, or widen which apps an item trusts"
#: Subcommands that read no secret item: run by the system's ``security`` inside the sandbox, never here.
PASS_THROUGH = frozenset({"find-identity", "find-certificate", "verify-cert", "show-keychain-info", "dump-trust-settings",
                          "list-keychains", "default-keychain", "login-keychain"})
#: Of those, the ones that SET something with one of these options (the search list, the default keychain).
SETTERS = frozenset({"list-keychains", "default-keychain", "login-keychain"})
SETTING_OPTIONS = frozenset({"-s", "-d"})
DIRECT = "security {command} reads no secret item: run it directly (the sandbox's security stand-in hands it to the system's)"
MAX_ARGS = 32
MAX_ARG_CHARS = 4096
NOT_HERE = "Reading a keychain item for an agent is not supported on this machine yet."
#: The platform's ``security`` runner (None while this machine's platform has none).
run_security: Optional[Callable[[list[str]], tuple[int, str, str]]] = getattr(platform, "run_security", None)


def pass_through(argv: Any) -> bool:
    """True when *argv* (``security``'s arguments) reads no secret item: the stand-in runs it directly. A setter
    form passes only when it sets nothing (``list-keychains -d user`` reads the user list; ``-s`` sets it)."""
    if not isinstance(argv, list) or not argv or not all(isinstance(word, str) for word in argv) or argv[0] not in PASS_THROUGH:
        return False
    if argv[0] not in SETTERS:
        return True
    words = argv[1:]
    if "-s" in words:
        return False
    # ``-d <domain>`` names the domain to read; it sets the domain's list only together with -s (refused above)
    return all(word in ("-d", "user", "system", "common", "dynamic") for word in words) and len(words) <= 2


def parse(argv: Any) -> tuple[str, str]:
    """``(subcommand, item)`` for *argv*; raises ShieldApiError (403 a refused form, 400 not one named item)."""
    if not isinstance(argv, list) or not argv or len(argv) > MAX_ARGS \
            or not all(isinstance(word, str) and len(word) <= MAX_ARG_CHARS and "\x00" not in word for word in argv):
        raise ShieldApiError(400, "Blackbox runs security for one keychain item: security find-generic-password -s <item>")
    command = argv[0]
    if command not in SERVED:
        raise ShieldApiError(403, NEVER if any(never in command for never in NEVER_WORDS) else
                             f"Blackbox runs only {', '.join(sorted(SERVED))} for agents")
    item, index, words = "", 1, argv
    while index < len(words):
        word = words[index]
        if word in TRUST_WIDENING:
            raise ShieldApiError(403, NEVER)
        if word in VALUED or (word == "-w" and command in SAVES):
            if index + 1 >= len(words):
                raise ShieldApiError(400, f"{word} needs a value")
            if word == "-s":
                if item:
                    raise ShieldApiError(400, "name one item (-s) only")
                item = words[index + 1]
            index += 2
        elif word in SERVED[command]:
            index += 1
        else:
            raise ShieldApiError(403 if not word.startswith("-") else 400,
                                 "Blackbox uses only your default keychain" if not word.startswith("-")
                                 else f"security {command} does not take {word} through Blackbox")
    if not item or canonical_target(TARGET_ITEM, f"read/generic/{item}") != f"read/generic/{item}":   # the name part
        raise ShieldApiError(400, "name the item with -s, in its one spelling")
    return command, item


def _own(asked: Asking, item: str) -> bool:
    return agent_hosts.keychain_items.own_item(asked.agent, item)


def target_of(argv: Any) -> str:
    """The rule target *argv* asks for: ``<read|write|delete>/<generic|internet>/<item>`` (security review B1: an allow
    binds what is done and to which kind of item, never the name alone). Raises as :func:`parse` does."""
    command, item = parse(argv)
    action = "read" if command.startswith("find-") else "write" if command.startswith("add-") else "delete"
    return f"{action}/{'internet' if 'internet' in command else 'generic'}/{item}"


def keychain(context: ShieldContext, body: Mapping[str, Any]) -> dict[str, Any]:
    """The ``keychain`` endpoint (see the module doc)."""
    if pass_through(body.get("argv")):
        raise ShieldApiError(400, DIRECT.format(command=body["argv"][0]))
    command, item = parse(body.get("argv"))
    runner = run_security
    if runner is None:
        raise ShieldApiError(501, NOT_HERE)
    asked = Asking.of(context, body)
    # The keychain's three modes (security review G6): block refuses every item, the agent's own sign-in included;
    # allow (open) and ask (own items only) serve its own sign-in, and any other item is decided by keychain-items.
    if permissions.decide(WHOLE, asked.agent, asked.folder) is Mode.BLOCK:
        raise ShieldApiError(403, "The keychain is blocked for this AI agent in Blackbox's sandbox permissions.")
    if not _own(asked, item):
        # What the person reads: never a value, and whose item it is (BB-114: an agent's own looked like another tool's).
        what = f"security {command} -s {non_ascii_beside(item)} (another tool's item, not {product_name(asked.agent) if asked.agent else 'the agent'}'s own)"
        decide(PERMISSION, asked, what, target=target_of(body["argv"]))
    code, out, err = runner(list(body["argv"]))
    audit.record_for(audit.SANDBOX_RECORDER, event="brokered_keychain", workspace=asked.folder,
                     detail={"command": command, "item": item, "agent": asked.agent, "own": _own(asked, item), "exit": code})
    return {"exit": code, "out": out, "err": err}


__all__ = ["NEVER", "NOT_HERE", "OWN_ITEMS", "PASS_THROUGH", "PERMISSION", "SERVED", "SETTERS", "SETTING_OPTIONS", "keychain", "parse", "pass_through", "target_of"]
