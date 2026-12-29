"""Where the node's rule store and Blackbox's read front listen — the ONE definition every layer reads.

Written with the read front (DEC-140); the sandbox network list, the ``StoreClient`` endpoint check
and the Linux firewall rule read THIS, never their own copy (LES-137: one protection, several
layers, one definition).

WHY (store findings of 2026-12-03 and 2026-12-12): the DKG node runs its store (Oxigraph
``serve``, or Blazegraph) on a loopback port that takes SPARQL updates with no authentication, and
no text check sees a compiled program or another local user writing to it. Blackbox itself only
ever READS the store. So:

* the **store ports** are the node's alone: the agent sandbox denies them, and on a Linux root
  install the firewall lets only the node's user reach them;
* the **read front** (``sync.read_front``) is a query-only relay on its own loopback port: every
  Blackbox reader asks it, so closing the store ports takes nothing from the hot path.

The front is "in service" only once the installer (or ``read_front.enable``) has written its record
(:data:`READ_FRONT_RECORD` in Blackbox's home) and its install mark (:data:`FRONT_EXPECTED_MARK`).
Until then readers keep asking the store the node reports, exactly as before — a machine whose
installer does not start the front yet is not left with no lookups. Once in service there is NO
fallback to the store: a front that is down, a record that is missing while the mark says a front
is expected, a record that is a link or that another user could write, and a front that cannot
prove it serves THIS node are all "no reader endpoint" with a reason (:class:`ReaderEndpoint`),
which the refresh raises as the lookup alarm — fail-open, never a quiet return to the port the
sandbox closes, and never a port someone else chose.

The proof (DEC-147, re-review 2026-12-12): the reader sends a fresh random nonce to
``GET /health?nonce=…`` and checks the answer is ``node_proof`` (an HMAC of the nonce keyed on the
node's token) — a value read off the front once is useless the next time. A reader that cannot
read the token (a Linux system install: the node's user owns it) checks instead that the port is
held by the node's user, which the record names (``node_uid``), through the per-OS seam
``platform.listening_uid``; when that cannot be told either, the front is not trusted.

Usage::

    from ..kernel import store
    endpoint = store.reader_endpoint(node_status)   # .url what a reader asks ("" = none); .problem why not
    url = store.reader_url(node_status)              # the same, url only
    ends = store.store_endpoints()                   # ends.store_ports: deny / node only; ends.front_port: allow
"""

from __future__ import annotations

import json
import os
import secrets
import stat
import urllib.parse
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .. import config, constants, local_http
from ..bounded_files import atomic_write
from ..secret_compare import same_secret
from .blocked_ports import BROWSER_BLOCKED_PORTS
from .client import loopback_store_url
from . import platform
from .identity import node_proof
from .node_config import configured_ports

#: The front's record, in Blackbox's home: ``{"port": N}``, plus ``"node_uid": U`` when readers run as
#: another user than the node. Present = the front is in service.
READ_FRONT_RECORD = "store-read-front.json"
#: The front's port when the installer names none: just above the installer's store port range
#: (7879-7978, ``BLACKBOX_OXIGRAPH_*_PORT``), so the two never meet.
DEFAULT_READ_FRONT_PORT = 7980
#: The install mark: present = a front is expected here, so a missing record is an alarm, never
#: the store. Written with the record; only an uninstall removes it.
FRONT_EXPECTED_MARK = "store-read-front.expected"
#: The paths the front answers: queries, and which node it serves.
QUERY_PATH = "/query"
HEALTH_PATH = "/health"
#: How long a reader waits for the front to say which node it serves.
PROOF_TIMEOUT_SECONDS = 2.0
_LOOPBACK = "127.0.0.1"
_MAX_RECORD_BYTES = 4096
_MAX_PROOF_BYTES = 4096
#: Group- and other-write bits: a record either could write is not believed.
_WRITABLE_BY_OTHERS = stat.S_IWGRP | stat.S_IWOTH


@dataclass(frozen=True)
class StoreEndpoints:
    """``store_ports`` — the loopback ports the node's writable store is or may be on (only the node
    may reach them); ``front_port`` — the read front's port while it is in service, else None."""

    store_ports: tuple[int, ...]
    front_port: Optional[int]

    @property
    def front_url(self) -> str:
        """The front's query endpoint, "" when it is not in service."""
        return front_url(self.front_port) if self.front_port else ""


def front_url(port: int) -> str:
    """The query endpoint of a front listening on *port*."""
    return f"http://{_LOOPBACK}:{int(port)}{QUERY_PATH}"


@dataclass(frozen=True)
class ReaderEndpoint:
    """``url`` — what a Blackbox reader asks ("" = nothing it may ask); ``problem`` — why there is
    no front to ask while one is expected ("" = none): the lookup alarm's text."""

    url: str
    problem: str = ""


class _Record(NamedTuple):
    """The front's record as read: ``port`` (None = no record believed), ``node_uid`` (the node's
    user, None = not named) and ``problem`` (why the record is not believed, "" = it is or none)."""

    port: Optional[int]
    node_uid: Optional[int] = None
    problem: str = ""


def read_front_port() -> Optional[int]:
    """The front's port from its record, or None when the front is not in service or its record
    is not believed (:func:`_record`)."""
    return _record().port


def write_read_front_record(port: int, node_uid: Optional[int] = None) -> None:
    """Put the front in service on *port* (the installer's step): the record (owner-only) and the
    install mark. Refuses a store port: a front on the store's own port would make every reader a
    writer's neighbour again."""
    if not 0 < int(port) < 65536 or int(port) in _store_ports():
        raise ValueError(f"not a port the read front may take: {port}")
    if node_uid is not None and int(node_uid) < 0:
        raise ValueError(f"not a user id: {node_uid}")
    record = {"port": int(port), **({"node_uid": int(node_uid)} if node_uid is not None else {})}
    home = constants.blackbox_home()
    atomic_write(home / READ_FRONT_RECORD, json.dumps(record), mode=0o600)
    atomic_write(home / FRONT_EXPECTED_MARK, "{}", mode=0o600)


def _record() -> _Record:
    """The record as read (:class:`_Record`); ``_Record(None)`` = no record at all.

    Read without following a link, and believed only from a regular file owned by this user or
    root that no group or other user can write (review 2026-12-12: the record redirects every
    reader, so whoever can write it must already be trusted)."""
    path = constants.blackbox_home() / READ_FRONT_RECORD
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        return _Record(None)
    except OSError as exc:
        return _Record(None, problem=f"its record could not be read safely ({exc.strerror or exc})")
    try:
        info = os.fstat(descriptor)
        why = _untrusted(info)
        data = b"" if why else os.read(descriptor, _MAX_RECORD_BYTES + 1)
    finally:
        os.close(descriptor)
    if why:
        return _Record(None, problem=why)
    try:
        fields = json.loads(data.decode("utf-8")) or {}
        port = int(fields.get("port") or 0)
        node_uid = fields.get("node_uid")
    except (ValueError, TypeError, AttributeError, UnicodeDecodeError):
        return _Record(None, problem="its record does not name a port")
    if len(data) > _MAX_RECORD_BYTES or not 0 < port < 65536 or port in _store_ports():
        return _Record(None, problem="its record does not name a port the front may take")
    if node_uid is not None and not (isinstance(node_uid, int) and not isinstance(node_uid, bool) and node_uid >= 0):
        return _Record(None, problem="its record names no valid node user")
    return _Record(port, node_uid)


def _untrusted(info: os.stat_result) -> str:
    """Why a record with *info* is not believed ("" = it is)."""
    if not stat.S_ISREG(info.st_mode):
        return "its record is not a regular file"
    if hasattr(os, "getuid") and info.st_uid not in (os.getuid(), 0):
        return "its record belongs to another user"
    if hasattr(os, "getuid") and info.st_mode & _WRITABLE_BY_OTHERS:
        return "its record can be written by other users"
    return ""


def front_expected() -> bool:
    """True when the installer put a front in service here (its mark is present)."""
    return os.path.lexists(constants.blackbox_home() / FRONT_EXPECTED_MARK)


def reader_endpoint(node_status: dict[str, Any], dkg_home: Optional[str | Path] = None) -> ReaderEndpoint:
    """What a Blackbox reader asks: the front while it is in service and proves it serves this
    node; the loopback store the node reports while no front is expected; else nothing, with why."""
    record = _record()
    if record.port is None:
        if record.problem or front_expected():
            return ReaderEndpoint("", f"the store's read front cannot be used: {record.problem or 'its record is missing'}")
        return ReaderEndpoint(loopback_store_url(node_status))
    problem = prove_front(record.port, dkg_home, node_uid=record.node_uid)
    return ReaderEndpoint("", problem) if problem else ReaderEndpoint(front_url(record.port))


def prove_front(port: int, dkg_home: Optional[str | Path] = None, *, node_uid: Optional[int] = None) -> str:
    """"" when the front on *port* proves it serves the node in *dkg_home* (module doc: its answer to a
    fresh nonce, or — when this user cannot read the node's token — the port held by *node_uid*),
    else why not."""
    nonce = secrets.token_hex(16)
    url = f"http://{_LOOPBACK}:{int(port)}{HEALTH_PATH}?{urllib.parse.urlencode({'nonce': nonce})}"
    try:
        with local_http.open_direct(urllib.request.Request(url, method="GET"), timeout=PROOF_TIMEOUT_SECONDS) as response:
            answer = str((json.loads(response.read(_MAX_PROOF_BYTES).decode("utf-8")) or {}).get("proof") or "")
    except (urllib.error.URLError, OSError, TimeoutError, ValueError, AttributeError, UnicodeDecodeError) as exc:
        return f"the store's read front on port {port} did not answer ({exc})"
    expected = node_proof(dkg_home or config.dkg_home(), nonce)
    if expected:
        return "" if same_secret(answer, expected) else f"the program on port {port} is not this node's read front"
    return _held_by_node_user(port, node_uid)


def _held_by_node_user(port: int, node_uid: Optional[int]) -> str:
    """"" when *port* is held by *node_uid*, else why the front is not trusted."""
    if node_uid is None:
        return (f"the store's read front on port {port} cannot be proved: this user cannot read the node's "
                f"token and the front's record names no node user")
    owner = platform.listening_uid(port)
    if owner is None:
        return f"the store's read front on port {port} cannot be proved: who listens there could not be told"
    if owner != node_uid:
        return f"the program on port {port} is not the node's user (uid {owner}, not {node_uid})"
    return ""


def current_store_url(url: str) -> str:
    """*url*, as a rule generation recorded it, at the address readers ask now: the read front while one is
    in service, whatever port was recorded (rules an older version saved name the store's own port of
    then, BB-485); else the port the node's store is on, which may have moved since (``sync.store_port``).
    WHY the front needs no new proof here: its record is written only once it proved it serves this node.
    Unchanged while a front is expected and its record is missing or not believed: that must stay "no
    reader", never become the store's own port (DEC-140)."""
    parts = urllib.parse.urlsplit(url)
    if parts.port is None:
        return url
    front = read_front_port()
    if front is not None:
        return url if parts.port == front else front_url(front)
    ports = configured_ports()
    if front_expected() or len(ports) != 1 or parts.port == ports[0]:
        return url
    return urllib.parse.urlunsplit(parts._replace(netloc=f"{parts.hostname}:{ports[0]}"))


def _store_ports() -> tuple[int, ...]:
    """Every port the node's store is or may be on: the configured one and all the listed ones. WHY all:
    an agent started before the store moved keeps the list it started with."""
    return tuple(sorted({*configured_ports(), *BROWSER_BLOCKED_PORTS}))


def store_endpoints() -> StoreEndpoints:
    """Both sides at once, for the layers that enforce the boundary."""
    return StoreEndpoints(_store_ports(), read_front_port())


def reader_url(node_status: dict[str, Any]) -> str:
    """:func:`reader_endpoint`'s URL ("" when there is nothing a reader may ask)."""
    return reader_endpoint(node_status).url


def explain_failure(url: str, reason: str) -> str:
    """*reason* for a read of *url* that could not tell, naming the front when it was the front
    that did not answer — so the health alarm says what to look at."""
    port = read_front_port()
    if port and url == front_url(port) and reason.startswith(("transport", "timeout", "http 502")):
        return f"the store's read front on port {port} did not answer ({reason})"
    return reason
