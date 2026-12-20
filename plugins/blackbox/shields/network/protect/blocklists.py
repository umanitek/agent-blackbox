"""Network Shield's public block lists: the ``dns-blocklist`` pack kind and its downloader.

A list is DATA, one folder per list (``lists/hagezi-multi/list.json``), loaded and validated by
the shared pack loader (``shields/packs.py``) with :func:`validate_pack` as this kind's own
check. Adding a list is adding a folder. A supported list names:

* ``list.url`` — HTTPS on a host in :data:`ALLOWED_HOSTS` (a typo can never point the Shield at
  an arbitrary server);
* ``list.format`` — ``domains`` (one per line) or ``hosts`` (``0.0.0.0 name`` lines);
* ``list.licence`` — the terms it is used under (downloaded at run time, never bundled);
* ``list.min_names`` — optional: the fewest names a download must hold (default :data:`MIN_LIST_NAMES`; a small
  add-on list names its own).

:func:`domains` downloads a chosen list once a day into Blackbox's own folder, capped at
:data:`MAX_LIST_BYTES`, and keeps the last good copy when a download fails. A list that cannot
be read contributes nothing — it never blocks everything. A redirect may only lead to HTTPS on
another :data:`ALLOWED_HOSTS` host (:class:`_StayOnAllowedHosts`; review 2026-11-21, finding 13):
otherwise a compromised or hijacked list host could hand the Shield any server's content. What a
list asks for is still held to ``never_block`` when the plan is built.

A download that fails leaves a note beside the copy (``<id>.failed``: why), taken away by the next good one, so a
list with no copy is never read as on (BB-092): :func:`state` says it could not be downloaded and blocks nothing,
or, beside a good copy, that the copy from its date is in use and why the newest was refused. A list that really
shrank under half is taken once the person accepts its new size (:func:`accept_smaller`, a Network Shield write
that waits for the person: fewer names is less protection).

Usage::

    domains(pack)          # frozenset of normalised names, from cache when it is fresh
    cached_domains(pack)   # the same, from memory or disk only (the guard's hot path)
    state(pack)            # ListState(names=0, problem="could not be downloaded (HTTP Error 404: Not Found)")
    accept_smaller(pack)   # the next download is taken without the halving check, once

**Undo:** changes no system state — lists are downloaded into Blackbox's own data folder and
only reach DNS Shield through the plan; a list switched off leaves the next plan.
"""

from __future__ import annotations

import ipaddress
import logging
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

from ....kernel import constants
from ....kernel.bounded_files import atomic_write, read_small_text
from ....shields.contract import Pack
from ....shields.network.mode import normalise_entry

logger = logging.getLogger(__name__)

KINDS = ("dns-blocklist",)
FORMATS = ("domains", "hosts")
#: Where a list may be downloaded from.
ALLOWED_HOSTS = frozenset({"raw.githubusercontent.com", "small.oisd.nl", "big.oisd.nl"})
#: The largest list accepted (HaGeZi Multi is ~5 MB).
MAX_LIST_BYTES = 40 * 1024 * 1024
#: Most domains one list contributes.
MAX_DOMAINS = 1_500_000
#: How long a downloaded list is used before it is fetched again.
FRESH_SECONDS = 24 * 60 * 60
TIMEOUT_SECONDS = 60
#: The fewest names a download must hold to replace the copy in force; also never under half the last good
#: copy's names. WHY: a captive portal or an error page answers 200 with a line or two that read as names, and
#: once it replaced the good copy the card read as working while the list blocked next to nothing.
MIN_LIST_NAMES = 1000
#: How long the person's "accept the new size" waits for its one download attempt.
ACCEPT_SECONDS = 24 * 60 * 60
#: Names a hosts file lists for itself; never blocked.
_NEVER_BLOCKED = frozenset({"localhost.localdomain", "local.host", "broadcasthost.local"})
_memory: dict[str, tuple[float, frozenset[str]]] = {}


def validate_pack(manifest: Mapping[str, Any]) -> Optional[str]:
    """The first problem with a supported list's ``list`` block, or None."""
    block = manifest.get("list")
    if not isinstance(block, dict):
        return "a block list names its list (url, format, licence)"
    url = urllib.parse.urlsplit(str(block.get("url") or ""))
    if url.scheme != "https" or url.hostname not in ALLOWED_HOSTS or url.username or url.password:
        return f"list.url must be https on one of: {', '.join(sorted(ALLOWED_HOSTS))}"
    if block.get("format") not in FORMATS:
        return f"list.format must be one of: {', '.join(FORMATS)}"
    if not isinstance(block.get("licence"), str) or not block["licence"].strip():
        return "list.licence must say the terms the list is used under"
    if "min_names" in block and not _valid_minimum(block["min_names"]):
        return f"list.min_names must be a whole number from 1 to {MAX_DOMAINS}"
    return None


def parse(text: str) -> frozenset[str]:
    """Names from a ``domains`` or ``hosts`` list (``#`` comments, blank lines and bad names skipped)."""
    names: set[str] = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        candidate = parts[1] if len(parts) == 2 and parts[0] in ("0.0.0.0", "127.0.0.1") else parts[0]
        name = normalise_entry(candidate.lstrip("*."))
        if name and not _is_ip(name) and name not in _NEVER_BLOCKED:
            names.add(name)
            if len(names) >= MAX_DOMAINS:
                break
    return frozenset(names)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _cache_path(pack: Pack) -> Path:
    return constants.blackbox_home() / "network-shield" / "lists" / f"{pack.id}.txt"


def _failed_path(pack: Pack) -> Path:
    return _cache_path(pack).with_suffix(".failed")


def _accept_path(pack: Pack) -> Path:
    return _cache_path(pack).with_suffix(".accept-smaller")


@dataclass(frozen=True)
class ListState:
    """How a chosen list stands: the *names* it blocks now, and *problem* when that is none (why, for the card);
    beside a good copy, *refused* says why the newest download was not taken and *copy_date* (YYYY-MM-DD, UTC)
    when the copy in use was downloaded."""

    names: int
    problem: str = ""
    refused: str = ""
    copy_date: str = ""


#: The longest reason a failed download's note keeps.
MAX_REASON_CHARS = 200


def state(pack: Pack) -> ListState:
    """List *pack* as the guard has it (memory or disk, never a download): its names, or why it has none."""
    names = len(cached_domains(pack))
    reason = (read_small_text(str(_failed_path(pack)), MAX_REASON_CHARS * 4, nofollow=True) or "").strip()
    if names:
        if not reason:
            return ListState(names)
        try:
            copied = time.strftime("%Y-%m-%d", time.gmtime(_cache_path(pack).stat().st_mtime))
        except OSError:
            copied = "an earlier day"
        return ListState(names, refused=reason, copy_date=copied)
    return ListState(0, f"could not be downloaded ({reason})" if reason else "not downloaded yet")


def accept_smaller(pack: Pack) -> None:
    """Have the next download of *pack* taken without the halving check (the person accepted that the list really is
    smaller now), and make it happen at the next read. One attempt only, within :data:`ACCEPT_SECONDS`: whatever it
    ends in, the acceptance is used up, so a list halved days later asks again. The minimum still holds."""
    _accept_path(pack).parent.mkdir(parents=True, exist_ok=True)
    atomic_write(_accept_path(pack), str(time.time()).encode("ascii"))
    _memory.pop(pack.id, None)


def _accepted(pack: Pack) -> bool:
    """Whether the person's acceptance of a smaller *pack* is waiting for its attempt (and not out of time)."""
    text = read_small_text(str(_accept_path(pack)), 64, nofollow=True)
    try:
        return text is not None and 0 <= time.time() - float(text) < ACCEPT_SECONDS
    except ValueError:
        return False


def domains(pack: Pack, now: Optional[float] = None) -> frozenset[str]:
    """The names list *pack* blocks: fresh from memory or disk, else downloaded; the last good
    copy when a download fails; empty when there has never been one."""
    now = time.time() if now is None else now
    accepted = _accepted(pack)   # the person accepted a smaller list: download now, whatever the copy's age
    cached = _memory.get(pack.id)
    if cached and now - cached[0] < FRESH_SECONDS and not accepted:
        return cached[1]
    path = _cache_path(pack)
    try:
        age = now - path.stat().st_mtime
    except OSError:
        age = None
    if age is None or age >= FRESH_SECONDS or accepted:
        if _download(pack, path):
            age = 0
    text = read_small_text(str(path), MAX_LIST_BYTES, nofollow=True) if age is not None else None
    names = parse(text) if text else frozenset()
    _memory[pack.id] = (now, names)
    return names


def version(pack_id: str) -> float:
    """When the in-memory copy of list *pack_id* was loaded (0 when never): a plan built from
    the lists is rebuilt when this changes."""
    cached = _memory.get(pack_id)
    return cached[0] if cached else 0.0


def cached_domains(pack: Pack) -> frozenset[str]:
    """The names list *pack* blocks from memory or disk ONLY — never a download. For the guard's
    hot path (every tool call): a list that was never downloaded contributes nothing there."""
    cached = _memory.get(pack.id)
    if cached:
        return cached[1]
    text = read_small_text(str(_cache_path(pack)), MAX_LIST_BYTES, nofollow=True)
    names = parse(text) if text else frozenset()
    if names:
        _memory[pack.id] = (0.0, names)   # used on the hot path; :func:`domains` still refreshes it
    return names


class _StayOnAllowedHosts(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to HTTPS on an :data:`ALLOWED_HOSTS` host; refuses any other."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        target = urllib.parse.urlparse(newurl)
        if target.scheme != "https" or target.hostname not in ALLOWED_HOSTS or target.username or target.password:
            raise urllib.error.HTTPError(newurl, code, f"redirect off the allowed list hosts refused: {target.hostname}", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_StayOnAllowedHosts)


def _download(pack: Pack, path: Path) -> bool:
    """Downloads list *pack* into *path* (True when a new copy was taken); any acceptance of a smaller list is used up."""
    try:
        return _attempt(pack, path)
    finally:
        _accept_path(pack).unlink(missing_ok=True)


def _attempt(pack: Pack, path: Path) -> bool:
    url = str((pack.data.get("list") or {}).get("url") or "")   # type: ignore[union-attr]
    if validate_pack(pack.data) is not None:
        return False
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "Blackbox-Network-Shield"})
        with _OPENER.open(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read(MAX_LIST_BYTES + 1)
            content_type = response.headers.get_content_type() if getattr(response, "headers", None) else ""
    except OSError as exc:
        logger.warning("blackbox network shield: list %s not downloaded: %s", pack.id, exc)
        return _failed(pack, str(exc))
    if len(body) > MAX_LIST_BYTES:
        logger.warning("blackbox network shield: list %s is over %d bytes; not used", pack.id, MAX_LIST_BYTES)
        return _failed(pack, f"over {MAX_LIST_BYTES} bytes")
    if content_type == "text/html":
        return _failed(pack, "the answer was a web page, not a list (a sign-in page on this network?)")
    names, least = len(parse(body.decode("utf-8", "replace"))), _least_names(pack, path)
    if names < least:   # no list: the last good copy stays in force
        return _failed(pack, f"it held {names} names, fewer than {least}")
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(path, body)
    _failed_path(pack).unlink(missing_ok=True)
    return True


def _least_names(pack: Pack, path: Path) -> int:
    """The fewest names a download of *pack* must hold to replace the copy at *path*: its minimum, and half the
    copy's names unless the person accepted a smaller list (:func:`accept_smaller`)."""
    least = _minimum(pack.data)
    if _accepted(pack):
        return least
    text = read_small_text(str(path), MAX_LIST_BYTES, nofollow=True)
    return max(least, len(parse(text)) // 2 if text else 0)


def _minimum(manifest: Mapping[str, Any]) -> int:
    block = manifest.get("list")
    value = block.get("min_names", MIN_LIST_NAMES) if isinstance(block, Mapping) else MIN_LIST_NAMES
    return value if _valid_minimum(value) else MIN_LIST_NAMES


def _valid_minimum(value: Any) -> bool:
    return type(value) is int and 1 <= value <= MAX_DOMAINS


def _failed(pack: Pack, reason: str) -> bool:
    """Notes why list *pack* was not downloaded (for :func:`state`); always False."""
    _failed_path(pack).parent.mkdir(parents=True, exist_ok=True)
    atomic_write(_failed_path(pack), " ".join(reason.split())[:MAX_REASON_CHARS].encode("utf-8"))
    return False
