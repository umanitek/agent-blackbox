"""What happens when a judgement did not finish: the call is refused, or Blackbox is broken and the person is told.

ONE question decides, asked of the same judgement at once: can Blackbox judge a plain, harmless call right now?

* Yes: Blackbox works and this call's own text was the cause. A call that was not judged is REFUSED, in every mode.
* No: Blackbox is broken (a bad install, a setting it can not read). The agent keeps working (fail-open), and the
  person gets a HIGH finding (:func:`broken`) — never silently.
* No, and an upgrade is under way (:func:`upgrading`): this process holds one version and its files are another's. A check
  that does not work then ends the judgement (:func:`check_failed`), the caller asks a fresh process or, where there is
  none (the Hermes hook), the call is refused.

Every way into a judgement asks it: the Hermes hook, ``guard.tool_call_verdict`` and ``agent_hooks``' events (which the
hook runner's own process asks too, so a dashboard in trouble is always followed by a judgement in a fresh process).

Usage::

    refusals_after(exc, tool_name, args, lambda: _judge(*PLAIN_CALL))   # [] = broken Blackbox: let it pass
"""

from __future__ import annotations

import logging
import threading
import time
import traceback
from pathlib import Path
from typing import Any, Callable

from ... import audit, detection
from ...kernel import config as config_mod, constants, upgrade_window
from ...kernel.bounded_files import read_json_object, write_json_object

logger = logging.getLogger(__name__)

PLAIN_CALL = ("terminal", {"command": detection.PLAIN_COMMAND})
BROKEN_ID, BROKEN_MATCHED = "agent:blackbox-check-broken", "blackbox-check-broken"
#: The least time between two findings that the same check is broken (a broken check fails on every call).
TELL_AGAIN_SECONDS = 3600.0

_lock = threading.Lock()


def _told_path() -> Path:
    return constants.blackbox_home() / "broken-checks-told.json"


def _tell_now(cause: str) -> bool:
    """Whether the person has not been told of *cause* within :data:`TELL_AGAIN_SECONDS`, by any process (each hook
    call may judge in a process of its own). A record that can not be kept tells again: never silent."""
    now = time.time()
    with _lock:
        told = {key: at for key, at in (read_json_object(_told_path()) or {}).items() if isinstance(at, (int, float)) and 0 <= now - at < TELL_AGAIN_SECONDS}
        if cause in told:
            return False
        try:
            write_json_object(_told_path(), {**told, cause: now}, what="which broken checks the person was told of")
        except OSError:
            pass
        return True


def _named(error: str | BaseException) -> str:
    """*error* as a cause: its class and the place it was raised (file, function, line), so two faults of one class in
    one check are two causes."""
    if isinstance(error, str):
        return error
    frames = traceback.extract_tb(error.__traceback__) if error.__traceback__ else []
    place = f" at {Path(frames[-1].filename).name}:{frames[-1].name}:{frames[-1].lineno}" if frames else ""
    return type(error).__name__ + place


_upgrade: tuple[float, bool] = (0.0, False)


def upgrading() -> bool:
    """Whether an upgrade of Blackbox is under way (``kernel.upgrade_window``); asked at most once a second, for a broken
    check asks on every call."""
    global _upgrade
    until, found = _upgrade
    if time.monotonic() >= until:
        found = upgrade_window.under_way(str(constants.blackbox_home()), str(Path(__file__).resolve().parents[2]))
        _upgrade = time.monotonic() + 1.0, found
    return found


def check_failed(label: str, error: BaseException) -> None:
    """One check does not work: raised again during an upgrade (the others' "nothing found" is no answer then), else the
    person is told and the other checks go on."""
    if upgrading():
        raise error
    broken(label, error)


def broken(label: str, error: str | BaseException) -> None:
    """Tell the person that Blackbox's check *label* does not work (HIGH, at most once an hour per check, error class
    AND the place it was raised: one cause never hides another). *error*: the exception, or a cause already named."""
    error = _named(error)
    if not _tell_now(f"{label}: {error}"):
        return
    logger.error("blackbox: %s does not work (%s); agents go on without it", label, error)
    audit.record(event="guard_broken", detail={"check": label, "error": error}, findings=[{
        "identifier": BROKEN_ID, "category": "escalation", "severity": "high", "title": "A Blackbox check is not working",
        "tool_name": "", "matched": BROKEN_MATCHED, "evidence": f"{label}: {error}"[:300], "confirmed": False, "source": "custom",
        "kind": "flag-only", "fields": {"check": label[:120]},
        "advice": "Agents keep working, but without this check. Run `blackbox status`; update or reinstall Blackbox if it stays."}])


def works(judge_plain: Callable[[], Any]) -> bool:
    """Whether Blackbox judges a plain call now; when it does not, the person is told (:func:`broken`), except of a mix of
    two versions while an upgrade is under way: the call is judged again or refused, and nothing is broken."""
    try:
        judge_plain()
    except Exception as exc:   # health: allow BLE001 -- the answer IS whether it raises
        if upgrading():
            logger.warning("blackbox: a plain call could not be judged while Blackbox is being updated (%s)", _named(exc))
        else:
            broken("the judgement", exc)
        return False
    return True


def core_refusals(tool_name: str, args: Any) -> list[detection.Finding]:
    """What Blackbox refuses in EVERY mode, judged with nothing but the call itself — for when the full judgement
    raised. Each check runs on its own (``detection.run_call_check``) and reads no ruleset, shield or graph, so
    whatever broke the judgement does not take these down with it: switching Blackbox or an agent's hooks off, a
    startup place, the default protected paths."""
    core = (("detect_guard_tamper", detection.detect_guard_tamper), ("detect_hook_switch_off", detection.detect_hook_switch_off),
            ("detect_persistence_write", detection.detect_persistence_write),
            ("detect_custom_fileaccess", lambda tool, call: detection.detect_custom_fileaccess(
                tool, call, config_mod.load_blackbox_config().protected_paths)))
    found = detection.refusing_unread(tool_name, lambda: [
        finding for label, check in core for finding in detection.run_call_check(label, check, tool_name, args, every_mode=True)], broken)
    return [finding for finding in found if finding.matched in detection.ALWAYS_BLOCKED_MATCHES]


def refusals_after(exc: BaseException, tool_name: str, args: Any, judge_plain: Callable[[], Any], *, last: bool = False) -> list[detection.Finding]:
    """Why the call is refused after its judgement raised *exc*: what is refused in every mode, and — when Blackbox
    judges a plain call — that this one could not be read. [] only when Blackbox itself is broken. *last*: nobody
    judges this call after the caller (the Hermes hook), so it is refused during an upgrade too."""
    found = core_refusals(tool_name, args)
    if (works(judge_plain) or (last and upgrading())) and not any(finding.matched == detection.UNREAD_CALL for finding in found):
        found.append(detection.unread_finding(tool_name, [f"the judgement ({type(exc).__name__})"], every_mode=True))
    return found


__all__ = ["BROKEN_ID", "BROKEN_MATCHED", "PLAIN_CALL", "broken", "check_failed", "core_refusals", "refusals_after", "upgrading", "works"]
