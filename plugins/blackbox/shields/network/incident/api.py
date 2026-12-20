"""The incident report's endpoints, merged into Network Shield's API
(``/api/shields/network-shield/api/<name>``). They answer whether or not the shield is on: an
incident report is wanted most when something is wrong.

Reads (``GET``):
  ``incident-report``  ``?hours=24`` (1–720) → :meth:`.model.IncidentReport.as_json`; waits up to
                       20 s for the root helper's collection (``?wait=0``–``60`` to change it)

Writes (``POST``):
  ``incident-collection``  one part of the root helper's collection (signed like every helper
                       report; :mod:`.validate`)

Usage::

    READS, WRITES     # merged by ``network.api``
"""

from __future__ import annotations

from typing import Any, Mapping

from ... import helper_link
from ...shield_api import ShieldApiError, ShieldContext
from . import collection
from .report import WAIT_SECONDS, build, hours_of
from .validate import validate_post

#: The longest a read may wait for the helper.
MAX_WAIT_SECONDS = 60


def _wait(params: Mapping[str, str]) -> float:
    raw = str(params.get("wait") or "")
    if not raw:
        return WAIT_SECONDS
    if not raw.isdigit() or int(raw) > MAX_WAIT_SECONDS:
        raise ShieldApiError(400, f"wait is a whole number of seconds from 0 to {MAX_WAIT_SECONDS}")
    return float(raw)


def incident_report_read(_context: ShieldContext, params: Mapping[str, str]) -> Any:
    try:
        hours = hours_of(params.get("hours") or "24")
    except ValueError as error:
        raise ShieldApiError(400, str(error)) from None
    return build(hours, wait_seconds=_wait(params)).as_json()


def incident_collection_write(context: ShieldContext, body: Mapping[str, Any]) -> dict[str, Any]:
    helper_link.require_signed_report(context)   # only this machine's helper may post its collection
    return collection.receive(validate_post(body))


READS = {"incident-report": incident_report_read}
WRITES = {"incident-collection": incident_collection_write}
