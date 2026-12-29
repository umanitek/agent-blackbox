"""Whether the engine is one this SDK works with: the API it speaks and the oldest engine version it accepts.

Used by :mod:`.client` (and so by every client, sync and async) on each connect::

    health = read_health(transport, owner)         # EngineTooOld when the engine serves no /api/v1 at all
    check_version(health, transport.base_url)      # EngineTooOld when it is proven but older than the minimum
"""

from __future__ import annotations

from typing import Optional

from .. import errors, namespaces
from ..models import Health
from ..transport import OwnerProof, Transport

#: The API this client speaks, and the oldest engine that serves it.
API = "v1"
#: The oldest engine this client works with: the engine its own install runs (the release raises both, and a
#: guard test keeps the minimum never above the tree's engine). An engine that serves no /api/v1 fails the API check.
MIN_ENGINE_VERSION = "1.10.0"
HEALTH_PATH = namespaces._op("health.get").path   # the route table (S1)


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(piece) if piece.isdigit() else 0 for piece in text.split("+")[0].split("-")[0].split("."))


def read_health(transport: Transport, owner: Optional[OwnerProof] = None) -> Health:
    """The engine's health answer, or :class:`EngineTooOld` when the program on the port serves no /api/v1.

    WHY a bare 403 is too old: a released 1.9 engine's gate refuses every /api/v1 path with an un-enveloped 403
    (``{"error": "missing or invalid session token"}``) before any router, and a current engine's own refusal is
    always enveloped (``BlackboxError.enveloped``). WHY no ``base_url``: the program that answered may not yet be
    proven Blackbox, and an error's help link never points at it (the identity errors' rule).

    :class:`errors.OtherProgram` when the answer is no engine's at all (a web page, a bare 404, a redirect,
    another service's JSON): the engine is not there, so the caller's fail-safe applies. WHY asked again without the
    key when the proof failed: only the bare answer tells an ordinary site from a program posing as Blackbox."""
    try:
        return Health.from_json(transport.send("GET", HEALTH_PATH, owner=owner).body)
    except errors.EngineIdentityUnproven:
        if owner is not None:
            try:
                read_health(transport)
            except errors.OtherProgram:
                raise
            except errors.BlackboxError:
                pass   # an engine's answer, or none: the failed proof below is what to say
        raise
    except tuple(errors.NOT_CONNECTED_WHY):
        raise
    except errors.BlackboxError as error:
        if error.enveloped:
            raise
        if error.status >= 500:   # WHY not "another program": a broken engine may answer this too, and a check then blocks
            raise errors.EngineConnectionLost(f"the program on port {transport.port} answered {error.status} and nothing "
                                              "an engine says") from None
        if error.status != 403:
            raise errors.OtherProgram(f"another program, not Blackbox, answers on port {transport.port}") from None
        raise errors.EngineTooOld(f"this SDK needs Blackbox {MIN_ENGINE_VERSION} or newer (API {API}); this "
                                  f"Blackbox serves no /api/{API}: it is older") from None


def check_version(health: Health, base_url: str) -> None:
    """Raise :class:`EngineTooOld` when the proven engine speaks another API or is older than the minimum."""
    if health.api != API or _version(health.engine_version) < _version(MIN_ENGINE_VERSION):
        raise errors.EngineTooOld(
            f"this SDK needs Blackbox {MIN_ENGINE_VERSION} or newer (API {API}); "
            f"you have {health.engine_version or 'an unknown version'}", base_url=base_url)


__all__ = ["API", "HEALTH_PATH", "MIN_ENGINE_VERSION", "check_version", "read_health"]
