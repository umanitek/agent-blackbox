"""``GET /api/shields``'s cards as the dashboard's read-only view reads them (security review AS1, DEC-332).

The view reads a shield card through ``engine.viewer.shield``, the ONE reduction of a card (no chosen option: File
Shield's list the protected places, Trader Shield's the wallets; no row or problem that names a place). The old route
serves the card in its own shape (``shields_routes.card``), so each card is read into the engine's record, reduced
there, and drawn back in that shape: the page draws the view's cards as it draws the owner's.

Usage (``dashboard.v1_routes.VIEWER_OLD_READS``, for a viewer only; the owner reads the cards whole)::

    viewer_cards(cards)   # -> the same cards, each through engine.viewer.shield
"""

from __future__ import annotations

import dataclasses
from typing import Any

from ... import engine

#: The keys of a card's ``mode`` that are not a chosen option (``shields.ShieldMode.as_json``).
MODE_FLAGS = ("enabled", "problems")
#: A card row's fields (``shields.StatusRow``, ``engine.models.ShieldRow``).
ROW_FIELDS = tuple(field.name for field in dataclasses.fields(engine.models.ShieldRow))


def _texts(value: Any) -> tuple[str, ...]:
    return tuple(str(item) for item in value) if isinstance(value, list) else ()


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _record_of(card: dict[str, Any]) -> engine.models.ShieldStatus:
    """A served card as the engine's record (every chosen option kept: the reduction decides what goes)."""
    models, mode = engine.models, _dict(card.get("mode"))
    sections = tuple(
        models.ShieldSection(title=str(section.get("title") or ""), help=str(section.get("help") or ""),
                             rows=tuple(models.ShieldRow(**{name: str(_dict(row).get(name) or "") for name in ROW_FIELDS})
                                        for row in section.get("rows") or [] if isinstance(row, dict)))
        for section in map(_dict, card.get("sections") or []))
    return models.ShieldStatus(
        id=str(card.get("shield_id") or ""), name=str(card.get("name") or ""), enabled=mode.get("enabled") is True,
        blocking=card.get("blocking") is True, tagline=str(card.get("tagline") or ""), beta=card.get("beta") is True,
        claims=_texts(card.get("claims")),
        options=tuple(models.ShieldOption(name=str(name), values=_texts(values))
                      for name, values in mode.items() if name not in MODE_FLAGS),
        problems=_texts(mode.get("problems")), sections=sections)


def _card_of(record: engine.models.ShieldStatus, page: str) -> dict[str, Any]:
    """The reduced *record* in the served card's shape (``shields_routes.card``), with the card's own *page* address;
    no chosen option (the view's record carries none)."""
    mode: dict[str, Any] = {"enabled": record.enabled}
    if record.problems:
        mode["problems"] = list(record.problems)
    return {"shield_id": record.id, "mode": mode, "blocking": record.blocking,
            "sections": [{"title": section.title, "help": section.help,
                          "rows": [dataclasses.asdict(row) for row in section.rows]} for section in record.sections],
            "name": record.name, "tagline": record.tagline, "beta": record.beta, "page": page,
            "claims": list(record.claims)}


def viewer_cards(cards: engine.viewer.JsonValue) -> list[dict[str, Any]]:
    """*cards* (``GET /api/shields``'s answer) with each card through ``engine.viewer.shield``; anything that is not a
    card is left out."""
    return [_card_of(engine.viewer.shield(_record_of(card)), str(card.get("page") or ""))
            for card in (cards if isinstance(cards, list) else []) if isinstance(card, dict)]


__all__ = ["MODE_FLAGS", "ROW_FIELDS", "viewer_cards"]
