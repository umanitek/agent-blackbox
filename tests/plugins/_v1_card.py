"""The permissions card's v1 answers, built from a REAL File Shield ``permissions`` view through the engine's own
mapping (engine SDK A2, DEC-302): what the page reads since the card moved onto v1. For the page render harnesses
(``security_page_render.mjs``, ``files_page_render.mjs``), whose fixtures are real answers.

Usage::

    from _v1_card import CATALOGUE, card_answers
    fixture = {"answers": card_answers(view)}          # catalogue + empty asks pages
    fixture["post"] = {"/api/v1/permissions/clear": [200, catalogue_answer(view)]}
"""

from __future__ import annotations

import dataclasses

CATALOGUE, ASKS, HELD_BACK = "/api/v1/permissions/catalogue", "/api/v1/asks", "/api/v1/asks/held-back"
EMPTY_PAGE = {"items": [], "next_cursor": None}


def catalogue_answer(view: dict) -> dict:
    """The v1 catalogue answer for File Shield's *view*, as the engine maps it (``readings.catalogue_record``)."""
    from plugins.blackbox.engine import readings
    return dataclasses.asdict(readings.catalogue_record(view))


def asks_answers(requests_view: dict) -> list:
    """The v1 asks and held-back pages for File Shield's ``permission-requests`` *requests_view*, as the engine maps
    them (``shields.front.OpenAsk`` into ``engine.asks``)."""
    from plugins.blackbox import engine
    from plugins.blackbox.shields import front
    asks = [dataclasses.asdict(engine.asks._ask(front.OpenAsk.of(row))) for row in requests_view.get("requests") or ()]
    held = [{"agent": row.get("agent") or "", "instance": row.get("instance") or "", "capability": row["permission"],
             "asked": int(row.get("asked") or 0), "until": float(row.get("until") or 0), "text": row.get("text") or ""}
            for row in requests_view.get("held_back") or ()]
    return [[ASKS, {"items": asks, "next_cursor": None}], [HELD_BACK, {"items": held, "next_cursor": None}]]


def card_answers(view: dict) -> list:
    """The page's v1 reads for *view*: the catalogue, and no open or held-back asks."""
    return [[CATALOGUE, catalogue_answer(view)], [ASKS, EMPTY_PAGE], [HELD_BACK, EMPTY_PAGE]]
