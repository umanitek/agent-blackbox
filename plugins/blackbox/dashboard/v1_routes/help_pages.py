"""``/docs/errors/<code>``: the help page every error's ``doc_url`` names (engine SDK design §5.3).

Usage (``v1_routes.register``)::

    page(code)   # -> (200, html) for a code the engine or a client raises; (404, html) otherwise

The written page ``plugins/blackbox/docs/sdk/errors/<code>.md`` when there is one, else the engine's one-line
description (``engine.errors.DESCRIPTIONS``): no error's ``doc_url`` leads to a dead link, a client's own included. The page's text is
escaped and shown as written (no markdown renderer: nothing in a page can run). Only codes in
``engine.errors.HELP_CODES`` are looked up, so no request names a file.
"""

from __future__ import annotations

import html
from pathlib import Path

from ... import engine
from ...kernel.bounded_files import read_small_text

#: The largest written page served (a help page is a few paragraphs).
MAX_PAGE_BYTES = 64 * 1024
#: The written pages (one ``<code>.md`` each).
PAGES = Path(__file__).resolve().parents[2] / "docs" / "sdk" / "errors"
_SHELL = ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>"
          "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"></head>"
          "<body style=\"font:16px/1.6 system-ui,sans-serif;max-width:72ch;margin:2em auto;padding:0 1em\">"
          "<p><small>Blackbox engine error</small></p><h1><code>{code}</code></h1>{body}</body></html>")


def page(code: str) -> tuple[int, str]:
    """The help page of *code*: (status, html)."""
    if code not in engine.errors.HELP_CODES:
        return 404, _SHELL.format(title="Unknown error code", code=html.escape(code[:64]),
                                  body="<p>This is not a Blackbox error code.</p>")
    written = read_small_text(str(PAGES / f"{code}.md"), MAX_PAGE_BYTES, nofollow=True)
    body = (f"<pre style=\"white-space:pre-wrap\">{html.escape(written)}</pre>" if written
            else f"<p>{html.escape(engine.errors.DESCRIPTIONS.get(code, ''))}</p>")
    return 200, _SHELL.format(title=f"Blackbox error {code}", code=code, body=body)


__all__ = ["PAGES", "page"]
