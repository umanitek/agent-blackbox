"""Every engine SDK list read and list-answering change keeps every record, in both clients (the tracker of every
call's "Robustness gaps", misc/qa/sdk-real/CALLS.md, 2026-12-25: 13 calls with no page or limit test).

A list read that takes no limit or cursor (``agents.coverage``, ``shields.list``, …) gets a Page; when the engine's
answer has more records than one page, the Page must reach every record exactly once (``next_page()`` /
``iter_all()``, ``nextPage()`` / ``iterAll()``), or say it can not (``PageNotFollowable``), never stop at the first page
as if that were all. The FakeEngine here pages these operations by cursor (two records a page, five in all) where the
engine answers them whole, so following is what is proven; the engine's own answers are held by their route tests.

``shields.network.blocked(limit)`` pages on the engine itself (test_blackbox_dashboard_v1_network_blocks): limit=1
of three gives one name and a Page that says more remain, and following it reads the rest.

A change whose answer is a list (``shields.files.add``, ``shields.network.accept_list_size``) holds every item in its
Change's value (more than one page of them), and a list answer that carries a cursor says it can not be followed
(``PageNotFollowable``), never None: a change is never asked again to read more.

The Python client and the TypeScript one (through one tsx script, on the same FakeEngine) are held to the same table.
"""

from __future__ import annotations

import json
import shutil
import subprocess

import pytest

from tests.plugins._blackbox_every_call import CALLS, REPO, SDK, camel, make, ts_arguments

from blackbox.pages import PageNotFollowable
from blackbox.testing import FakeEngine
from blackbox.testing import defaults

#: The list reads that take no limit or cursor (gap A) and the one that takes a limit (gap B), by the SDK's name.
LISTS = ("agents.coverage", "agents.profiles", "agents.unprotected", "approvals.list", "permissions.asks.held_back",
         "shields.list", "shields.events", "shields.additions", "shields.files.list", "shields.network.lists",
         "shields.network.blocked")
#: The changes whose answer is a list (gap C).
CHANGES = ("shields.files.add", "shields.network.accept_list_size")
#: Records in all, and on each page the fake serves.
RECORDS, PER_PAGE = 5, 2
TSX = str(REPO / "node_modules/.bin/tsx") if (REPO / "node_modules/.bin/tsx").exists() else shutil.which("tsx")


def _item(operation: str) -> dict:
    example = defaults.example(operation)
    items = example.get("items") if isinstance(example, dict) else None
    return dict(items[0]) if items else {}


@pytest.fixture(scope="module")
def fake():
    """A FakeEngine that serves each list of :data:`LISTS` :data:`PER_PAGE` records a page, :data:`RECORDS` in all, and
    records every cursor asked of it."""
    with FakeEngine() as engine:
        engine.asked = {}
        served = engine._serve
        paged = {CALLS[path]["op"] for path in LISTS}

        def serve(route, ident, query, body):
            if route.operation not in paged:
                return served(route, ident, query, body)
            cursor = query.get("cursor", "")
            engine.asked.setdefault(route.operation, []).append(cursor)
            start = int(cursor or 0)
            end = start + PER_PAGE
            return {"items": [_item(route.operation)] * len(range(start, min(end, RECORDS))),
                    "next_cursor": str(end) if end < RECORDS else None}

        engine._serve = serve
        yield engine


def _paged_answer(engine: FakeEngine, operation: str, *, cursor: object) -> None:
    """*operation* (a change) answers :data:`RECORDS` items, with *cursor* as its next_cursor."""
    engine.answer(operation, {"items": [_item(operation)] * RECORDS, "next_cursor": cursor})


@pytest.mark.parametrize("path", LISTS)
def test_a_python_list_read_reaches_every_record_once_or_says_it_can_not(fake, path):
    operation = CALLS[path]["op"]
    fake.asked.pop(operation, None)
    page = make(fake.connect(), path, dict(CALLS[path]))
    try:
        records = list(page.iter_all())
    except PageNotFollowable:
        return   # the call says it can not follow: allowed, and said
    assert len(records) == RECORDS, f"{path}: {len(records)} of {RECORDS} records (a first page taken as the whole list)"
    assert fake.asked[operation] == ["", "2", "4"], f"{path} asked {fake.asked[operation]}: a page twice or one skipped"


@pytest.mark.parametrize("path", CHANGES)
def test_a_python_change_answering_a_list_holds_every_item_or_says_it_can_not_be_followed(fake, path):
    operation = CALLS[path]["op"]
    _paged_answer(fake, operation, cursor=None)
    change = make(fake.connect(), path, dict(CALLS[path]))
    assert change.applied and len(change.value.items) == RECORDS and change.value.next_page() is None
    _paged_answer(fake, operation, cursor="2")
    change = make(fake.connect(), path, dict(CALLS[path]))
    with pytest.raises(PageNotFollowable):   # never None: None would read as "that was every item"
        change.value.next_page()


HARNESS = r"""
import { connect, PageNotFollowable } from "%(src)s/index.ts";
const lists = %(lists)s, changes = %(changes)s, home = %(home)s;
const camel = (p) => p.split(".").map((part) => part.replace(/_([a-z])/g, (_, c) => c.toUpperCase())).join(".");
const bb = await connect({ home, readRetries: 0 });
function at(p) {
  let holder = bb, found = bb;
  for (const part of camel(p).split(".")) { holder = found; found = found?.[part]; }
  return [holder, found];
}
const out = { lists: {}, changes: {} };
for (const [p, args] of Object.entries(lists)) {
  const [holder, method] = at(p);
  try {
    const page = await method.apply(holder, args);
    let count = 0;
    for await (const _ of page.iterAll()) count += 1;
    out.lists[p] = ["followed", count];
  } catch (error) {
    out.lists[p] = error instanceof PageNotFollowable ? ["not-followable", 0] : ["error", String(error?.message ?? error)];
  }
}
for (const [p, args] of Object.entries(changes)) {
  const [holder, method] = at(p);
  try {
    const change = await method.apply(holder, args);
    let next = "none";
    try { next = (await change.value.nextPage()) === null ? "none" : "page"; }
    catch (error) { next = error instanceof PageNotFollowable ? "not-followable" : "error: " + error?.message; }
    out.changes[p] = [change.applied, change.value.items.length, next];
  } catch (error) { out.changes[p] = ["error", String(error?.message ?? error)]; }
}
process.stdout.write(JSON.stringify(out));
"""


def _typescript(fake: FakeEngine, tmp_path) -> dict:
    script = tmp_path / "pages.mts"
    script.write_text(HARNESS % {"src": (SDK / "typescript" / "src").as_uri(), "home": json.dumps(str(fake.home)),
                                 "lists": json.dumps({path: ts_arguments(path, dict(CALLS[path])) for path in LISTS}),
                                 "changes": json.dumps({path: ts_arguments(path, dict(CALLS[path])) for path in CHANGES})},
                      encoding="utf-8")
    done = subprocess.run([TSX, str(script)], capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout)


@pytest.mark.skipif(TSX is None, reason="tsx runs the SDK's TypeScript (npm install in the main checkout)")
def test_the_typescript_client_reaches_every_record_once_and_holds_every_item(fake, tmp_path):
    for path in LISTS:
        fake.asked.pop(CALLS[path]["op"], None)
    for path in CHANGES:   # a whole list first; the cursor case is the next run's
        _paged_answer(fake, CALLS[path]["op"], cursor=None)
    whole = _typescript(fake, tmp_path)
    for path in LISTS:
        assert whole["lists"][path] in (["followed", RECORDS], ["not-followable", 0]), (camel(path), whole["lists"][path])
        if whole["lists"][path][0] == "followed":
            assert fake.asked[CALLS[path]["op"]] == ["", "2", "4"], (camel(path), fake.asked[CALLS[path]["op"]])
    for path in CHANGES:
        assert whole["changes"][path] == [True, RECORDS, "none"], (camel(path), whole["changes"][path])
    for path in CHANGES:
        _paged_answer(fake, CALLS[path]["op"], cursor="2")
    cursored = _typescript(fake, tmp_path)
    for path in CHANGES:
        assert cursored["changes"][path] == [True, RECORDS, "not-followable"], (camel(path), cursored["changes"][path])
