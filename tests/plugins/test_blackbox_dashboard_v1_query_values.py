"""The numbers a v1 caller writes in a request's query, on the real dashboard app. Contracts:

* a page cursor is ASCII digits (an offset or a sequence a previous page answered) or absent: anything else — a
  superscript digit ``²`` that ``str.isdigit`` accepts and ``int`` refuses, a word, a sign — is a 400
  ``invalid_request`` naming ``cursor`` with the error envelope, on every list route that pages by offset, never a
  bare 500;
* a cursor of more digits than ``int`` reads (4,300) is still answered (past every page), never a 500;
* a valid cursor still pages as before.

* every integer or number a v1 GET route reads from its query (the contract's own list), a v1 events cursor's
  sequence (served to agents) and a process id, v1's or the dashboard's own, is ASCII digits or an ASCII finite
  number: ``²``, another script's digits, a word, ``nan``, ``inf`` and a sign are a 400 naming the parameter, and
  an integer parameter refuses a fraction too; never a 500 and never read as something else (``kernel.query_values``).

Code-quality review of the engine SDK line, engine MUST 3; the re-check sweep's item 2 (red on d1d71b174b).
"""

from __future__ import annotations

import pytest

from _v1_app import as_plain_program, build_v1

#: Every v1 list route whose cursor is an offset or a sequence number (the live view's with a wait, which reads it too).
CURSOR_ROUTES = (
    "/api/v1/findings",
    "/api/v1/activity",
    "/api/v1/agents/instances/codex:0123456789abcdef/actions",
    "/api/v1/agents/instances?state=live&wait=0.01",
    "/api/v1/settings/history/export",
    "/api/v1/shields/file-shield/changes",
)
#: Cursors no page ever answered: a non-ASCII digit, a word, a sign, a fraction.
BAD_CURSORS = ("²", "٣", "abc", "-1", "1.5")
#: A cursor of more digits than ``int()`` reads (4,300 by default).
LONG_CURSOR = "9" * 5000


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


def _get(v1, path, **query):
    """The owner's GET; a handler's exception is answered as the app answers it (a 500), never raised into the test."""
    as_plain_program(v1)
    from fastapi.testclient import TestClient
    client = TestClient(v1.app, base_url=str(v1.client.base_url), raise_server_exceptions=False)
    return client.get(path, headers={"X-Blackbox-Token": v1.bearer}, params=query)


@pytest.mark.parametrize("path", CURSOR_ROUTES)
@pytest.mark.parametrize("cursor", BAD_CURSORS)
def test_a_cursor_that_is_not_ascii_digits_is_a_400_naming_the_cursor(v1, path, cursor):
    answer = _get(v1, path, cursor=cursor)
    assert answer.status_code == 400, (answer.status_code, answer.text)
    error = answer.json()["error"]
    assert (error["code"], error["param"]) == ("invalid_request", "cursor"), error


@pytest.mark.parametrize("path", ("/api/v1/findings", "/api/v1/activity", "/api/v1/settings/history/export"))
def test_a_cursor_of_ascii_digits_still_pages(v1, path):
    assert _get(v1, path, cursor="0").status_code == 200
    assert _get(v1, path, cursor="40").status_code == 200


@pytest.mark.parametrize("path", [path for path in CURSOR_ROUTES if "wait=" not in path])
def test_a_cursor_longer_than_int_reads_is_answered_never_a_500(v1, path):
    """Past every page: an empty page (or the route's own not-found), in the envelope when it is an error."""
    answer = _get(v1, path, cursor=LONG_CURSOR)
    assert answer.status_code in (200, 404), (answer.status_code, answer.text)
    if answer.status_code == 200:
        assert answer.json()["items"] == []


# -- every number a v1 GET reads from its query, from the contract itself (the re-check sweep) ----------------------
def _numeric_params() -> list[tuple[str, str, str]]:
    """(path, name, kind) for every integer or number query parameter of every v1 GET route the contract names."""
    from plugins.blackbox.engine.contract import ROUTES
    return sorted({(route.path.replace("{id}", "codex:0123456789abcdef"), param.name, param.kind)
                   for route in ROUTES if route.method == "GET"
                   for param in route.params if param.kind in ("integer", "number")})


#: Numbers no caller writes: a superscript ``str.isdigit`` accepts and ``int`` refuses, another script's digit that
#: ``float`` reads as 3, a word, the floats that parse but are not finite, and a sign (every v1 number is a count, a
#: wait or an epoch time: none is negative).
BAD_NUMBERS = ("²", "٣", "abc", "nan", "inf", "-1")
#: What an integer parameter also refuses: a fraction (``int(float(...))`` once read 1.5 as 1).
BAD_INTEGERS = ("1.5",)


def _bad_values() -> list[tuple[str, str, str, str]]:
    return [(path, name, kind, value) for path, name, kind in _numeric_params()
            for value in BAD_NUMBERS + (BAD_INTEGERS if kind == "integer" else ())]


@pytest.mark.parametrize(("path", "name", "kind", "value"), _bad_values(), ids=lambda value: str(value))
def test_every_numeric_query_value_that_is_not_an_ascii_number_is_a_400_naming_it(v1, path, name, kind, value):
    answer = _get(v1, path, **{name: value})
    assert answer.status_code == 400, (path, name, value, answer.status_code, answer.text[:300])
    error = answer.json()["error"]
    assert (error["code"], error["param"]) == ("invalid_request", name), error


@pytest.mark.parametrize("cursor", ["e1.²", "e1.٣", "e1.abc", "e1.-1"])
def test_an_events_cursor_whose_sequence_is_not_ascii_digits_is_a_400_naming_the_cursor(v1, cursor):
    """Served to agents too: ``"²".isdigit()`` let a superscript reach ``int`` in the event log, a 500 for any agent."""
    answer = _get(v1, "/api/v1/events", cursor=cursor)
    assert answer.status_code == 400, (answer.status_code, answer.text[:300])
    assert answer.json()["error"]["param"] == "cursor"


def test_an_events_cursor_a_page_answered_still_reads(v1):
    head = _get(v1, "/api/v1/events", cursor="now")
    assert head.status_code == 200
    assert _get(v1, "/api/v1/events", cursor=head.json()["next_cursor"]).status_code == 200


@pytest.mark.parametrize("ident", ["²", "٣", "abc"])
def test_a_process_id_that_is_not_ascii_digits_is_a_400(v1, ident):
    assert _get(v1, f"/api/v1/agents/processes/{ident}").status_code == 400


@pytest.mark.parametrize("route", ["/api/agent-instances/by-pid", "/api/agent-instances/process"])
@pytest.mark.parametrize("pid", ["²", "٣", "abc"])
def test_the_dashboards_own_pid_reads_refuse_a_pid_that_is_not_ascii_digits(v1, route, pid):
    from fastapi.testclient import TestClient
    from _dashboard_token import dashboard_client
    from plugins.blackbox.dashboard import server
    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")
    plain = TestClient(client.app, base_url="http://127.0.0.1", raise_server_exceptions=False, headers=dict(client.headers))
    assert plain.get(route, params={"pid": pid}).status_code == 400
