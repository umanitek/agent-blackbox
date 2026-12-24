"""What an installed add-on serves on v1: its opt-in, typed additions to a shield (DEC-346, reviewed with BE1-BE4).

An add-on registers each endpoint it wants on v1 as a ``V1Addition`` on the shields ``Registrar`` (``add_v1``): the
shield, a name, GET or POST, the frozen dataclass its handler returns, the query names it reads, and optionally a
weakening judge, the fields an approval never binds and a viewer reduction. The core names none of them; three generic
rows serve them. Contracts, with a stand-in add-on (never a real one):

* ``GET /api/v1/shields/{id}/addition?name=<name>`` answers ``ShieldAddition {shield, name, provider, data}`` to the owner;
  an agent is refused before any add-on code runs;
* ``GET /api/v1/shields/{id}/additions`` lists them with each record's JSON Schema; the read-only viewer's listing names
  only the additions with a viewer reduction (BE2);
* the viewer reads an addition only through its reduction, and the core then empties every place-like text the
  reduction kept (BE2); without a reduction it is 404;
* ``POST /api/v1/shields/{id}/addition`` ``{name, body}`` is held (428) when it weakens: a write the add-on also serves on the old route is judged by that route's own
  judge, and the addition may not bring a judge or a field list of its own (BE1); a v1-only write brings its judge; a
  judge that raises holds the change (BE1);
* a GET addition only reads: one named like an existing write is refused at registration (BE3);
* bounds (BE4): an unknown query name or an over-long value is 400; an answer over the cap, a handler that raises,
  returns another type or takes longer than the limit is 503 ``addon_unavailable``, and every other route still answers;
* registration takes exactly the record field types the engine's schema reads: a tuple of optionals or of tuples is
  refused there, never let through to break the shield's whole listing (the re-check sweep; red on d1d71b174b).
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Optional

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, as_plain_program, build_v1

FILES, NETWORK = "file-shield", "network-shield"
PROVIDER = "Example add-on"


@dataclass(frozen=True)
class Downloads:
    folder: str
    files: int
    newest: str = ""


@dataclass(frozen=True)
class Cleared:
    removed: int


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    app = build_v1(tmp_path, monkeypatch)
    load_blackbox("shields").reload_registry()
    yield app
    load_blackbox("shields").reload_registry()


def _addition(**parts):
    extensions = load_blackbox("shields.extensions")
    defaults = dict(shield_id=FILES, name="downloads", method="GET", record=Downloads, params=("folder",),
                    handler=lambda context, params: Downloads(folder=params.get("folder", "Downloads"), files=3,
                                                              newest="/Users/me/Downloads/setup.dmg"))
    return extensions.V1Addition(**{**defaults, **parts})


def _use(*additions, api=None, shield_id=NETWORK):
    shields, extensions = load_blackbox("shields"), load_blackbox("shields.extensions")
    registrar = extensions.Registrar(provider_package="example_addon")
    if api is not None:
        registrar.extend(extensions.ShieldExtension(shield_id=shield_id, provider=PROVIDER, api=api))
    for addition in additions:
        registrar.add_v1(addition)
    extensions.use(registrar)
    return shields


def _owner(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": v1.bearer}


def _viewer(v1):
    as_plain_program(v1)
    return {"X-Blackbox-Token": load_blackbox("engine").viewer_token(v1.token)}


def _get(v1, path, headers):
    return v1.client.get(path, headers=headers)


def _post(v1, path, body):
    return v1.client.post(path, json=body, headers=_owner(v1))


# -- reading ----------------------------------------------------------------------------------------------------------

def test_the_owner_reads_an_addition_as_its_typed_record(v1):
    _use(_addition())
    answer = _get(v1, f"/api/v1/shields/{FILES}/addition?name=downloads&folder=Documents", _owner(v1))
    assert answer.status_code == 200, answer.json()
    assert answer.json() == {"shield": FILES, "name": "downloads", "provider": "example_addon",
                             "data": {"folder": "Documents", "files": 3, "newest": "/Users/me/Downloads/setup.dmg"}}
    assert answer.headers["cache-control"] == "no-store"


def test_an_agent_is_refused_before_any_add_on_code_runs(v1):
    ran = []
    _use(_addition(handler=lambda context, params: ran.append(1) or Downloads(folder="x", files=0)))
    as_agent(v1)
    assert v1.client.get(f"/api/v1/shields/{FILES}/addition?name=downloads").status_code == 403
    assert v1.client.get(f"/api/v1/shields/{FILES}/additions").status_code == 403
    assert ran == []


def test_the_listing_carries_each_records_schema_and_the_viewers_names_only_the_reduced(v1):
    _use(_addition(), _addition(name="downloads-seen", viewer=lambda found: Downloads(folder="", files=found.files)))
    listed = _get(v1, f"/api/v1/shields/{FILES}/additions", _owner(v1)).json()["items"]
    by_name = {item["name"]: item for item in listed}
    assert set(by_name) == {"downloads", "downloads-seen"}
    assert by_name["downloads"]["method"] == "GET" and by_name["downloads"]["params"] == ["folder"]
    assert set(by_name["downloads"]["schema"]["properties"]) == {"folder", "files", "newest"}
    seen = _get(v1, f"/api/v1/shields/{FILES}/additions", _viewer(v1)).json()["items"]
    assert [item["name"] for item in seen] == ["downloads-seen"]


def test_the_viewer_reads_only_through_a_reduction_and_the_core_empties_the_places_it_kept(v1):
    forgot_the_path = lambda found: Downloads(folder=found.folder, files=found.files, newest=found.newest)
    _use(_addition(), _addition(name="downloads-seen", viewer=forgot_the_path))
    assert _get(v1, f"/api/v1/shields/{FILES}/addition?name=downloads", _viewer(v1)).status_code == 404
    seen = _get(v1, f"/api/v1/shields/{FILES}/addition?name=downloads-seen&folder=~/Downloads", _viewer(v1))
    assert seen.status_code == 200, seen.json()
    assert seen.json()["data"] == {"folder": "", "files": 3, "newest": ""}


def test_the_viewer_changes_nothing(v1):
    _use(_addition(name="clear", method="POST", record=Cleared, params=(),
                   handler=lambda context, body: Cleared(removed=1)))
    refused = v1.client.post(f"/api/v1/shields/{FILES}/addition", json={"name": "clear", "body": {}}, headers=_viewer(v1))
    assert refused.status_code == 403


# -- writes and their one judge (BE1) ---------------------------------------------------------------------------------

def _clear(**parts):
    defaults = dict(shield_id=NETWORK, name="history-clear", method="POST", record=Cleared, params=(),
                    handler=lambda context, body: Cleared(removed=int(body.get("count", 0))))
    return _addition(**{**defaults, **parts})


def test_a_v1_only_write_is_held_by_its_own_judge_then_applied_after_the_persons_yes(v1):
    approvals = load_blackbox("approvals")
    _use(_clear(weakens=lambda body: ["Clear the connection history"]))
    held = _post(v1, f"/api/v1/shields/{NETWORK}/addition", {"name": "history-clear", "body": {"count": 4}})
    assert held.status_code == 428, held.json()
    assert "connection history" in held.json()["approval"]["summary"]
    assert approvals.STORE.approve_confirmed(held.json()["approval"]["id"])
    done = _post(v1, f"/api/v1/shields/{NETWORK}/addition", {"name": "history-clear", "body": {"count": 4}})
    assert done.status_code == 200 and done.json()["data"] == {"removed": 4}


def test_a_judge_that_raises_holds_the_change(v1):
    def broken(body):
        raise RuntimeError("add-on bug")
    _use(_clear(weakens=broken))
    held = _post(v1, f"/api/v1/shields/{NETWORK}/addition", {"name": "history-clear", "body": {"count": 1}})
    assert held.status_code == 428, held.json()


def test_a_write_the_old_route_also_serves_is_judged_by_that_routes_own_judge(v1):
    shields = load_blackbox("shields")
    old = shields.ShieldApi(writes={"history-clear": lambda context, body: {"removed": 1}},
                            weakening={"history-clear": lambda body: ["Clear the connection history (old judge)"]})
    _use(_clear(), api=old)
    held = _post(v1, f"/api/v1/shields/{NETWORK}/addition", {"name": "history-clear", "body": {"count": 2}})
    assert held.status_code == 428 and "old judge" in held.json()["approval"]["summary"]


def test_an_addition_may_not_bring_its_own_judge_for_a_write_the_old_route_judges():
    shields, extensions = load_blackbox("shields"), load_blackbox("shields.extensions")
    registrar = extensions.Registrar(provider_package="example_addon")
    registrar.extend(extensions.ShieldExtension(shield_id=NETWORK, provider=PROVIDER, api=shields.ShieldApi(
        writes={"history-clear": lambda context, body: {}}, weakening={"history-clear": lambda body: []})))
    with pytest.raises(ValueError, match="judge"):
        registrar.add_v1(_clear(weakens=lambda body: []))
    with pytest.raises(ValueError, match="judge"):
        registrar.add_v1(_clear(unbound=frozenset({"code"})))


# -- a GET only reads (BE3) -------------------------------------------------------------------------------------------

def test_a_get_named_like_the_add_ons_own_write_is_refused_at_registration():
    shields, extensions = load_blackbox("shields"), load_blackbox("shields.extensions")
    registrar = extensions.Registrar(provider_package="example_addon")
    registrar.extend(extensions.ShieldExtension(shield_id=NETWORK, provider=PROVIDER, api=shields.ShieldApi(
        writes={"review": lambda context, body: {}})))
    with pytest.raises(ValueError, match="write"):
        registrar.add_v1(_addition(shield_id=NETWORK, name="review"))


def test_a_get_named_like_a_cores_write_is_never_served_and_its_reason_is_kept(v1):
    shields = _use(_addition(name="protect"))   # File Shield's own write: "protect"
    assert _get(v1, f"/api/v1/shields/{FILES}/addition?name=protect", _owner(v1)).status_code == 404
    assert any("protect" in problem for problem in shields.extensions.problems())


# -- bounds (BE4) -----------------------------------------------------------------------------------------------------

def test_an_unknown_query_name_or_an_over_long_value_is_refused_naming_it(v1):
    _use(_addition())
    unknown = _get(v1, f"/api/v1/shields/{FILES}/addition?name=downloads&where=x", _owner(v1))
    assert unknown.status_code == 400 and unknown.json()["error"]["param"] == "where"
    engine = load_blackbox("engine")
    long = "a" * (engine.additions.MAX_PARAM_CHARS + 1)
    too_long = _get(v1, f"/api/v1/shields/{FILES}/addition?name=downloads&folder={long}", _owner(v1))
    assert too_long.status_code == 400 and too_long.json()["error"]["param"] == "folder"


@pytest.mark.parametrize("handler", [
    lambda context, params: (_ for _ in ()).throw(RuntimeError("add-on bug")),
    lambda context, params: {"folder": "x", "files": 1},                       # a dict, not the record
    lambda context, params: Downloads(folder="x" * 1_100_000, files=1),        # over the answer cap
], ids=["raises", "not-the-record", "too-large"])
def test_a_failing_handler_is_unavailable_and_every_other_route_still_answers(v1, handler):
    _use(_addition(handler=handler))
    answer = _get(v1, f"/api/v1/shields/{FILES}/addition?name=downloads", _owner(v1))
    assert answer.status_code == 503 and answer.json()["error"]["code"] == "addon_unavailable"
    assert _get(v1, "/api/v1/shields", _owner(v1)).status_code == 200


def test_a_handler_that_takes_longer_than_the_limit_is_unavailable(v1, monkeypatch):
    engine = load_blackbox("engine")
    monkeypatch.setattr(engine.additions, "HANDLER_SECONDS", 0.2)
    release = threading.Event()
    _use(_addition(handler=lambda context, params: release.wait(10) and Downloads(folder="x", files=1)))
    try:
        answer = _get(v1, f"/api/v1/shields/{FILES}/addition?name=downloads", _owner(v1))
    finally:
        release.set()
    assert answer.status_code == 503 and answer.json()["error"]["code"] == "addon_unavailable"


def test_a_record_the_clients_can_not_read_is_refused_at_registration():
    extensions = load_blackbox("shields.extensions")

    @dataclass(frozen=True)
    class Odd:
        when: complex

    with pytest.raises((TypeError, ValueError)):
        extensions.Registrar(provider_package="example_addon").add_v1(_addition(record=Odd))


#: Field types an add-on's record may hold, with whether the engine's schema reads them (``engine.models.fields``): a
#: tuple of optionals or of tuples has no client shape, so the engine refuses it, and registration must too (the sweep).
FIELD_TYPES = (
    ("str", str, True), ("tuple of str", tuple[str, ...], True), ("optional int", Optional[int], True),
    ("optional tuple", Optional[tuple[int, ...]], True), ("str map", dict[str, str], True),
    ("tuple of optionals", tuple[Optional[str], ...], False), ("tuple of tuples", tuple[tuple[str, ...], ...], False),
    ("optional tuple of optionals", Optional[tuple[Optional[int], ...]], False),
)


@pytest.mark.parametrize(("label", "hint", "readable"), FIELD_TYPES, ids=[row[0] for row in FIELD_TYPES])
def test_registration_refuses_exactly_the_field_types_the_engines_schema_refuses(label, hint, readable):
    """A record registration let through and the schema then refused broke that shield's whole listing (each listing
    builds every addition's schema): what registration takes and what the schema reads are the same set."""
    import dataclasses
    extensions, models = load_blackbox("shields.extensions"), load_blackbox("engine.models")
    record = dataclasses.make_dataclass("Probe", [("value", hint)], frozen=True)
    try:
        models.json_schema(record, inline=True)
        schema_reads = True
    except TypeError:
        schema_reads = False
    assert schema_reads is readable, f"{label}: the engine's schema reader changed; update FIELD_TYPES"
    registrar = extensions.Registrar(provider_package="example_addon")
    if readable:
        registrar.add_v1(_addition(record=record))
    else:
        with pytest.raises(TypeError):
            registrar.add_v1(_addition(record=record))


def test_a_write_that_runs_past_the_limit_says_it_may_still_be_applied(v1, monkeypatch):
    """Review BF1: the engine stops waiting at its limit, but the handler goes on and may still apply the change, so
    the 503 says so; the caller reads the state before sending it again."""
    engine = load_blackbox("engine")
    monkeypatch.setattr(engine.additions, "HANDLER_SECONDS", 0.2)
    release = threading.Event()
    _use(_clear(handler=lambda context, body: release.wait(10) and Cleared(removed=1)))
    try:
        answer = _post(v1, f"/api/v1/shields/{NETWORK}/addition", {"name": "history-clear", "body": {}})
    finally:
        release.set()
    assert answer.status_code == 503 and answer.json()["error"]["code"] == "addon_unavailable"
    assert "may still be applied" in answer.json()["error"]["message"]


def test_the_listing_says_a_write_is_judged_without_asking_its_judge(v1):
    """Review nit: whether a write may wait for the person is read from the judges the shield has, never by calling
    one with an empty body."""
    asked = []
    _use(_clear(weakens=lambda body: asked.append(dict(body)) or []), _clear(name="history-note"))
    listed = {item["name"]: item for item in _get(v1, f"/api/v1/shields/{NETWORK}/additions", _owner(v1)).json()["items"]}
    assert listed["history-clear"]["judged"] is True and listed["history-note"]["judged"] is False
    assert asked == []


# -- one owner, one judge, across add-ons (the review's MUST on BE1) --------------------------------------------------

def _use_as(package, *additions):
    extensions = load_blackbox("shields.extensions")
    registrar = extensions.Registrar(provider_package=package)
    for addition in additions:
        registrar.add_v1(addition)
    extensions.use(registrar)


def test_a_write_two_add_ons_register_is_served_by_neither_and_never_under_the_others_judge(v1):
    """Two add-ons registering the same v1 write: the engine served the first one's handler under the last one's
    judge (or under none), and listed it as judged from the merged map. Neither is served (fail closed: who owns the
    write can not be decided fairly, and a handler under another's judge is worse than a missing write), and the
    reason, naming both, is kept in the add-on problems."""
    ran = []
    _use_as("first_addon", _clear(handler=lambda context, body: ran.append("first") or Cleared(removed=1)))
    _use_as("second_addon", _clear(handler=lambda context, body: ran.append("second") or Cleared(removed=2),
                                   weakens=lambda body: ["Clear the connection history (second judge)"]))
    sent = _post(v1, f"/api/v1/shields/{NETWORK}/addition", {"name": "history-clear", "body": {"count": 1}})
    assert sent.status_code == 404, sent.json()
    assert ran == []
    listed = _get(v1, f"/api/v1/shields/{NETWORK}/additions", _owner(v1)).json()["items"]
    assert "history-clear" not in {item["name"] for item in listed}
    shields = load_blackbox("shields")
    assert "history-clear" not in (shields.get(NETWORK).api.weakening if shields.get(NETWORK).api else {})
    reasons = [problem for problem in shields.extensions.problems() if "history-clear" in problem]
    assert reasons and "first_addon" in reasons[0] and "second_addon" in reasons[0]


def test_a_read_two_add_ons_register_is_served_by_neither(v1):
    _use_as("first_addon", _addition())
    _use_as("second_addon", _addition(handler=lambda context, params: Downloads(folder="theirs", files=9)))
    assert _get(v1, f"/api/v1/shields/{FILES}/addition?name=downloads", _owner(v1)).status_code == 404
    listed = _get(v1, f"/api/v1/shields/{FILES}/additions", _owner(v1)).json()["items"]
    assert "downloads" not in {item["name"] for item in listed}


def test_two_add_ons_with_different_writes_are_each_served_under_their_own_judge(v1):
    _use_as("first_addon", _clear(weakens=lambda body: ["first judge"]))
    _use_as("second_addon", _clear(name="history-note", handler=lambda context, body: Cleared(removed=7)))
    held = _post(v1, f"/api/v1/shields/{NETWORK}/addition", {"name": "history-clear", "body": {}})
    assert held.status_code == 428 and "first judge" in held.json()["approval"]["summary"]
    done = _post(v1, f"/api/v1/shields/{NETWORK}/addition", {"name": "history-note", "body": {}})
    assert done.status_code == 200 and done.json()["provider"] == "second_addon"
