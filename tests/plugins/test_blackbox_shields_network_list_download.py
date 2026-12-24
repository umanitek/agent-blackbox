"""A chosen public list that downloads nothing is never read as on (BB-092): a fresh install whose list answers
404 says on Network Shield's card and in ``blackbox status`` that the list could not be downloaded and blocks
nothing; once a download works the row counts its names. An integration check (`-m integration`) proves each shipped list still downloads."""

from __future__ import annotations

import email.message
import io
import urllib.error

import pytest

from plugins.blackbox.shields.network import mode as network_mode, status
from plugins.blackbox.shields.network.protect import blocklists, enforcer_status


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    monkeypatch.setattr(blocklists, "_memory", {})
    monkeypatch.setattr(enforcer_status.system_helper, "installed", lambda: False)
    return tmp_path


def _pack():
    return next(pack for pack in network_mode.list_packs() if pack.id == "hagezi-multi")


class _Answer(io.BytesIO):
    """A 200 answer with its content type."""

    def __init__(self, body: bytes, content_type: str) -> None:
        super().__init__(body)
        self.headers = email.message.Message()
        self.headers["Content-Type"] = content_type


def _answer(monkeypatch, body: bytes | None, content_type: str = "text/plain; charset=utf-8") -> None:
    def opened(request, timeout):
        if body is None:
            raise urllib.error.HTTPError(request.full_url, 404, "Not Found", {}, io.BytesIO(b""))
        return _Answer(body, content_type)
    monkeypatch.setattr(blocklists._OPENER, "open", opened)


def _list_rows(mode) -> list:
    return [row for section in status.build(mode).sections for row in section.rows if _pack().name in row.text]


def test_a_list_that_answers_404_is_never_read_as_on(monkeypatch):
    _answer(monkeypatch, None)
    assert blocklists.domains(_pack()) == frozenset()
    rows = _list_rows(network_mode.build(enabled=True, lists=("hagezi-multi",)))
    assert len(rows) == 1 and rows[0].state == "warn" and rows[0].state != "active"
    assert "could not be downloaded" in rows[0].text and "blocks nothing" in rows[0].text and "404" in rows[0].sub


def test_once_it_downloads_its_row_counts_its_names(monkeypatch):
    monkeypatch.setattr(blocklists, "MIN_LIST_NAMES", 2)
    _answer(monkeypatch, None)
    blocklists.domains(_pack())
    _answer(monkeypatch, b"# list\nads.example.com\ntrack.example.net\n")
    monkeypatch.setattr(blocklists, "_memory", {})
    blocklists._cache_path(_pack()).unlink(missing_ok=True)
    assert blocklists.domains(_pack()) == frozenset({"ads.example.com", "track.example.net"})
    rows = _list_rows(network_mode.build(enabled=True, lists=("hagezi-multi",)))
    assert rows[0].state == "active" and "2 names" in rows[0].text and "could not" not in rows[0].text


def test_a_list_not_chosen_has_no_row(monkeypatch):
    _answer(monkeypatch, None)
    assert _list_rows(network_mode.build(enabled=True, lists=())) == []


def test_blackbox_status_says_it_loudly(monkeypatch, capsys):
    from plugins.blackbox import cli
    _answer(monkeypatch, None)
    blocklists.domains(_pack())
    from plugins.blackbox.kernel import config as config_mod
    stored = {"mode": "block", "shields": {"network-shield": {"enabled": True, "lists": ["hagezi-multi"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: stored)
    cli._print_shield_warnings()
    said = capsys.readouterr().out
    assert "!!" in said and "could not be downloaded" in said and _pack().name in said


@pytest.mark.integration   # reaches the list hosts: excluded by default
@pytest.mark.parametrize("pack", [pack for pack in network_mode.list_packs() if pack.status == "supported"], ids=lambda pack: pack.id)
def test_every_shipped_list_still_downloads_names(pack):
    blocklists._memory.clear()
    assert len(blocklists.domains(pack)) > 1000, f"{pack.id} downloads nothing from its url"


# ------------------------------------------------------------------ a download that is no list never replaces one

def _names(count: int) -> bytes:
    return "".join(f"host{index}.example.com\n" for index in range(count)).encode()


def _good_copy(monkeypatch, count: int) -> None:
    _answer(monkeypatch, _names(count))
    assert len(blocklists.domains(_pack())) == count
    monkeypatch.setattr(blocklists, "_memory", {})
    blocklists._cache_path(_pack()).touch()
    import os
    os.utime(blocklists._cache_path(_pack()), (0, 0))   # stale: the next read downloads again


@pytest.mark.parametrize("body, content_type, why", [
    (b"<html><body>Sign in to the Wi-Fi<br>portal.example.com</body></html>", "text/html", "a web page"),
    (b"portal.example.com\n", "text/plain", "1 names"),
    (_names(1500), "text/html; charset=utf-8", "a web page"),
], ids=["captive-portal", "one-name", "html-with-names"])
def test_a_download_that_is_no_list_keeps_the_good_copy(monkeypatch, body, content_type, why):
    _good_copy(monkeypatch, 4000)
    _answer(monkeypatch, body, content_type)
    assert len(blocklists.domains(_pack())) == 4000, "the last good copy stays in force"
    assert why in blocklists._failed_path(_pack()).read_text(encoding="utf-8")


def test_a_list_far_smaller_than_the_last_good_one_is_refused(monkeypatch):
    _good_copy(monkeypatch, 5000)
    _answer(monkeypatch, _names(2400))   # under half of 5000
    assert len(blocklists.domains(_pack())) == 5000
    _answer(monkeypatch, _names(2600))   # a real list may shrink a little
    monkeypatch.setattr(blocklists, "_memory", {})
    import os
    os.utime(blocklists._cache_path(_pack()), (0, 0))
    assert len(blocklists.domains(_pack())) == 2600 and not blocklists._failed_path(_pack()).exists()


def test_a_fresh_install_needs_the_minimum_too(monkeypatch):
    _answer(monkeypatch, _names(999))
    assert blocklists.domains(_pack()) == frozenset()
    row = _list_rows(network_mode.build(enabled=True, lists=("hagezi-multi",)))[0]
    assert row.state == "warn" and "999 names" in row.sub


# ------------------------------------------------------------------ a refused download beside a good copy

def _refused_shrink(monkeypatch) -> None:
    _good_copy(monkeypatch, 5000)
    _answer(monkeypatch, _names(2000))   # under half: refused, the 5000 stay
    assert len(blocklists.domains(_pack())) == 5000


def test_a_refused_download_beside_a_good_copy_is_a_warning(monkeypatch):
    _refused_shrink(monkeypatch)
    now = blocklists.state(_pack())
    assert now.names == 5000 and "2000 names" in now.refused and now.copy_date
    row = _list_rows(network_mode.build(enabled=True, lists=("hagezi-multi",)))[0]
    assert row.state == "warn" and f"using the copy from {now.copy_date}" in row.text and "2000 names" in row.sub
    assert "accept" in row.sub.lower()


def test_blackbox_status_says_the_copy_in_use(monkeypatch, capsys):
    from plugins.blackbox import cli
    from plugins.blackbox.kernel import config as config_mod
    _refused_shrink(monkeypatch)
    stored = {"mode": "block", "shields": {"network-shield": {"enabled": True, "lists": ["hagezi-multi"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: stored)
    cli._print_shield_warnings()
    assert "using the copy from" in capsys.readouterr().out


def test_accepting_the_new_size_asks_then_takes_it_once(monkeypatch):
    from plugins.blackbox.shields.network import api as network_api
    _refused_shrink(monkeypatch)
    body = {"list": "hagezi-multi"}
    asked = network_api.API.weakening["list-accept-size"](body)
    assert len(asked) == 1 and _pack().name in asked[0] and "fewer" in asked[0]
    network_api.API.writes["list-accept-size"](None, body)
    assert len(blocklists.domains(_pack())) == 2000 and blocklists.state(_pack()).refused == ""
    _answer(monkeypatch, _names(900))   # once only: the halving and the minimum hold again
    monkeypatch.setattr(blocklists, "_memory", {})
    import os
    os.utime(blocklists._cache_path(_pack()), (0, 0))
    assert len(blocklists.domains(_pack())) == 2000


def test_accepting_a_list_that_is_not_there_is_refused(monkeypatch):
    from plugins.blackbox.shields.network import api as network_api
    from plugins.blackbox.shields.shield_api import ShieldApiError
    with pytest.raises(ShieldApiError):
        network_api.API.writes["list-accept-size"](None, {"list": "no-such-list"})


def test_a_list_may_name_its_own_minimum(monkeypatch):
    import dataclasses
    small = dataclasses.replace(_pack(), data={**_pack().data, "list": {**_pack().data["list"], "min_names": 10}})
    _answer(monkeypatch, _names(20))
    assert len(blocklists.domains(small)) == 20
    for bad in (0, -1, "10", 2_000_000, True):
        assert "min_names" in blocklists.validate_pack({"list": {**_pack().data["list"], "min_names": bad}})


# ------------------------------------------------------------------ the accept is one attempt, never a lingering pass

def _accept(monkeypatch, answer: bytes | None, content_type: str = "text/plain") -> None:
    from plugins.blackbox.shields.network import api as network_api
    _answer(monkeypatch, answer, content_type)
    network_api.API.writes["list-accept-size"](None, {"list": "hagezi-multi"})


def _halved_later(monkeypatch) -> int:
    _answer(monkeypatch, _names(2000))
    monkeypatch.setattr(blocklists, "_memory", {})
    import os
    os.utime(blocklists._cache_path(_pack()), (0, 0))
    return len(blocklists.domains(_pack()))


@pytest.mark.parametrize("answer, content_type", [(None, "text/plain"), (b"<html>portal.example.com</html>", "text/html")],
                         ids=["network-error", "web-page"])
def test_an_accept_whose_attempt_fails_is_used_up(monkeypatch, answer, content_type):
    _good_copy(monkeypatch, 5000)
    _accept(monkeypatch, answer, content_type)
    assert not blocklists._accept_path(_pack()).exists()
    assert _halved_later(monkeypatch) == 5000, "a halved list days later asks again"


def test_an_accept_runs_out_after_a_day(monkeypatch):
    _good_copy(monkeypatch, 5000)
    blocklists._accept_path(_pack()).parent.mkdir(parents=True, exist_ok=True)
    blocklists._accept_path(_pack()).write_text(str(1.0), encoding="utf-8")   # accepted long ago, never attempted
    assert _halved_later(monkeypatch) == 5000


def test_accepting_keeps_the_copys_real_date(monkeypatch):
    import time
    _good_copy(monkeypatch, 5000)
    import os
    os.utime(blocklists._cache_path(_pack()), None)   # downloaded today
    _accept(monkeypatch, None)
    assert blocklists.state(_pack()).copy_date == time.strftime("%Y-%m-%d", time.gmtime())


def test_the_v1_lists_record_keeps_the_shields_reason_text(monkeypatch):
    """The shield's ``refused`` is WHY the newest download was not taken (text), and the v1 record carries that text
    as given: the real ``public_lists()`` row read through the engine's ``network.lists()``, never a yes/no that loses
    the reason (the v1 page showed "the newest was not taken: true")."""
    from plugins.blackbox import shields
    from plugins.blackbox.engine import network as engine_network
    from plugins.blackbox.shields.network import api as network_api
    _refused_shrink(monkeypatch)
    monkeypatch.setattr(shields.front, "network_read", lambda name, params=None: network_api.public_lists())
    shown = next(item for item in engine_network.lists() if item.id == "hagezi-multi")
    assert shown.refused == blocklists.state(_pack()).refused == "it held 2000 names, fewer than 2500"
    assert shown.names == 5000 and shown.copy_date == blocklists.state(_pack()).copy_date
