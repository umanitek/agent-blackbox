"""The engine reads which SDK asks (the industry benchmark's "client version headers"; both clients send
``Blackbox-Client`` on every request, proven in the conformance suite's ``requests_name_the_client``). Contracts:

* only the exact form is read — ``python/<x.y.z>`` or ``ts/<x.y.z>`` with an optional short pre-release or build tag;
  anything else (another program's name, text after the version, a long tag) is no client named, never free text;
* the audit of a conversation read names the client that asked (S3's row: the caller class, program, arguments, and
  now the client); a request that names none leaves it empty;
* an owner key used from an agent's process (S1's HIGH finding) records the client it named.
"""

from __future__ import annotations

import pytest
from _blackbox_loader import load_blackbox
from _v1_app import as_agent, build_v1
from test_blackbox_conversation_text_read import ROUTE, _owner, _read_rows, _serve, _two_sessions

pytestmark = pytest.mark.browser_pairing


@pytest.fixture()
def v1(tmp_path, monkeypatch):
    return build_v1(tmp_path, monkeypatch)


class _Request:
    def __init__(self, named):
        self.headers = {} if named is None else {"blackbox-client": named}


@pytest.mark.parametrize(("named", "read"), [
    ("python/0.1.0", "python/0.1.0"), ("ts/1.12.3", "ts/1.12.3"), ("python/0.2.0-rc.1", "python/0.2.0-rc.1"),
    ("ts/0.1.0+build.7", "ts/0.1.0+build.7"), (None, ""), ("", ""), ("curl/8.5.0", ""), ("python/0.1", ""),
    ("python/0.1.0; rm -rf /", ""), ("python/0.1.0 extra", ""), ("python/0.1.0-" + "a" * 21, ""),
    ("PYTHON/0.1.0", ""), ("python/0.1.0\n", ""),
])
def test_only_the_exact_form_is_read(v1, named, read):
    assert v1.routes.scope.client_of(_Request(named)) == read


def test_a_conversation_reads_audit_row_names_the_client_that_asked(v1, monkeypatch):
    occurrences = list(_two_sessions().values())
    _serve(monkeypatch, "on")
    named = v1.client.get(ROUTE.format(occurrences[0]), headers={**_owner(v1), "Blackbox-Client": "python/0.1.0"})
    unnamed = v1.client.get(ROUTE.format(occurrences[1]), headers=_owner(v1))
    assert named.status_code == unnamed.status_code == 200
    assert [row["detail"]["client"] for row in _read_rows()] == ["python/0.1.0", ""]


def test_an_owner_key_from_an_agent_records_the_client_it_named(v1, monkeypatch):
    recorded = []
    audit = load_blackbox("audit")
    monkeypatch.setattr(audit, "record_for", lambda framework, **row: recorded.append(row))   # S1's rows name their agent
    as_agent(v1)
    answer = v1.client.post("/api/v1/settings", json={"mode": "audit"},
                            headers={"X-Blackbox-Token": v1.bearer, "Blackbox-Client": "ts/0.1.0"})
    assert answer.status_code == 403
    assert [row["detail"].get("client") for row in recorded if row["event"] == "sdk.owner_key_from_agent"] == ["ts/0.1.0"]
