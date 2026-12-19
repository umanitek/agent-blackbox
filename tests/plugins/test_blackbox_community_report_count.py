"""``community.community_report_count``: "could not tell" is never 0 (BB-030).

DKG 10.1.4 answers a shared-memory read on a node-created graph with a
retryable 503 for a while after a restart. The count used to read that as
"0 reports"; it must come back None (could not tell). The client here is the
real ``DkgClient``: only its HTTP request is replaced, so the 503 travels the
same path a node's answer does.
"""

from __future__ import annotations

from types import SimpleNamespace

from plugins.blackbox import community
from plugins.blackbox.kernel import constants
from plugins.blackbox.kernel.dkg_client import DkgClient, DkgError

GRAPH = "0x00000000000000000000000000000000000000aa/blackbox-threats"


def _client(answer):
    """A real DkgClient whose node answers *answer* (an exception is raised)."""
    client = DkgClient(url="http://127.0.0.1:1")
    asked = []

    def request(method, path, body=None, timeout=None):
        asked.append(body)
        if isinstance(answer, Exception):
            raise answer
        return answer

    client.request = request
    return client, asked


def _cfg(graph=GRAPH):
    return SimpleNamespace(context_graph_id=graph)


def _count_reply(n):
    return {"result": {"bindings": [{"n": {"type": "literal", "value": str(n)}}]}}


def test_a_retryable_503_after_a_restart_is_could_not_tell_never_zero():
    client, asked = _client(DkgError("POST /api/query -> 503: shared memory not ready", status_code=503))
    count = community.community_report_count(client, _cfg())
    assert count is None, "a 503 is 'could not tell', never '0 reports'"
    assert asked and asked[0]["view"] == constants.VIEW_SHARED_WORKING_MEMORY


def test_a_reply_without_a_count_row_is_could_not_tell():
    client, _ = _client({"result": {"bindings": []}})
    assert community.community_report_count(client, _cfg()) is None


def test_the_count_the_node_answered_is_returned_zero_included():
    client, _ = _client(_count_reply(7))
    assert community.community_report_count(client, _cfg()) == 7
    client, _ = _client(_count_reply(0))
    assert community.community_report_count(client, _cfg()) == 0


def test_no_graph_configured_counts_zero_without_asking_the_node():
    client, asked = _client(DkgError("must not be asked"))
    assert community.community_report_count(client, _cfg(graph="")) == 0
    assert asked == []
