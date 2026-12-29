import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from tests.plugins._dashboard_token import dashboard_client, pair_this_browser

from plugins.blackbox import attach
from plugins.blackbox.attach import plugin_copy as attach_plugin_copy
from plugins.blackbox.dashboard import server
from plugins.blackbox.ruleset import browse_page
from plugins.blackbox.sync.meter import activity as sync_activity, graph_health
from plugins.blackbox.dashboard.background import ruleset_loop
from plugins.blackbox.dashboard.assistant import runner as assistant_runner


@pytest.fixture(autouse=True)
def _a_paired_browser(monkeypatch):
    """These tests read the change token from /api/session as the page does: they stand for a browser
    the person paired (``dashboard.session_gate``; its own tests meet the real check)."""
    from plugins.blackbox.dashboard import session_gate
    pair_this_browser(monkeypatch, session_gate)


#: A child `hermes` is the Hermes that is running: this Python, never whichever `hermes` is on PATH.
THIS_HERMES = [sys.executable, "-m", "hermes_cli.main"]


def test_dashboard_public_graph_uses_vm_verified_ruleset_rows(monkeypatch):
    from plugins.blackbox import audit, ruleset
    from plugins.blackbox.kernel import config, dkg_client

    cfg = SimpleNamespace(
        mode="audit",
        context_graph_id="umanitek/blackbox-threats-staging",
        dkg_url="http://127.0.0.1:9320",
        dkg_home="/tmp/blackbox-dkg",
        dkg_bin="/tmp/dkg",
        sync_interval=60,
    )

    class FakeRuleset:
        synced_at = 123.0

        def counts(self):
            return {"injection": 1, "dependency": 2}

        def source_count(self, source):
            return {"public": 2, "community": 1}.get(source, 0)

        def iter_rules(self):
            yield "dependency", {
                "identifier": "dep:npm:verified-one@1.0.0",
                "severity": "critical",
                "name": "Verified one",
                "source": "public",
            }
            yield "dependency", {
                "identifier": "dep:npm:verified-two@2.0.0",
                "severity": "high",
                "name": "Verified two",
                "source": "public",
            }
            yield "injection", {
                "identifier": "injection:community-only",
                "severity": "medium",
                "name": "Community only",
                "source": "community",
            }

    fake_ruleset = FakeRuleset()
    monkeypatch.setattr(config, "load_blackbox_config", lambda: cfg)
    monkeypatch.setattr(ruleset, "peek", lambda _cfg=None: fake_ruleset)
    monkeypatch.setattr(audit, "count_findings", lambda severity="": 0)
    monkeypatch.setattr(dkg_client.DkgClient, "reachable", lambda self, timeout=None: False)
    monkeypatch.setattr(
        dkg_client.DkgClient,
        "query",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("public dashboard rows must not query full threats directly from VM")
        ),
    )

    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")

    status = client.get("/api/graph-status").json()
    assert status["curated"] == 2
    assert status["sync_progress"]["public"] == {
        "count": 2,
        "state": "ready",
        "label": "Up to date",
    }

    public = client.get("/api/graph?tier=public&limit=1&offset=1").json()
    assert public == {
        "tier": "public",
        "threats": [{
            "identifier": "dep:npm:verified-two@2.0.0",
            "category": "dependency",
            "severity": "high",
            "name": "Verified two",
        }],
        "total": 2,
        "category_totals": {"dependency": 2},
        "ecosystem_totals": {"npm": 2},
        "offset": 1,
        "limit": 1,
        "partial": False,
    }


def test_dashboard_keeps_partial_vm_count_loading_during_curator_transfer(monkeypatch):
    from plugins.blackbox import audit, ruleset
    from plugins.blackbox.sync import state as sync_state
    from plugins.blackbox.kernel import config, dkg_client

    cfg = SimpleNamespace(
        mode="audit",
        context_graph_id="0x37b1/agent-blackbox",
        dkg_url="http://127.0.0.1:9320",
        dkg_home="/tmp/blackbox-dkg",
        dkg_bin="/tmp/dkg",
        sync_interval=60,
    )

    class PartialRuleset:
        synced_at = 123.0

        def counts(self):
            return {"dependency": 246}

        def source_count(self, source):
            return 246 if source == "public" else 0

    state = {
        "status": "running",
        "started_at": 100.0,
        "passes": 2,
        "inserted_triples": 160_000,
        "public_entries": 460,
        "context_graph_id": cfg.context_graph_id,
    }
    monkeypatch.setattr(config, "load_blackbox_config", lambda: cfg)
    monkeypatch.setattr(ruleset, "peek", lambda _cfg=None: PartialRuleset())
    monkeypatch.setattr(audit, "count_findings", lambda severity="": 0)
    monkeypatch.setattr(sync_state, "read", lambda: state)
    monkeypatch.setattr(dkg_client.DkgClient, "reachable", lambda self, timeout=None: True)
    monkeypatch.setattr(
        dkg_client.DkgClient,
        "catchup_status",
        lambda self, cg_id: {"status": "done", "finishedAt": 99},
    )
    monkeypatch.setattr(dkg_client.DkgClient, "query", lambda *args, **kwargs: [])

    status = dashboard_client(server.create_app(), base_url="http://127.0.0.1").get("/api/graph-status").json()

    assert status["curated"] == 460
    assert status["sync_progress"]["public"] == {
        "count": 460,
        "state": "syncing",
        "label": "Downloading",
    }
    assert status["sync_progress"]["catchup"] == {
        "status": "running",
        "started_at": 100.0,
        "finished_at": None,
    }
    assert status["sync_progress"]["authoritative"] == state


def test_running_sync_state_keeps_latest_committed_count(monkeypatch, tmp_path):
    from plugins.blackbox.sync import state as sync_state

    state_path = tmp_path / "authoritative-sync.json"
    monkeypatch.setattr(sync_state, "_path", lambda: state_path)

    sync_state.write("running", phase="recovering", public_entries=460_000)
    sync_state.write("running", phase="waiting-for-capacity")

    state = sync_state.read()
    assert state["phase"] == "waiting-for-capacity"
    assert state["public_entries"] == 460_000


def test_active_catchup_supersedes_older_authoritative_failure():
    activity = sync_activity._sync_activity(
        public=0,
        community=0,
        node_reachable=True,
        catchup={"status": "running", "startedAt": 200.0},
        connection={"state": "syncing", "updated_at": 200.0},
        transfer={
            "status": "failed",
            "updated_at": 100.0,
            "error": (
                'POST /api/shared-memory/catchup -> 503: {"retryable":true,'
                '"errorCode":"DURABLE_CATCHUP_ALL_PEERS_FAILED"}'
            ),
        },
    )

    assert activity["status"] == "running"
    assert activity["phase"] == "network-catchup"
    assert activity["label"] == "Fetching graph snapshot"
    assert "503" not in activity["detail"]



def test_an_older_catchup_job_does_not_hide_a_newer_failure():
    # The reverse of the test above: the job started BEFORE the transfer failed, so the
    # failure is the newer fact and stays visible (as the publisher-capacity wait).
    activity = sync_activity._sync_activity(
        public=0,
        community=0,
        node_reachable=True,
        catchup={"status": "running", "startedAt": 100.0},
        connection={"state": "syncing", "updated_at": 100.0},
        transfer={
            "status": "failed",
            "updated_at": 200.0,
            "error": (
                'POST /api/shared-memory/catchup -> 503: {"retryable":true,'
                '"errorCode":"DURABLE_CATCHUP_ALL_PEERS_FAILED"}'
            ),
        },
    )

    assert activity["status"] == "waiting"
    assert activity["phase"] == "waiting-for-publisher-capacity"

def test_dashboard_automatic_sync_runs_canonical_verified_cli(monkeypatch):
    cfg = SimpleNamespace(context_graph_id="0x37b1/agent-blackbox")

    class CachedRuleset:
        def counts(self):
            return {"dependency": 7}

        def source_count(self, source):
            return 7 if source == "public" else 0

    class RulesetModule:
        @staticmethod
        def peek(_cfg=None):
            return CachedRuleset()

    calls = []

    def fake_run(argv, **kwargs):
        calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0, stdout="Ruleset synced", stderr="")

    from plugins.blackbox.sync import background as sync_background   # the dashboard's sync moved to sync (I1, 0692c86253)
    monkeypatch.setattr(sync_background.subprocess, "run", fake_run)

    result = sync_background.run_once(lambda: cfg, RulesetModule, timeout=123)

    assert result == {
        "ok": True,
        "busy": False,
        "returncode": 0,
        "total": 7,
        "public": 7,
        "community": 0,
    }
    # The canonical CLI, run at a lower priority where `nice` / `ionice` exist (L-W4, network_sync).
    # ...as the engine's own sync child: --worker (DEC-295, 7a48ae02ab), so it never hands itself back to the engine.
    assert calls[0][0][-10:] == [
        sys.executable,
        "-m",
        "hermes_cli.main",
        "blackbox",
        "sync",
        "--wait",
        "--timeout",
        "123",
        "--require-rules",
        "--worker",
    ]
    # The outer subprocess kill follows the 6 h ceiling (plus a 60 s grace), not the soft --timeout
    # (123 s, below the ceiling): a sync still making progress past --timeout is not cut off
    # (dfc8ad76b3 — now sync.background.run_once).
    assert calls[0][1]["timeout"] == int(sync_background.WAIT_CEILING_SECONDS) + 60


def test_dashboard_lists_more_than_five_thousand_vm_threats_with_exact_totals(monkeypatch):
    from plugins.blackbox.kernel import config
    from plugins.blackbox import ruleset

    cfg = SimpleNamespace(
        mode="audit",
        context_graph_id="0x37b1/agent-blackbox",
        dkg_url="http://127.0.0.1:9320",
        dkg_home="/tmp/blackbox-dkg",
        dkg_bin="/tmp/dkg",
        sync_interval=60,
    )

    class LargeThreatGraph:
        synced_at = 123.0

        def iter_rules(self):
            for i in range(6001):
                yield "dependency", {
                    "identifier": f"dep:npm:threat-{i}@1.0.0",
                    "severity": "critical",
                    "name": f"Threat {i}",
                    "source": "public",
                }

    monkeypatch.setattr(config, "load_blackbox_config", lambda: cfg)
    monkeypatch.setattr(ruleset, "peek", lambda _cfg=None: LargeThreatGraph())

    result = dashboard_client(server.create_app(), base_url="http://127.0.0.1").get("/api/graph?tier=public&limit=6001").json()

    assert result["total"] == 6001
    assert result["category_totals"] == {"dependency": 6001}
    assert result["ecosystem_totals"] == {"npm": 6001}
    assert len(result["threats"]) == 6001
    assert len({row["identifier"] for row in result["threats"]}) == 6001


def test_dashboard_graph_search_filters_the_full_verified_cache(monkeypatch):
    from plugins.blackbox.kernel import config
    from plugins.blackbox import ruleset

    cfg = SimpleNamespace(
        mode="audit",
        context_graph_id="0x37b1/agent-blackbox",
        dkg_url="http://127.0.0.1:9320",
        dkg_home="/tmp/blackbox-dkg",
        dkg_bin="/tmp/dkg",
        sync_interval=60,
    )

    class SearchableThreats:
        synced_at = 123.0

        def iter_rules(self):
            yield "dependency", {
                "identifier": "dep:npm:quiet-package@1.0.0",
                "severity": "low",
                "name": "Quiet package",
                "source": "public",
            }
            yield "dependency", {
                "identifier": "dep:pypi:needle-package@2.0.0",
                "severity": "critical",
                "name": "Needle package",
                "source": "public",
            }

    monkeypatch.setattr(config, "load_blackbox_config", lambda: cfg)
    monkeypatch.setattr(ruleset, "peek", lambda _cfg=None: SearchableThreats())

    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")
    result = client.get(
        "/api/graph?tier=public&limit=100&q=needle"
    ).json()

    assert result["total"] == 1
    assert result["threats"][0]["identifier"] == "dep:pypi:needle-package@2.0.0"

    focused = client.get(
        "/api/graph?tier=public&limit=100&category=dependency&ecosystem=pypi"
    ).json()
    assert focused["total"] == 1
    assert focused["threats"][0]["identifier"] == "dep:pypi:needle-package@2.0.0"


def test_dashboard_graph_front_loads_every_populated_category():
    entries = [
        {"identifier": f"dep:npm:pkg-{i}", "category": "dependency"}
        for i in range(100)
    ] + [
        {"identifier": "injection:one", "category": "injection"},
        {"identifier": "skill:one", "category": "skill"},
        {"identifier": "ioc:one", "category": "ioc"},
    ]

    balanced = browse_page._balanced_graph_entries(entries)

    assert {item["category"] for item in balanced[:4]} == {
        "dependency", "injection", "skill", "ioc"
    }
    assert {item["identifier"] for item in balanced} == {
        item["identifier"] for item in entries
    }


def test_dashboard_graph_expands_explicitly_and_keeps_scene_state():
    html = (
        Path(__file__).resolve().parents[1]
        / "plugins"
        / "blackbox"
        / "dashboard"
        / "static"
        / "index.html"
    ).read_text(encoding="utf-8")

    assert 'id="graph-search"' in html
    assert 'id="graph-load-more"' not in html
    assert 'id="graph-count"' not in html
    assert "if (graphCache[tier]) return Promise.resolve(false);" in html
    assert "return next(nowLoaded);" not in html
    assert ".onZoom(expandGraphForZoom)" not in html
    assert "GRAPH_ZOOM_CAPS" not in html
    assert "GRAPH_CATEGORY_MIN_LEAVES = 12" in html
    assert "loadGraphFocusPage(activeTier, graphFocus[activeTier])" in html
    assert '"&category=" + encodeURIComponent(focus.cat || "")' in html
    assert "priorPositions[node.id]" in html
    assert "graphCanvasSize.width === w && graphCanvasSize.height === h" in html
    assert "var GRAPH_PAGE_SIZE = 20000" in html
    assert "var GRAPH_MAX_VISIBLE_LEAVES = 12000" in html
    assert "compact: { cap: 180, focusCap: 900 }" in html
    assert "explore: { cap: 1200, focusCap: 12000 }" in html
    assert "view.category_totals || {}" in html
    assert 'magnitude.toLocaleString() + " THREAT"' in html


def test_dashboard_explore_mode_adapts_rendered_nodes_to_frame_rate():
    html = (
        Path(__file__).resolve().parents[1]
        / "plugins"
        / "blackbox"
        / "dashboard"
        / "static"
        / "index.html"
    ).read_text(encoding="utf-8")

    assert "var GRAPH_PERFORMANCE_MIN_LEAVES = 600" in html
    assert "var GRAPH_PERFORMANCE_LOW_FPS = 24" in html
    assert "var GRAPH_PERFORMANCE_SUSTAINED_LOW_WINDOWS = 3" in html
    assert "graphAdaptiveLeafCap = { public: null, community: null }" in html
    assert "leafLimit = Math.min(leafLimit, performanceLeafBudget);" in html
    assert "var leafBudget = performanceLeafBudget;" in html
    assert (
        "graphFrameMonitor.lowWindows >= GRAPH_PERFORMANCE_SUSTAINED_LOW_WINDOWS"
        in html
    )
    assert "graphFrameMonitor.healthyWindows >= 3" in html
    assert "Math.floor(current * 0.72)" in html
    assert "Math.floor(cap * 1.3)" in html
    assert '"|perf:" + (graphAdaptiveLeafCap[activeTier] || "auto")' in html
    assert 'id="graph-performance"' in html


def test_dashboard_prefers_available_vm_data_over_sync_error_panel():
    html = (
        Path(__file__).resolve().parents[1]
        / "plugins"
        / "blackbox"
        / "dashboard"
        / "static"
        / "index.html"
    ).read_text(encoding="utf-8")

    assert 'var hasQueryableVm = Number(graphTotalForTier("public") || 0) > 0' in html
    assert '((status === "failed" || status === "offline") && !hasQueryableVm)' in html


def test_dashboard_does_not_position_private_storage_as_normal_product_behavior():
    html = (
        Path(__file__).resolve().parents[1]
        / "plugins"
        / "blackbox"
        / "dashboard"
        / "static"
        / "index.html"
    ).read_text(encoding="utf-8")

    for unwanted in (
        "Nothing is shared yet",
        "findings and reports stay local",
        "Log findings locally. Nothing is shared.",
        "Changes stay on this machine.",
        "Local only and never shared.",
        "Your findings stay private on this machine.",
    ):
        assert unwanted not in html

    # The mode moved to the Security page (2026-11-27): Audit is described there, as recording that lets threats run.
    security = (Path(__file__).resolve().parents[1] / "plugins" / "blackbox" / "dashboard" / "static" / "security.html").read_text(encoding="utf-8")
    assert "Audit records and flags threats but lets them run." in security
    for unwanted in ("Nothing is shared yet", "findings and reports stay local", "Changes stay on this machine."):
        assert unwanted not in security
    assert "Off until you turn it on." in html
    assert "Your prompts, commands and files never leave this machine." in html


def test_dashboard_more_node_is_a_display_only_marker():
    html = (
        Path(__file__).resolve().parents[1]
        / "plugins"
        / "blackbox"
        / "dashboard"
        / "static"
        / "index.html"
    ).read_text(encoding="utf-8")

    click_handler = html[html.index("function onNodeClick(node)"):]
    click_handler = click_handler[:click_handler.index("\n  function graphClickableNode")]
    clickable = html[html.index("function graphClickableNode(node)"):]
    clickable = clickable[:clickable.index("\n  function graphPriorityClickNode")]

    assert 'if (node.kind === "more") return;' in click_handler
    assert "openSessionModal(node.session)" not in click_handler
    assert 'node.kind === "more"' not in clickable
    assert "click to see the whole session" not in html


def test_dashboard_refetches_empty_graph_when_first_verified_threats_arrive():
    html = (
        Path(__file__).resolve().parents[1]
        / "plugins"
        / "blackbox"
        / "dashboard"
        / "static"
        / "index.html"
    ).read_text(encoding="utf-8")

    helper = html[html.index("function resetEmptyGraphOnFirstVerifiedThreats"):]
    helper = helper[:helper.index("\n  function graphHasMore")]
    render_status = html[html.index("function renderGraphStatus(data)"):]
    render_status = render_status[:render_status.index("\n  // ---------- Poll loop")]

    assert "if (!cached || graphLoaded(tier) > 0) return false;" in helper
    assert "if (Number(previousTotal) > 0 || !(currentTotal > 0)) return false;" in helper
    assert "graphCache[tier] = null;" in helper
    assert "invalidateGraphTier(tier);" in helper
    assert render_status.index('var previousPublicTotal = graphTotalForTier("public");') < (
        render_status.index("lastStatus = data;")
    )
    assert 'resetEmptyGraphOnFirstVerifiedThreats("public", previousPublicTotal);' in render_status


def test_dashboard_reloads_live_community_tier_when_ruleset_changes():
    """Regression: the community list was loaded once and never refreshed, so a
    tab cached while empty showed "No reports yet" under a live count of 4."""
    html = (
        Path(__file__).resolve().parents[1]
        / "plugins"
        / "blackbox"
        / "dashboard"
        / "static"
        / "index.html"
    ).read_text(encoding="utf-8")
    render_status = html[html.index("function renderGraphStatus(data)"):]
    render_status = render_status[:render_status.index("\n  // ---------- Poll loop")]

    assert render_status.index('var previousCommunityTotal = graphTotalForTier("community");') < (
        render_status.index("lastStatus = data;")
    )
    assert 'resetEmptyGraphOnFirstVerifiedThreats("community", previousCommunityTotal);' in render_status
    # FIX-0038: the community tier is keyed on its OWN version first (a pulse moves it,
    # last_sync does not), with the ruleset version as the fallback key.
    assert 'resetGraphOnVersionChange("community", previousCommunityVersion, communityVersion(data))' in render_status
    assert 'resetGraphOnVersionChange("community", previousRulesetVersion, rulesetVersion(data))' in render_status


def test_dashboard_graph_has_fullscreen_control():
    html = (Path(server.__file__).parent / "static" / "index.html").read_text(
        encoding="utf-8"
    )

    assert 'id="graph-fullscreen"' in html
    assert 'aria-label="View graph fullscreen"' in html
    assert 'stage.requestFullscreen()' in html
    assert 'document.exitFullscreen()' in html
    assert 'document.addEventListener("fullscreenchange", syncGraphFullscreenState)' in html
    assert ".graph-stage:fullscreen" in html
    assert ".graph-fullscreen[hidden] { display: none; }" in html


def test_dashboard_serves_only_allowlisted_brand_fonts():
    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")

    font = client.get("/fonts/archivo-latin.woff2")
    assert font.status_code == 200
    assert font.headers["content-type"] == "font/woff2"
    assert font.headers["cache-control"] == "public, max-age=31536000, immutable"
    assert font.content.startswith(b"wOF2")

    assert client.get("/fonts/Archivo-OFL.txt").status_code == 404
    assert client.get("/fonts/not-a-font.woff2").status_code == 404


def test_dashboard_graph_sync_state_tracks_real_dkg_catchup():
    assert graph_health._graph_sync_state(5, True, "running") == "syncing"
    assert graph_health._graph_sync_state(0, False, "running") == "unreachable"
    assert graph_health._graph_sync_state(0, True, "queued") == "syncing"
    assert graph_health._graph_sync_state(0, True, "running") == "syncing"
    assert graph_health._graph_sync_state(0, True, "done") == "empty"


def test_dashboard_retries_empty_ruleset_promptly():
    assert ruleset_loop._RULESET_EMPTY_RETRY_SEC <= 30


def test_blackbox_dashboard_chat_starts_session(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append([*argv, "<stdin>" + str(kwargs.get("input"))])
        return subprocess.CompletedProcess(argv, 0, stdout="hello\n", stderr="\nsession_id: sid-1\n")

    monkeypatch.setattr(subprocess, "run", fake_run)   # the assistant runner's process start
    monkeypatch.setattr(attach_plugin_copy, "repo_root", lambda: Path("/tmp/repo"))
    monkeypatch.setattr(assistant_runner, "with_state_brief", lambda message, settings=None: message)   # the snapshot has its own tests

    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")
    token = client.get("/api/session").json()["token"]
    res = client.post("/api/blackbox-chat", json={"message": "hi"}, headers={"X-Blackbox-Token": token})

    assert res.status_code == 200
    assert res.json() == {"ok": True, "answer": "hello", "session_id": "sid-1"}
    assert calls == [[*THIS_HERMES, "blackbox", "chat", "--query-file=-", "--quiet", "--pass-session-id", "<stdin>hi"]]


def test_blackbox_dashboard_chat_resumes_session(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append([*argv, "<stdin>" + str(kwargs.get("input"))])
        return subprocess.CompletedProcess(argv, 0, stdout="follow-up\n", stderr="\nsession_id: sid-1\n")

    monkeypatch.setattr(subprocess, "run", fake_run)   # the assistant runner's process start
    monkeypatch.setattr(attach_plugin_copy, "repo_root", lambda: Path("/tmp/repo"))
    monkeypatch.setattr(assistant_runner, "with_state_brief", lambda message, settings=None: message)   # the snapshot has its own tests

    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")
    token = client.get("/api/session").json()["token"]
    res = client.post("/api/blackbox-chat", json={"message": "which of these?", "session_id": "sid-1"}, headers={"X-Blackbox-Token": token})

    assert res.status_code == 200
    assert res.json() == {"ok": True, "answer": "follow-up", "session_id": "sid-1"}
    assert calls == [
        [
            *THIS_HERMES,
            "blackbox",
            "chat",
            "--query-file=-",
            "--quiet",
            "--pass-session-id",
            "--resume=sid-1",
            "<stdin>which of these?",
        ]
    ]


def _chat(monkeypatch, fake_run, body):
    monkeypatch.setattr(subprocess, "run", fake_run)   # the assistant runner's process start
    monkeypatch.setattr(attach_plugin_copy, "repo_root", lambda: Path("/tmp/repo"))
    monkeypatch.setattr(assistant_runner, "with_state_brief", lambda message, settings=None: message)   # the snapshot has its own tests
    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")
    token = client.get("/api/session").json()["token"]
    return client.post("/api/blackbox-chat", json=body, headers={"X-Blackbox-Token": token})


def test_blackbox_dashboard_chat_drops_a_session_id_that_is_not_one(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append([*argv, "<stdin>" + str(kwargs.get("input"))])
        return subprocess.CompletedProcess(argv, 0, stdout="ok\n", stderr="")

    res = _chat(monkeypatch, fake_run, {"message": "-v", "session_id": "--yolo x"})

    assert res.status_code == 200
    assert calls == [[*THIS_HERMES, "blackbox", "chat", "--query-file=-", "--quiet", "--pass-session-id", "<stdin>-v"]]


def test_blackbox_dashboard_chat_never_shows_the_system_error(monkeypatch):
    def fake_run(argv, **kwargs):
        raise FileNotFoundError(2, "No such file or directory", "/usr/local/sbin/-c")

    res = _chat(monkeypatch, fake_run, {"message": "hi"})

    assert res.status_code == 500
    assert res.json() == {"ok": False, "error": "Blackbox could not start the assistant."}


def test_blackbox_dashboard_chat_keeps_the_answers_paragraph_breaks(monkeypatch):
    out = "session_id: abc\nFirst paragraph.\n\n\n\nSecond paragraph:\n- one\n- two\n\n"

    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

    res = _chat(monkeypatch, fake_run, {"message": "hi"})

    assert res.json()["answer"] == "First paragraph.\n\nSecond paragraph:\n- one\n- two"

def test_attach_targets_include_unavailable_supported_agents(monkeypatch):
    def fake_attach_all(*, hermes=True, openclaw=True, dry_run=False, include_declined=False):
        if hermes and not openclaw:
            return {
                "hermes": [
                    {
                        "kind": "hermes",
                        "target": "/tmp/home/.hermes",
                        "already": True,
                    }
                ]
            }
        if openclaw and not hermes:
            return {"openclaw": []}
        return {}

    monkeypatch.setattr(attach, "attach_all", fake_attach_all)

    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")
    res = client.get("/api/attach-targets")

    assert res.status_code == 200
    targets = res.json()["targets"]
    hermes = next(t for t in targets if t["kind"] == "hermes")
    openclaw = next(t for t in targets if t["kind"] == "openclaw")
    assert hermes["available"] is True
    assert hermes["protected"] is True
    assert openclaw["available"] is False
    assert "OpenClaw was not detected" in openclaw["disabled_reason"]


def test_attach_targets_do_not_duplicate_errored_supported_agents(monkeypatch):
    def fake_attach_all(*, hermes=True, openclaw=True, dry_run=False, include_declined=False):
        if hermes and not openclaw:
            return {"hermes": []}
        if openclaw and not hermes:
            return {
                "openclaw": [
                    {
                        "kind": "openclaw",
                        "target": "/tmp/.openclaw",
                        "error": "cannot read openclaw.json",
                    }
                ]
            }
        return {}

    monkeypatch.setattr(attach, "attach_all", fake_attach_all)

    client = dashboard_client(server.create_app(), base_url="http://127.0.0.1")
    res = client.get("/api/attach-targets")

    assert res.status_code == 200
    openclaw_rows = [t for t in res.json()["targets"] if t["kind"] == "openclaw"]
    assert len(openclaw_rows) == 1
    assert openclaw_rows[0]["available"] is False
    assert openclaw_rows[0]["disabled_reason"] == "cannot read openclaw.json"


def test_agent_cards_distinguish_attached_from_active(monkeypatch):
    from plugins.blackbox import audit
    from plugins.blackbox.kernel import config, constants, dkg_client

    cfg = SimpleNamespace(
        dkg_url="http://127.0.0.1:9320",
        dkg_home="/tmp/blackbox-dkg",
        context_graph_id="owner/agent-blackbox",
        sync_interval=60,
    )
    monkeypatch.setattr(config, "load_blackbox_config", lambda: cfg)
    monkeypatch.setattr(constants, "hermes_home", lambda: Path("/tmp/.hermes"))
    monkeypatch.setattr(dkg_client.DkgClient, "reachable", lambda self, timeout=None: False)
    monkeypatch.setattr(audit, "local_active_frameworks", lambda: ["hermes"])
    monkeypatch.setattr(
        audit,
        "read_audit",
        lambda limit=1_000_000: [{"framework": "hermes", "workspace": "/tmp/.hermes"}],
    )
    monkeypatch.setattr(audit, "read_findings", lambda limit=100000: [])
    monkeypatch.setattr(
        attach,
        "attach_all",
        lambda **kwargs: {
            "hermes": [{"kind": "hermes", "target": "/tmp/.hermes", "protected": True}],
            "openclaw": [{"kind": "openclaw", "target": "/tmp/.openclaw", "protected": True}],
        },
    )

    agents = dashboard_client(server.create_app(), base_url="http://127.0.0.1").get("/api/agents").json()["agents"]
    by_framework = {row["framework"]: row for row in agents}

    assert by_framework["hermes"]["is_active"] is True
    assert by_framework["hermes"]["blackbox_host"] is True
    assert by_framework["openclaw"]["is_active"] is False
    assert by_framework["openclaw"]["blackbox_host"] is False


@pytest.mark.parametrize("started,failed,expected", [
    (200, 100, True), (100, 200, False), (100, 100, False),
    (None, 100, False), (200, None, False), (float("nan"), 100, False),
    ("2026-10-10T10:00:01Z", 1791626400, True),
    (1791626401000, 1791626400, True),
])
def test_catchup_only_supersedes_a_provably_older_failure(started, failed, expected):
    from plugins.blackbox.sync.meter.sync_timing import catchup_supersedes_failure

    assert catchup_supersedes_failure({"status": "running", "startedAt": started},
                                     {"status": "failed", "updated_at": failed}) is expected


def test_new_retryable_failure_is_not_hidden_by_old_running_job():
    activity = sync_activity._sync_activity(public=0, community=0, node_reachable=True,
        catchup={"status": "running", "startedAt": 100.0}, connection={"state": "syncing"},
        transfer={"status": "failed", "updated_at": 200.0,
                  "error": 'POST /api/shared-memory/catchup {"retryable":true,"errorCode":"DURABLE_CATCHUP_ALL_PEERS_FAILED"}'})
    assert activity["status"] == "waiting"
    assert activity["phase"] == "waiting-for-publisher-capacity"


def test_an_older_job_stamped_in_milliseconds_never_hides_the_transfer_failure():
    """current_transfer_error read times with float(): an ISO string became 0 and a DKG job's
    epoch MILLISECONDS beat any seconds value, so an OLDER catch-up job hid the failure (and its
    "publisher busy" reason) while catchup_supersedes_failure, beside it, said no. Both now read
    times through sync_timing.sync_time."""
    from plugins.blackbox.sync.meter.sync_labels import current_transfer_error
    failed_at = 1_800_000_000.0
    transfer = {"status": "failed", "updated_at": failed_at, "error": "publisher busy"}
    older_job = {"status": "running", "startedAt": int((failed_at - 60) * 1000)}   # milliseconds, a minute before
    newer_job = {"status": "running", "startedAt": "2027-01-15T08:01:40+00:00"}    # ISO, after
    assert current_transfer_error(transfer, older_job) == "publisher busy"
    assert current_transfer_error(transfer, newer_job) == ""
