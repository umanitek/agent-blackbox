"""The least hook wait Blackbox accepts covers the runner's WHOLE budget, and a Blackbox hook
whose wait was set below it is put back, whatever "Protect new agents automatically" says.

An agent that stops waiting for a hook RUNS the call. The runner answers within
``agent_hooks.protect.judge_here.BUDGET_SECONDS`` (6.5 s: the dashboard, then its own judgement), and
its interpreter's start and exit come on top. The least wait accepted was 3 s, so a Blackbox hook
set to wait 3 to 6.5 s was reported as fine while a local verdict (the dashboard down) could
never reach the agent: a fail-open window. And only the opt-in sweep rewrote a cut-off hook,
while the hook watch fingerprints the commands, not the wait: an agent that lowered its own
hook's wait in its config was neither put back nor said.
"""

from __future__ import annotations

import json
import math
import re

import pytest

from plugins.blackbox import agent_hooks, audit
from plugins.blackbox.agent_hooks.protect import config_edit, hook_watch, judge_here, own_files
from plugins.blackbox.kernel import agent_hosts as hosts

RUNNER = "/Users/admin/.hermes/blackbox/agent-hooks/python /Users/admin/.hermes/blackbox/agent-hooks/runner.py"
#: The agents whose hooks live in a config Blackbox adds to (``config_edit``), each with a pre-tool event.
CONFIG_AGENTS = ("claude-code", "codex", "gemini-cli", "devin", "cursor")


def _pre_tool(host) -> str:
    return next(name for name, kind in host.events.items() if kind == "pre_tool")


def _set_wait(host, home, seconds: float) -> None:
    """Every Blackbox entry in *host*'s config waits *seconds* (written in the agent's own unit)."""
    path = host.config_path(home)
    data = json.loads(path.read_text(encoding="utf-8"))
    raw = math.ceil(seconds * host.hook_timeout.per_second)
    for _event, _group, hook in config_edit._our_hooks(data):
        hook[host.hook_timeout.key] = raw
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize("agent", CONFIG_AGENTS)
def test_a_wait_inside_the_runners_budget_is_reported_as_cut_off(tmp_path, agent):
    host = hosts.BY_ID[agent]
    event = _pre_tool(host)
    assert config_edit.install(host, tmp_path, {event: f"{RUNNER} {agent} pre_tool u"}).ok
    assert config_edit.invalid_entries(host, tmp_path) == []
    _set_wait(host, tmp_path, judge_here.BUDGET_SECONDS + 0.5)
    [reason] = config_edit.invalid_entries(host, tmp_path)
    assert "before Blackbox can answer" in reason


def test_the_wait_blackbox_writes_is_not_cut_off_by_its_own_floor(tmp_path):
    for agent in CONFIG_AGENTS:
        host = hosts.BY_ID[agent]
        assert config_edit.install(host, tmp_path / agent, {_pre_tool(host): f"{RUNNER} {agent} pre_tool u"}).ok
        assert config_edit.invalid_entries(host, tmp_path / agent) == [], agent


@pytest.fixture
def protected(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    (real / ".hermes" / "blackbox").mkdir(parents=True)
    (real / ".hermes" / "config.yaml").write_text("plugins:\n  enabled:\n    - blackbox\n", encoding="utf-8")
    (real / ".claude").mkdir()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(agent_hooks, "load_blackbox_config", lambda: type("C", (), {"auto_attach": False, "dashboard_port": 9700})())
    assert agent_hooks.set_protection("claude-code", True)["ok"]
    agent_hooks.keep_hooks()   # the watch's baseline
    return real


def test_the_hook_watch_puts_back_a_wait_lowered_below_the_floor_and_says_so(protected):
    claude = hosts.BY_ID["claude-code"]
    _set_wait(claude, protected, judge_here.BUDGET_SECONDS - 1.5)   # what an agent could write into its own config
    done = agent_hooks.keep_hooks()
    assert [row["kind"] for row in done] == ["claude-code"] and done[0]["restored"], done
    assert config_edit.invalid_entries(claude, protected) == []
    data = json.loads(claude.config_path(protected).read_text(encoding="utf-8"))
    assert {hook["timeout"] for _e, _g, hook in config_edit._our_hooks(data)} <= {hosts.HOOK_WAIT_SECONDS}
    said = [row for row in audit.read_findings(limit=50) if row.get("identifier") == hook_watch.HOOK_CHANGED_ID]
    assert len(said) == 1 and said[0]["severity"] == "high"
    assert agent_hooks.keep_hooks() == [], "a repaired hook is not said again"


def test_the_floor_is_always_above_the_runners_budget_and_below_the_wait_blackbox_writes():
    assert config_edit.HOOK_WAIT_FLOOR_SECONDS > judge_here.BUDGET_SECONDS
    assert hosts.HOOK_WAIT_SECONDS >= config_edit.HOOK_WAIT_FLOOR_SECONDS


def _written_waits(host, home) -> list[float]:
    """Every wait, in seconds, Blackbox wrote for *host*'s pre-tool hook (config entries in the agent's
    unit; a plugin's ``timeout:`` in milliseconds)."""
    if host.hook_timeout is not None:
        path = host.config_path(home)
        found: list[float] = []

        def walk(node):
            if isinstance(node, dict):
                if host.hook_timeout.key in node and "runner.py" in json.dumps(node):
                    found.append(host.hook_timeout.seconds(node[host.hook_timeout.key]))
                for value in node.values():
                    walk(value)
            elif isinstance(node, list):
                for value in node:
                    walk(value)
        walk(json.loads(path.read_text(encoding="utf-8")))
        return found
    return [int(ms) / 1000 for path in home.rglob("*") if path.is_file() and path.suffix in (".js", ".ts", "")
            for ms in re.findall(r"timeout: (\d+)", path.read_text(encoding="utf-8", errors="replace"))]


def test_every_agent_blackbox_hooks_waits_at_least_the_one_floor(tmp_path):
    """One floor for every agent type: a config entry's wait and an agent plugin's own wait
    (``own_files.PLUGIN_WAIT_MS``) alike — a plugin that stops waiting lets the tool run too."""
    checked = {}
    for host in hosts.HOSTS:
        home = tmp_path / host.id
        home.mkdir()
        event = _pre_tool(host)
        command = f"{RUNNER} {host.id} pre_tool u"
        if host.style in ("nested", "flat"):
            assert config_edit.install(host, home, {event: command}).ok, host.id
        else:
            invocations = {name: (["/py", "runner.py", host.id, kind, "u"], f"{RUNNER} {host.id} {kind} u")
                           for name, kind in host.events.items()}
            assert own_files.install(host, home, invocations).ok, host.id
        checked[host.id] = _written_waits(host, home)
    waits_none = [agent for agent, waits in checked.items() if not waits]
    assert waits_none == ["windsurf"], checked   # Windsurf's hooks have no time limit to write
    short = {agent: waits for agent, waits in checked.items() if any(wait < config_edit.HOOK_WAIT_FLOOR_SECONDS for wait in waits)}
    assert not short, f"waits below the {config_edit.HOOK_WAIT_FLOOR_SECONDS} s floor: {short}"


@pytest.fixture
def plugin_protected(protected):
    assert agent_hooks.set_protection("opencode", True)["ok"]
    agent_hooks.keep_hooks()
    return protected


def _as_an_older_blackbox_left_it(host, home, wait_ms: int) -> list:
    """Blackbox's own plugin files for *host* waiting *wait_ms*, remembered by the hook watch as
    installed (what an upgrade from a build that wrote that wait leaves behind)."""
    files = [path for path in hook_watch.own_paths(host, home) if path.is_file() and "timeout: " in path.read_text(encoding="utf-8")]
    for path in files:
        path.write_text(re.sub(r"timeout: \d+", f"timeout: {wait_ms}", path.read_text(encoding="utf-8")), encoding="utf-8")
    hook_watch.remember(agent_hooks._watch_key(host), hook_watch.fingerprint(host, home, []))
    return files


def test_an_installed_plugin_waiting_below_the_floor_is_put_back_after_an_upgrade_with_auto_protect_off(plugin_protected):
    opencode = hosts.BY_ID["opencode"]
    files = _as_an_older_blackbox_left_it(opencode, plugin_protected, 8000)
    assert files
    done = agent_hooks.keep_hooks()
    assert [row["kind"] for row in done] == ["opencode"] and done[0]["restored"], done
    waits = {int(ms) for path in files for ms in re.findall(r"timeout: (\d+)", path.read_text(encoding="utf-8"))}
    assert waits == {own_files.PLUGIN_WAIT_MS}
    said = [row for row in audit.read_findings(limit=50) if row.get("identifier") == hook_watch.HOOK_CHANGED_ID]
    assert len(said) == 1 and said[0]["severity"] == "high" and "OpenCode" in said[0]["evidence"]
    assert agent_hooks.keep_hooks() == [], "a repaired plugin is not said again"


def test_an_installed_plugin_at_the_floor_is_left_alone(plugin_protected):
    _as_an_older_blackbox_left_it(hosts.BY_ID["opencode"], plugin_protected, own_files.PLUGIN_WAIT_MS)
    assert agent_hooks.keep_hooks() == []


def test_no_agent_caps_a_hook_that_can_stop_an_action_below_the_floor():
    """What the SDK's security notes state: an agent's own documented cap (Codex's SessionEnd) only ever
    shortens a hook that stops nothing; the hooks that can stop an action keep the whole floor."""
    for host in hosts.HOSTS:
        if host.hook_timeout is None:
            continue
        for event, kind in host.events.items():
            if kind in judge_here.BLOCKING_EVENTS:
                assert host.hook_timeout.floor(config_edit.HOOK_WAIT_FLOOR_SECONDS, event) == config_edit.HOOK_WAIT_FLOOR_SECONDS, (host.id, event)


def test_only_the_runner_calls_wait_is_read_from_a_plugin_not_any_other_timeout(plugin_protected):
    """Blackbox's plugin may carry a timeout that is not the wait for the runner (a comment, another
    call): only the runner call's ``spawnSync(argv[0], …, timeout: <ms>)`` is the wait, or a short
    unrelated one would be rewritten — and said as HIGH — on every look."""
    opencode = hosts.BY_ID["opencode"]
    files = [path for path in hook_watch.own_paths(opencode, plugin_protected) if path.is_file()
             and "spawnSync(argv[0]" in path.read_text(encoding="utf-8")]
    assert files
    for path in files:
        path.write_text(path.read_text(encoding="utf-8") + "\n// a later helper: fetch(url, { timeout: 500 })\n", encoding="utf-8")
    hook_watch.remember(agent_hooks._watch_key(opencode), hook_watch.fingerprint(opencode, plugin_protected, []))
    assert hook_watch.cut_off(opencode, plugin_protected) == []
    assert agent_hooks.keep_hooks() == []
