"""The audit keeps what came of a tool call, never what the tool printed or read (BB-318).

The Hermes and OpenClaw audit rows kept each tool's result, file contents included, cut at 2,000 characters; the coding
agents' rows never did. Contracts, on the rows the real writers stored:

- Hermes (through the plugin's own ``register``) and OpenClaw (its shipped bundle): no result, no error text and, after
  the call, no second copy of its input; what stays is how it ended, its exit code and how long the output was, and the
  two writers say the same of the same result;
- no Python writer can store a result: the rule is in the audit's one row shape;
- a refusal by Blackbox's sandbox that Hermes' tool output shows is still counted and named, though the output is not
  kept, also past the 2,000 characters once kept; output of a session outside the sandbox leaves nothing;
- the readers show the outcome of a new row, and of a row an older Blackbox wrote with its result.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path

import pytest
import test_blackbox_openclaw_bundle as bundle
from _blackbox_loader import load_blackbox

REPO = bundle.REPO
MARK = "MARK-file-text-7d1"
node = bundle.node

#: ``(what the tool answered, how it ended, its exit code)``, as Hermes' and OpenClaw's tools answer.
RESULTS = [
    (json.dumps({"content": f"1|{MARK}\n2|an error is only mentioned here", "total_lines": 2}), "ok", None),
    (json.dumps({"output": MARK, "exit_code": 0, "error": None}), "ok", 0),
    (json.dumps({"output": MARK, "exit_code": 2, "error": None}), "error", 2),
    (json.dumps({"error": f"File not found: {MARK}"}), "error", None),
    (json.dumps({"error": f"BLOCKED: {MARK}"}), "blocked", None),
    ({"content": [{"type": "text", "text": MARK}], "details": {"exitCode": 1}}, "error", 1),
    ({"content": [{"type": "text", "text": MARK}], "isError": True}, "error", None),
    (f"{MARK} é 🙂", "ok", None),
    (f"Traceback (most recent call last): {MARK}", "error", None),
]


class _Hermes:
    """Hermes' plugin context: the hooks ``register`` hands it."""

    def __init__(self) -> None:
        self.hooks = {}

    def register_hook(self, name, gate):
        self.hooks[name] = gate

    def register_cli_command(self, *_args, **_kwargs):
        pass


@pytest.fixture
def hermes(tmp_path, monkeypatch):
    """Hermes' hooks as the plugin registers them, the guard loaded; its audit goes to a temp home."""
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox"))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "hermes").mkdir()
    context = _Hermes()
    load_blackbox().register(context)
    assert load_blackbox("guard.startup").START.ready_hooks(60) is not None
    return context.hooks


def _stored(home: Path, name: str = "audit.jsonl") -> list[dict]:
    text = (home / "blackbox" / name).read_text(encoding="utf-8")
    assert MARK not in text, name
    return [json.loads(line) for line in text.splitlines()]


def _after(rows: list[dict]) -> list[dict]:
    return [row["detail"] for row in rows if row["event"] == "post_tool_call"]


def _told(detail: dict) -> tuple:
    assert not {"result", "error", "args"} & set(detail), detail
    return detail["result_status"], detail.get("exit_code"), detail["result_chars"]


def test_a_hermes_row_says_how_the_call_ended_and_keeps_none_of_its_output(hermes, tmp_path):
    for number, (result, _status, _code) in enumerate(RESULTS):
        hermes["post_tool_call"](tool_name="read_file", args={"path": "notes.txt"}, result=result, session_id="s",
                                 tool_call_id=f"c{number}", duration_ms=12)
    details = _after(_stored(tmp_path))
    assert [_told(detail)[:2] for detail in details] == [(status, code) for _result, status, code in RESULTS]
    assert all(detail["result_chars"] >= len(MARK) and detail["duration_ms"] == 12 for detail in details)


AFTER = """
const entry = (await import(process.env.BLACKBOX_TEST_BUNDLE)).default;
const handlers = {};
entry.register({ on: (name, handler) => { handlers[name] = handler; }, logger: { debug() {}, info() {}, warn() {}, error() {} },
                 pluginConfig: { blackboxHome: process.env.BLACKBOX_TEST_HOME, dkgUrl: "http://127.0.0.1:9", dashboardUrl: "" } });
for (const event of JSON.parse(process.env.BLACKBOX_TEST_EVENTS))
  await handlers.after_tool_call({ toolName: "read", toolCallId: "t", runId: "r", durationMs: 12, ...event }, { sessionKey: "agent:main:main" });
process.exit(0);
"""


def _openclaw(node, tmp_path, events: list[dict]) -> list[dict]:
    (tmp_path / "loader.mjs").write_text(bundle.LOADER, encoding="utf-8")
    (tmp_path / "after.mjs").write_text(AFTER, encoding="utf-8")
    env = {"PATH": str(Path(node).parent), "HOME": str(tmp_path), "BLACKBOX_TEST_BUNDLE": bundle.BUNDLE.as_uri(),
           "BLACKBOX_TEST_HOME": str(tmp_path / "blackbox"), "BLACKBOX_TEST_EVENTS": json.dumps(events)}
    done = subprocess.run([node, "--import", (tmp_path / "loader.mjs").as_uri(), str(tmp_path / "after.mjs")],
                          capture_output=True, text=True, timeout=60, check=False, env=env, cwd=str(tmp_path))
    assert done.returncode == 0, done.stderr[-1200:]
    return _after(_stored(tmp_path, "audit.openclaw.jsonl"))


def test_an_openclaw_row_keeps_none_of_it_either_and_says_what_hermes_says(node, hermes, tmp_path):
    for result, _status, _code in RESULTS:
        hermes["post_tool_call"](tool_name="read_file", result=result, session_id="s")
    details = _openclaw(node, tmp_path, [{"params": {"path": MARK}, "result": result} for result, _status, _code in RESULTS])
    assert [_told(detail) for detail in details] == [_told(detail) for detail in _after(_stored(tmp_path))]


def test_an_openclaw_call_that_failed_is_an_error_without_its_words(node, tmp_path):
    [detail] = _openclaw(node, tmp_path, [{"params": {}, "error": f"cannot read: {MARK}"}])
    assert _told(detail)[:2] == ("error", None)


def test_no_python_writer_can_store_a_result(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox"))
    audit = load_blackbox("audit")
    audit.record_for("codex", event="post_tool_call", detail={"tool_name": "terminal", "result": MARK, "error": MARK})
    [detail] = _after(_stored(tmp_path, "audit.codex.jsonl"))
    assert _told(detail) == ("error", None, len(MARK))


@pytest.fixture
def sessions(hermes, monkeypatch):
    """``sessions()``: the Hermes instances the dashboard builds from the audit trail."""
    tracked, store = load_blackbox("agent_hooks.hermes_sessions"), load_blackbox("agent_hooks.instances.store")
    monkeypatch.setattr(load_blackbox("agent_hooks.observe").platform, "process_table", lambda: "")
    store.reset()
    tracked.reset()
    tracked.catch_up()

    def read():
        tracked.catch_up()
        return [(item, [row.reason for row in store.actions(item.key) if row.verdict == "block"])
                for item in store.all_instances() if item.agent == "hermes"]
    yield read
    store.reset()
    tracked.reset()


def _run_in(hermes, monkeypatch, tmp_path, *, sandboxed: bool) -> str:
    cover = load_blackbox("shields.files.sandbox").HermesCover(shells=sandboxed, execute_code=sandboxed)
    monkeypatch.setattr(load_blackbox("guard.hooks").shields, "enter_hermes_process", lambda: cover)
    secret = str(tmp_path / "Documents" / "change-2.txt")
    output = f"{MARK}\n" + "x" * 3000 + f"\nPermissionError: [Errno 1] Operation not permitted: '{secret}'"
    hermes["on_session_start"](session_id="s-ref", platform="cli")
    hermes["pre_tool_call"](tool_name="execute_code", args={"code": "print(1)"}, session_id="s-ref", tool_call_id="x1")
    hermes["post_tool_call"](tool_name="execute_code", args={"code": "print(1)"}, result=output, session_id="s-ref", tool_call_id="x1")
    return secret


def test_a_sandbox_refusal_in_hermes_output_is_still_counted_and_named(hermes, sessions, monkeypatch, tmp_path):
    secret = _run_in(hermes, monkeypatch, tmp_path, sandboxed=True)
    [detail] = _after(_stored(tmp_path))
    assert "result" not in detail
    [(session, reasons)] = sessions()
    assert session.refused == 1 and secret in reasons[0]


def test_output_from_outside_the_sandbox_leaves_nothing(hermes, sessions, monkeypatch, tmp_path):
    secret = _run_in(hermes, monkeypatch, tmp_path, sandboxed=False)
    [detail] = _after(_stored(tmp_path))
    assert secret not in json.dumps(detail)
    [(session, reasons)] = sessions()
    assert session.refused == 0 and not reasons


#: Rows as an older Blackbox stored them, and as this one does.
OLD = {"result": '{"output": "a", "exit_code": 2, "error": null}'}
NEW = {"result_status": "error", "exit_code": 2, "result_chars": 1}


@pytest.mark.parametrize("detail", [OLD, NEW], ids=["an older row", "a new row"])
def test_the_local_graph_shows_how_a_call_ended(tmp_path, monkeypatch, detail):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "blackbox"))
    (tmp_path / "blackbox").mkdir()
    row = {"ts": time.time(), "event": "post_tool_call", "detail": {"session_id": "s", "tool_name": "terminal", "tool_call_id": "t", **detail}}
    (tmp_path / "blackbox" / "audit.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    assert '"resultStatus": "error"' in json.dumps(load_blackbox("audit").read_local_activity())


def _page_says(node, detail: dict) -> str:
    """What the activity page's own script writes for a row's *detail*, its markup taken off."""
    page = (REPO / "plugins/blackbox/dashboard/static/index.html").read_text(encoding="utf-8")
    script = page[page.index("  function parseToolResult("):page.index("  function fmtDuration(")]
    done = subprocess.run([node, "-e", f"const esc = String;\n{script}\nconsole.log(parseToolResult({json.dumps(detail)}))"],
                          capture_output=True, text=True, timeout=30, check=False)
    assert done.returncode == 0, done.stderr[-400:]
    return re.sub(r"<[^>]+>", "", done.stdout).strip()


@pytest.mark.parametrize("detail, shown", [(OLD, "exit 2"), (NEW, "exit 2"), ({"result_status": "ok", "exit_code": 0}, "exit 0"),
                                           ({"result_status": "error"}, "error"), ({"result_status": "blocked"}, "blocked"),
                                           ({"result_status": "blocked", "exit_code": -1}, "blocked"),
                                           ({"result_status": "error", "exit_code": -1}, "error"),
                                           ({"result_status": "error", "exit_code": 0}, "error"),
                                           ({"result_status": "ok"}, ""), ({}, "")])
def test_the_activity_page_shows_how_a_call_ended(node, detail, shown):
    assert _page_says(node, detail) == shown


@pytest.mark.parametrize("code, error, shown", [(-1, "BLOCKED: the person's rule", "blocked"), (-1, "Command timed out", "error"),
                                                (0, "the output could not be read", "error"), (3, None, "exit 3"), (0, None, "exit 0")])
def test_hermes_own_terminal_answer_reads_the_same_on_the_page_as_before(node, hermes, tmp_path, code, error, shown):
    """Hermes' terminal tool gives a refused or failed command BOTH an exit code and an error: the error is what counts."""
    answer = json.dumps({"output": "", "exit_code": code, "error": error})
    hermes["post_tool_call"](tool_name="terminal", result=answer, session_id="s", tool_call_id="c")
    [detail] = _after(_stored(tmp_path))
    assert _page_says(node, detail) == _page_says(node, {"result": answer}) == shown   # the new row, and an older one
