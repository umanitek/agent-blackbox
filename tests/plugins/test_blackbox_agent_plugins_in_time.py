"""The plugin files Blackbox writes for OpenCode and Cline refuse a call whose hook ran out of time.

Both start the hook runner themselves. When it was stopped for taking too long they read an empty answer as "no
finding" and the call ran. Contract, on the real files run in Node against a stand-in runner: no answer in time
refuses the call with Blackbox's words; an answer that allows lets it run; a runner that can not start lets it run
(broken Blackbox: fail-open); an output that could not be checked in time is passed on.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys

import pytest

from plugins.blackbox.agent_hooks.protect import own_files
from plugins.blackbox.kernel import agent_hosts as hosts

NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node runs the plugin files: install it to run these")

#: What each plugin file is asked, and what it made of a call: "refused: <why>" or "ran".
DRIVE = {
    "opencode": """const p = await (await import(process.argv[2])).BlackboxPlugin({});
try { await p["tool.execute.before"]({ tool: "bash", sessionID: "", callID: "c" }, { args: {} }); console.log("ran"); } catch (e) { console.log("refused: " + e.message); }
const out = { output: "text" }; await p["tool.execute.after"]({ tool: "bash", sessionID: "", callID: "c" }, out); console.log(out.output);""",
    "opencode-v2": """const hooks = {}; await (await import(process.argv[2])).default.setup({ tool: { hook: async (n, f) => { hooks[n] = f; } } });
try { await hooks["execute.before"]({ tool: "bash", input: {}, id: "c" }); console.log("ran"); } catch (e) { console.log("refused: " + e.message); }
const ev = { status: "completed", tool: "bash", id: "c", result: { content: "text" } }; await hooks["execute.after"](ev); console.log(ev.result.content);""",
    "cline": """const p = (await import(process.argv[2])).default;
const b = await p.hooks.beforeTool({ toolCall: { toolName: "bash" }, input: {} }); console.log(b?.skip ? "refused: " + b.reason : "ran");
const a = await p.hooks.afterTool({ toolCall: { toolName: "bash" }, input: {}, result: { output: "text" } }); console.log(a?.result?.output ?? "text");""",
}
ALLOWS = "print('{}')"
STAND_INS = {"slow": [sys.executable, "-c", "import threading; threading.Event().wait(60)"], "allows": [sys.executable, "-c", ALLOWS],
             "missing": ["/nonexistent/python"], "fails": [sys.executable, "-c", "raise SystemExit(3)"],
             "is killed": [sys.executable, "-c", "import os; os.kill(os.getpid(), 9)"], "says nonsense": [sys.executable, "-c", "print('{')"]}


def _plugin_file(form: str, home) -> str:
    host = hosts.BY_ID["opencode" if form.startswith("opencode") else "cline"]
    path = host.config_path(home) if form == "opencode" else None
    if path is None:
        wanted = "opencode-v2" if form == "opencode-v2" else "cline-plugin"
        path = next(target for target, (_where, kind) in zip(host.companion_paths(home), host.companions) if kind == wanted)
    return str(path)


@pytest.mark.parametrize("form", sorted(DRIVE))
@pytest.mark.parametrize("runner,first", [("slow", "refused"), ("allows", "ran"), ("missing", "ran"), ("fails", "refused"), ("is killed", "refused"),
                                          ("says nonsense", "refused")])
def test_a_call_not_checked_in_time_is_refused_and_every_other_goes_on(tmp_path, monkeypatch, form, runner, first):
    monkeypatch.setattr(own_files, "PLUGIN_WAIT_MS", 400 if runner == "slow" else 20_000)
    host = hosts.BY_ID["opencode" if form.startswith("opencode") else "cline"]
    assert own_files.install(host, tmp_path, {event: (STAND_INS[runner], "x") for event in host.events}).ok
    module = tmp_path / "plugin.mjs"
    shutil.copyfile(_plugin_file(form, tmp_path), module)
    (tmp_path / "drive.mjs").write_text(DRIVE[form], encoding="utf-8")
    done = subprocess.run([NODE, str(tmp_path / "drive.mjs"), module.as_uri()], capture_output=True, text=True, timeout=60, check=False)
    lines = done.stdout.splitlines()
    assert lines and lines[0].startswith(first), done.stdout + done.stderr
    assert (own_files.NOT_CHECKED_IN_TIME in lines[0]) == (runner == "slow")
    assert lines[1] == "text"   # the output of a call that ran is never withheld for being slow


def test_the_words_are_written_as_a_string_the_file_can_hold(tmp_path):
    host = hosts.BY_ID["opencode"]
    assert own_files.install(host, tmp_path, {event: (["x"], "x") for event in host.events}).ok
    assert json.dumps(own_files.NOT_CHECKED_IN_TIME) in host.config_path(tmp_path).read_text(encoding="utf-8")
