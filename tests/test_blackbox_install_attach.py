"""The installers protect their own Hermes home, and every other agent — now and later — on ONE yes.

Hermes catalog review (22cb7e62, KI-429 / LES-067): every Hermes profile is its own trust and
credential boundary, so Blackbox must not join them by a silent default. 2026-11-19 (product decision:
"every new profile and every new instance, automatically"): the installer asks ONCE whether to
protect every agent on the machine now and every one added later. Enter or no answer is yes (the
question is on screen; on an upgrade no answer changes nothing); "n" is saved and changes nothing more; no terminal asks nothing and protects only the
installer's own home. BLACKBOX_AUTO_ATTACH=1/0 answers for scripts and for Hermes Desktop's setup switch,
an earlier yes or no is kept on a re-run (BB-458), and the one writer of the setting is
`blackbox attach --all --auto` (tests/plugins/test_blackbox_attach_auto.py). These tests run the
installer's real functions with a fake `hermes` that records what it is asked.

2026-12-25 (BB-171, decided by the PM): ``blackbox attach --all`` now protects the coding agents found too. An
installer's run is automatic (a saved answer, a variable, or a question whose silence is yes), so it passes
``--leave-switched-off``: a coding agent the person switched off stays off; only their own ``blackbox attach --all``
protects it again.
"""

from __future__ import annotations

import os
import pty
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO / "scripts" / "blackbox-install.sh"
INSTALL_PS1 = REPO / "scripts" / "blackbox-install.ps1"


def _body(name: str) -> str:
    text = INSTALL_SH.read_text(encoding="utf-8")
    match = re.search(rf"^{re.escape(name)}\(\)\s*\{{\s*\n(?P<body>.*?)^\}}", text, re.MULTILINE | re.DOTALL)
    assert match is not None, f"{name}() not found"
    return match["body"]


def _run(tmp_path: Path, *, answer: str = "no-terminal", saved: str = "", env: dict[str, str] | None = None) -> list[str]:
    """Run attach_all_agents; *answer* is what the terminal question returns: "yes", "no" or
    "no-terminal" (the real ask returns 2 when nobody answered); *saved* the saved setting ("" none)."""
    calls = tmp_path / "calls"
    calls.write_text("", encoding="utf-8")
    hermes = tmp_path / "hermes"
    hermes.write_text(f'#!/bin/sh\necho "$*" >> {shlex.quote(str(calls))}\nexit 0\n', encoding="utf-8")
    hermes.chmod(0o755)
    asked = tmp_path / "asked"
    script = f"""
HERMES_BIN={shlex.quote(str(hermes))}
HERMES_HOME={shlex.quote(str(tmp_path / "hermes-home"))}
heading() {{ :; }}; step() {{ :; }}; ok() {{ :; }}; warn() {{ :; }}
own_settings_write() {{ "$@"; }}
saved_auto_attach() {{ echo {shlex.quote(saved)}; }}
ask_protect_every_agent() {{ echo asked > {shlex.quote(str(asked))}; return {dict(yes=0, no=1).get(answer, 2)}; }}
auto_attach_answer() {{
{_body("auto_attach_answer")}
}}
attach_all_agents() {{
{_body("attach_all_agents")}
}}
attach_all_agents
"""
    clean = {k: v for k, v in os.environ.items() if k not in ("BLACKBOX_AUTO_ATTACH", "BLACKBOX_ATTACH_ALL")}
    result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False, env={**clean, **(env or {})})
    assert result.returncode == 0, result.stderr
    return calls.read_text(encoding="utf-8").splitlines() + (["<asked>"] if asked.exists() else [])


def _own(tmp_path: Path) -> str:
    """The one call every run makes. An agent the person switched off stays off (BB-459)."""
    return f"blackbox attach {tmp_path / 'hermes-home'} --leave-switched-off"


def test_a_yes_protects_every_agent_now_and_later(tmp_path):
    assert _run(tmp_path, answer="yes") == [_own(tmp_path), "blackbox attach --all --auto --leave-switched-off", "<asked>"]


def test_a_no_changes_nothing_more_and_is_asked_once(tmp_path):
    assert _run(tmp_path, answer="no") == [_own(tmp_path), "blackbox attach --no-auto", "<asked>"], "and is saved (BB-458)"


def test_with_no_terminal_only_the_installers_own_home_is_protected(tmp_path):
    calls = _run(tmp_path, answer="no-terminal")
    assert "blackbox attach --no-auto" not in calls, "nobody said no"
    assert calls[:1] == [_own(tmp_path)] and not any("--all" in call or "--auto" in call for call in calls)


@pytest.mark.parametrize("value", ["1", "true", "YES", "on"])
def test_blackbox_auto_attach_answers_yes_without_asking(tmp_path, value):
    assert _run(tmp_path, env={"BLACKBOX_AUTO_ATTACH": value}) == [_own(tmp_path), "blackbox attach --all --auto --leave-switched-off"]


@pytest.mark.parametrize("value", ["0", "false", "no"])
def test_blackbox_auto_attach_answers_no_without_asking(tmp_path, value):
    assert _run(tmp_path, answer="yes", env={"BLACKBOX_AUTO_ATTACH": value}) == [_own(tmp_path)]


def test_an_earlier_yes_is_kept_on_a_rerun_without_asking(tmp_path):
    assert _run(tmp_path, answer="no", saved="true") == [_own(tmp_path), "blackbox attach --all --auto --leave-switched-off"]


@pytest.mark.parametrize("value", ["1", "true", "YES"])
def test_attach_all_still_protects_every_agent_now_after_a_no(tmp_path, value):
    calls = _run(tmp_path, answer="no", env={"BLACKBOX_ATTACH_ALL": value})
    assert calls == [_own(tmp_path), "blackbox attach --no-auto", "blackbox attach --all --leave-switched-off", "<asked>"]


def test_an_earlier_no_is_kept_on_an_upgrade_without_asking(tmp_path):
    """BB-458: only a saved yes was remembered; the question came again and 30 s of silence turned protection on."""
    assert _run(tmp_path, answer="yes", saved="false") == [_own(tmp_path)]


def test_settings_that_can_not_be_read_are_not_answered_for_the_person(tmp_path):
    assert _run(tmp_path, answer="yes", saved="unreadable") == [_own(tmp_path)]


@pytest.mark.parametrize("config, said", [
    (None, ""), ("model: x\n", ""), ("plugins:\n  entries:\n    blackbox:\n      mode: block\n", ""),
    ("plugins:\n  entries:\n    blackbox:\n      auto_attach: true\n", "true"),
    ("plugins:\n  entries:\n    blackbox:\n      auto_attach: false\n", "false"),
    ("plugins:\n  entries:\n    blackbox:\n      auto_attach: 'no'\n", "false"),
    ("plugins: [unclosed\n", "unreadable"), ("", "unreadable")])
def test_the_saved_answer_is_a_yes_a_no_none_or_could_not_tell(tmp_path, config, said):
    if config is not None:
        (tmp_path / "config.yaml").write_text(config, encoding="utf-8")
    (tmp_path / "bin").mkdir()
    python = tmp_path / "bin" / "python"   # a wrapper: a link would lose the environment's YAML library
    python.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n', encoding="utf-8")
    python.chmod(0o755)
    script = f"VENV_DIR={shlex.quote(str(tmp_path))}\nHERMES_HOME={shlex.quote(str(tmp_path))}\nsaved_auto_attach() {{\n{_body('saved_auto_attach')}\n}}\nsaved_auto_attach"
    done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, check=False)
    assert done.stdout.strip() == said, done.stderr


def _asked(tmp_path: Path, typed: bytes, *, new: bool) -> int:
    """What the real question answers on a terminal where *typed* is typed (b"": nobody answers)."""
    script = f"""step() {{ :; }}
BLACKBOX_AUTO_ATTACH_PROMPT_SECONDS=1
BLACKBOX_NEW_INSTALL={"true" if new else "false"}
ask_protect_every_agent() {{
{_body("ask_protect_every_agent")}
}}
ask_protect_every_agent"""
    path = tmp_path / "ask.sh"
    path.write_text(script, encoding="utf-8")
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvp("bash", ["bash", str(path)])
    if typed:
        os.write(terminal, typed)
    try:
        while os.read(terminal, 1024):
            pass
    except OSError:
        pass   # the terminal closed: the script ended
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


@pytest.mark.parametrize("typed, new, answered", [
    (b"n\n", True, 1), (b"n\n", False, 1), (b"\n", True, 0), (b"\n", False, 0), (b"y\n", False, 0),
    (b"", True, 0),      # a new install: the question says silence is yes
    (b"", False, 2)])    # an upgrade: silence changes nothing
def test_silence_is_a_yes_only_on_a_new_install(tmp_path, typed, new, answered):
    assert _asked(tmp_path, typed, new=new) == answered


def test_the_question_says_now_and_later_and_defaults_to_yes():
    body = _body("ask_protect_every_agent")
    assert "[Y/n]" in body and "now and later" in body and "/dev/tty" in body
    assert re.search(r"n\|N\|no\|NO\|No\) return 1", body) and "*) return 0" in body   # only an explicit no declines


def test_the_windows_installer_asks_the_same_once_and_uses_the_same_writer():
    text = INSTALL_PS1.read_text(encoding="utf-8-sig")
    body = text[text.index("function Get-AutoAttachAnswer"):text.index("# -- Guided next steps")]
    calls = [line.strip() for line in body.splitlines() if "& $HermesBin blackbox attach" in line]
    assert calls == [f"Invoke-OwnSettingsStep {{ & $HermesBin blackbox attach {asked} }}"   # it may write config.yaml: noted for the rollback
                     for asked in ("$HermesHome --leave-switched-off", "--no-auto", "--all --auto --leave-switched-off", "--all --leave-switched-off")]
    assert "[Y/n]" in body and "BLACKBOX_AUTO_ATTACH" in body and "Test-InteractiveConsole" in body   # run: test_blackbox_install_windows_upgrade.py


def test_both_installer_copies_are_identical():
    setup = REPO / "plugins" / "blackbox" / "setup"
    assert (setup / "blackbox-install.sh").read_bytes() == INSTALL_SH.read_bytes()
    assert (setup / "blackbox-install.ps1").read_bytes() == INSTALL_PS1.read_bytes()


#: What the 1.2.0 and 1.5.0 installers wrote (their defaults were the same): never an ``auto_attach``, which was off.
SETTINGS_OF_1_5_0 = """model: mine
plugins:
  enabled:
    - blackbox
  entries:
    blackbox:
      mode: audit
      context_graph_id: umanitek/guardian-threats
      graph_peer_id: 12D3KooWpeer
      sync_interval: 3600
      report: false
      daily_report_limit: 100
      report_min_severity: high
      block_severity: critical
      dashboard_port: 9700
      llm: {enabled: false, provider: '', model: '', api_key: ''}
"""


def _upgrade_nobody_answers(tmp_path: Path, config: str) -> tuple[list[str], str]:
    """The installer's real steps about new agents, on a terminal where nobody answers and with no other trace of an
    earlier install (no manifest, helper, node or known checkout). Returns the hermes calls and the config afterwards."""
    text = INSTALL_SH.read_text(encoding="utf-8")
    home, log = tmp_path / "hermes-home", tmp_path / "calls"
    (tmp_path / "bin").mkdir()
    home.mkdir()
    (home / "config.yaml").write_text(config, encoding="utf-8")
    for name, does in (("python", f'exec {shlex.quote(sys.executable)} "$@"'), ("hermes", f'echo "$*" >>{shlex.quote(str(log))}')):
        (tmp_path / "bin" / name).write_text(f"#!/bin/sh\n{does}\n", encoding="utf-8")
        (tmp_path / "bin" / name).chmod(0o755)
    block = re.search(r"^enable_and_configure\(\) \{.*?<<'PYEOF'\n(.*?)^PYEOF", text, re.MULTILINE | re.DOTALL)
    assert block
    (tmp_path / "defaults.py").write_text(block.group(1), encoding="utf-8")
    names = [name for name in ("note_earlier_settings", "saved_auto_attach", "auto_attach_answer", "ask_protect_every_agent",
                               "attach_all_agents") if f"\n{name}() {{\n" in text]
    script = "\n".join([
        "heading() { :; }; step() { :; }; ok() { :; }; warn() { :; }; own_settings_write() { \"$@\"; }",
        f"HERMES_HOME={shlex.quote(str(home))}; HERMES_BIN={shlex.quote(str(tmp_path / 'bin' / 'hermes'))}; VENV_DIR={shlex.quote(str(tmp_path))}",
        "BLACKBOX_AUTO_ATTACH_PROMPT_SECONDS=1; BLACKBOX_NEW_INSTALL=true",   # what blackbox_was_installed answers without a trace
        *(f"{name}() {{\n{_body(name)}\n}}" for name in names),
        "type note_earlier_settings >/dev/null 2>&1 && note_earlier_settings",
        # main's order: the defaults are written before the question
        f'"$VENV_DIR/bin/python" {shlex.quote(str(tmp_path / "defaults.py"))} "$HERMES_HOME/config.yaml" mainnet-base g "" http://127.0.0.1:9320 /n /b',
        "attach_all_agents"])
    path = tmp_path / "upgrade.sh"
    path.write_text(script, encoding="utf-8")
    pid, terminal = pty.fork()
    if pid == 0:
        os.environ.pop("BLACKBOX_AUTO_ATTACH", None)
        os.execvp("bash", ["bash", str(path)])
    try:
        while os.read(terminal, 1024):
            pass
    except OSError:
        pass   # the terminal closed: the script ended
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
    return log.read_text(encoding="utf-8").splitlines(), (home / "config.yaml").read_text(encoding="utf-8")


def test_an_upgrade_from_1_5_0_nobody_answers_leaves_new_agents_unprotected_as_they_were(tmp_path):
    """No ``auto_attach`` meant off there, and no switch showed it, so its absence is not an unanswered question (BB-458)."""
    calls, config = _upgrade_nobody_answers(tmp_path, SETTINGS_OF_1_5_0)
    assert calls == [f"blackbox attach {tmp_path / 'hermes-home'} --leave-switched-off"]
    assert "auto_attach" not in config and "model: mine" in config


@pytest.mark.parametrize("config", ["model: mine\n",   # Hermes alone; and what `hermes plugins enable` itself writes
                                    "plugins:\n  entries:\n    blackbox:\n      allow_tool_override: false\n"])
def test_a_first_install_nobody_answers_still_protects_every_agent(tmp_path, config):
    calls, _config = _upgrade_nobody_answers(tmp_path, config)
    assert "blackbox attach --all --auto --leave-switched-off" in calls
