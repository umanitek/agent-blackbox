"""Each coding agent found here but not protected is NAMED, with the one command that protects it, by ``blackbox status``
and in the install's last lines (decided with LES-067 / KI-429, 1.10.0 release round).

An install with no terminal (the one-liner with stdin closed) protects no other agent without a yes: the catalogue rule
(LES-067) keeps that default off. But it was silent: Claude Code ended up on the machine, available and unprotected, and
nothing said so. Now ``blackbox status`` and the end of every install say plainly "These agents are NOT protected by
Blackbox yet: Claude Code", with ``blackbox attach --all --auto``, which protects every agent found, coding agents
included, before it returns (BB-171): the command printed is run here as printed and hooks the agent it named. The
words live once (``kernel.agent_hosts.not_protected``); an agent the person switched off is their choice and is not
named.
"""

from __future__ import annotations

import shlex
import subprocess
import sys
from pathlib import Path

from plugins.blackbox import agent_hooks, cli
from plugins.blackbox.kernel import agent_hosts

REPO = Path(__file__).resolve().parents[2]
TEXT = (REPO / "scripts" / "blackbox-install.sh").read_text(encoding="utf-8")
HEADLINE = "These agents are NOT protected by Blackbox yet: Claude Code."
COMMAND = "Protect every agent, now and later:  blackbox attach --all --auto"
ENTRY = "import sys; sys.argv[0] = 'hermes'; from hermes_cli.main import main; sys.exit(main())"


def _function(name: str) -> str:
    lines = TEXT[TEXT.index(f"\n{name}() {{\n") + 1:].splitlines(keepends=True)
    heredoc_end = None
    for index, line in enumerate(lines):
        if heredoc_end is not None:
            heredoc_end = None if line.strip() == heredoc_end else heredoc_end
        elif "<<" in line and not line.lstrip().startswith("#"):
            heredoc_end = line.split("<<", 1)[1].strip().strip("'").split()[0]
        elif line == "}\n":
            return "".join(lines[:index + 1])
    raise AssertionError(f"{name}() has no end")


def _machine(tmp_path: Path, claude: bool = True) -> dict[str, Path]:
    """A person's home with Claude Code on it (its ~/.claude) and none of Blackbox's hooks, and a hermes that runs
    Hermes' own entry over this checkout."""
    home = tmp_path / "home"
    (home / ".hermes").mkdir(parents=True)
    if claude:
        (home / ".claude").mkdir()
    hermes = tmp_path / "hermes"
    hermes.write_text(f"#!/bin/sh\nPYTHONPATH={shlex.quote(str(REPO))} exec {shlex.quote(sys.executable)} -P -c "
                      f"{shlex.quote(ENTRY)} \"$@\"\n", encoding="utf-8")
    hermes.chmod(0o755)
    return {"home": home, "hermes": hermes}


def _env(machine) -> dict[str, str]:
    home = machine["home"]
    return {"PATH": "/usr/bin:/bin", "HOME": str(home), "HERMES_HOME": str(home / ".hermes"),
            "BLACKBOX_HOME": str(home / ".hermes" / "blackbox"), "TZ": "UTC", "LANG": "C.UTF-8"}


def test_status_unprotected_names_claude_code_found_without_blackboxs_hooks(tmp_path):
    machine = _machine(tmp_path)
    done = subprocess.run([str(machine["hermes"]), "blackbox", "status", "--unprotected"], capture_output=True, text=True,
                          timeout=180, env=_env(machine), cwd="/", check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    assert HEADLINE in done.stdout and COMMAND in done.stdout, done.stdout + done.stderr


def test_status_unprotected_names_codex_whose_hooks_wait_for_the_persons_trust(tmp_path):
    """Seen on a fresh Linux install of 1.10.0: Codex was hooked but its hooks not yet trusted, so none ran. The full
    status said NOT protected; ``--unprotected`` (and so an install's last lines) printed nothing."""
    machine = _machine(tmp_path, claude=False)
    (machine["home"] / ".codex").mkdir()

    def blackbox(*words: str) -> str:
        done = subprocess.run([str(machine["hermes"]), "blackbox", *words], capture_output=True, text=True, timeout=240,
                              env=_env(machine), cwd="/", check=False, stdin=subprocess.DEVNULL)
        assert done.returncode == 0, done.stdout + done.stderr
        return done.stdout

    blackbox("attach", "--all")
    assert "!! Codex: trust-required" in blackbox("status")   # the control: hooked, and the full list says it
    said = blackbox("status", "--unprotected")
    assert "NOT protected" in said and "Codex: trust-required" in said and "/hooks" in said, said
    assert "coding agents:" not in said and COMMAND not in said, said   # only that; attaching again would not help


def test_with_no_unprotected_agent_status_unprotected_says_nothing(tmp_path):
    machine = _machine(tmp_path, claude=False)
    done = subprocess.run([str(machine["hermes"]), "blackbox", "status", "--unprotected"], capture_output=True, text=True,
                          timeout=180, env=_env(machine), cwd="/", check=False)
    assert done.returncode == 0 and "NOT protected" not in done.stdout, done.stdout + done.stderr


def test_the_full_status_list_ends_with_the_same_words(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(agent_hooks, "_home", lambda: tmp_path)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    (tmp_path / ".claude").mkdir()
    cli._print_coding_agents()
    out = capsys.readouterr().out
    assert "Claude Code: available" in out and out.rstrip().splitlines()[-2:] == agent_hosts.not_protected.notice(["Claude Code"])


def test_an_agent_the_person_switched_off_is_their_choice_and_not_named():
    assert agent_hosts.not_protected.notice([]) == []
    assert HEADLINE in "\n".join(agent_hosts.not_protected.notice(["Claude Code"]))


def test_a_non_interactive_install_with_claude_code_names_it_in_its_last_lines(tmp_path):
    """The install's guided last lines (next_steps), run with no terminal and Claude Code on the machine, end with the
    agent named and the command; the Linux install is the same script."""
    machine = _machine(tmp_path)
    script = f"""
heading() {{ echo "== $*"; }}
protection_summary() {{ echo "(protection summary)"; }}
print_sharing_notice() {{ echo "(sharing notice)"; }}
blackbox_store_description() {{ echo oxigraph; }}
read_blackbox_mode() {{ echo audit; }}
REPO_URL=https://example.invalid/agent-blackbox.git
BLACKBOX_DKG_DAEMON_URL=http://127.0.0.1:9
HERMES_BIN={shlex.quote(str(machine['hermes']))}
{_function("restart_agents_notice")}
{_function("unprotected_agents_notice")}
{_function("next_steps")}
next_steps </dev/null
"""
    path = tmp_path / "under-test.sh"
    path.write_text(script, encoding="utf-8")
    done = subprocess.run(["bash", str(path)], capture_output=True, text=True, timeout=180, env=_env(machine), cwd="/",
                          check=False, stdin=subprocess.DEVNULL)
    tail = [line for line in done.stdout.splitlines() if line.strip()][-2:]
    assert HEADLINE in tail[0] and COMMAND in tail[1], done.stdout + done.stderr


def test_the_printed_command_run_as_printed_protects_the_agent_it_named(tmp_path):
    """The words name a command; that command, run as printed through the person's hermes, puts Blackbox's hooks in
    Claude Code before it returns (BB-171), and afterwards nothing is named any more."""
    machine = _machine(tmp_path)
    printed = subprocess.run([str(machine["hermes"]), "blackbox", "status", "--unprotected"], capture_output=True,
                             text=True, timeout=180, env=_env(machine), cwd="/", check=False).stdout
    command = next(line for line in printed.splitlines() if COMMAND in line).split(":  ", 1)[1].split()
    assert command[0] == "blackbox", command
    done = subprocess.run([str(machine["hermes"]), *command], capture_output=True, text=True, timeout=240,
                          env=_env(machine), cwd="/", check=False, stdin=subprocess.DEVNULL)
    assert done.returncode == 0, done.stdout + done.stderr
    settings = (machine["home"] / ".claude" / "settings.json").read_text(encoding="utf-8")
    assert "blackbox" in settings.lower(), settings
    after = subprocess.run([str(machine["hermes"]), "blackbox", "status", "--unprotected"], capture_output=True,
                           text=True, timeout=180, env=_env(machine), cwd="/", check=False)
    assert "NOT protected" not in after.stdout, after.stdout + after.stderr


def _install_tail(tmp_path, answer: str) -> str:
    """The installer's real agent step and its last lines, as one install runs them with no terminal (*answer*: the
    BLACKBOX_AUTO_ATTACH an install was given, "" for none), on a home with Claude Code."""
    machine = _machine(tmp_path)
    script = f"""
heading() {{ echo "== $*"; }}
step() {{ echo "   $*"; }}
ok() {{ echo "OK $*"; }}
warn() {{ echo "WARN $*"; }}
protection_summary() {{ echo "(protection summary)"; }}
print_sharing_notice() {{ echo "(sharing notice)"; }}
blackbox_store_description() {{ echo oxigraph; }}
read_blackbox_mode() {{ echo audit; }}
saved_auto_attach() {{ echo false; }}
own_settings_write() {{ "$@"; }}
REPO_URL=https://example.invalid/agent-blackbox.git
BLACKBOX_DKG_DAEMON_URL=http://127.0.0.1:9
HERMES_BIN={shlex.quote(str(machine['hermes']))}
HERMES_HOME={shlex.quote(str(machine['home'] / '.hermes'))}
BLACKBOX_AUTO_ATTACH={shlex.quote(answer)}
{_function("ask_protect_every_agent")}
{_function("auto_attach_answer")}
{_function("attach_all_agents")}
{_function("restart_agents_notice")}
{_function("unprotected_agents_notice")}
{_function("next_steps")}
attach_all_agents </dev/null
next_steps </dev/null
"""
    path = tmp_path / "install-tail.sh"
    path.write_text(script, encoding="utf-8")
    done = subprocess.run(["bash", str(path)], capture_output=True, text=True, timeout=400, env=_env(machine), cwd="/",
                          check=False, stdin=subprocess.DEVNULL)
    return done.stdout + done.stderr


def test_an_install_whose_answer_is_yes_never_says_an_agent_it_protects_is_unprotected(tmp_path):
    """Seen on Windows (pwsh) and the same in bash: with the answer already yes, the first `blackbox attach <home>`
    said "These agents are NOT protected by Blackbox yet: Claude Code" a moment before the yes step protected it. The
    words are said once, in the install's last lines, about what is really still unprotected."""
    said = _install_tail(tmp_path, "1")
    assert "NOT protected by Blackbox yet" not in said, said


def test_an_install_with_no_yes_says_it_once_in_its_last_lines(tmp_path):
    said = _install_tail(tmp_path, "")
    assert said.count("NOT protected by Blackbox yet") == 1, said
    assert HEADLINE in [line for line in said.splitlines() if line.strip()][-2], said
