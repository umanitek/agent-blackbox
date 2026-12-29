"""What an upgrade by the Windows installer leaves as the person had it, and what the agents' hooks see meanwhile.

- The install lock: ``$BLACKBOX_HOME\\.install.lock`` is there from before the first change until after the last one, a
  rollback's too, in the form ``kernel.upgrade_window`` reads, so an unjudged call is refused while files are replaced.
- "Protect new agents": a saved no stays, silence is a yes only on a first install, and a missing ``auto_attach`` (off in
  1.2.0 to 1.5.0) stays missing on an upgrade. The macOS/Linux half: ``test_blackbox_install_attach.py``.
- A node moved out of the oldest layout goes back when the install fails: it holds the only copy of its keys.

These run the installer's OWN functions under PowerShell 7. Process ids, sharing and the console of a real Windows are
the Windows VM's to prove.
"""

from __future__ import annotations

import os
import pty
import re
import select
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from plugins.blackbox.kernel import upgrade_window
from tests import test_blackbox_install_windows_rollback as rollback
from tests.test_blackbox_install_attach import SETTINGS_OF_1_5_0
from tests.test_blackbox_install_windows_store_and_sync import OUTPUT, PWSH, TEXT, _function, _setting
from tests.waiting import wait_until

REPO = Path(__file__).resolve().parents[1]
MAIN = TEXT[TEXT.index("\nfunction Main {") + 1:]   # Main and the try/finally that runs it: the installer's last lines
#: Main's steps, each a stand-in here that says its name and whether the lock is seen by the engine's own rule.
STEPS = [name for name in dict.fromkeys(re.findall(r"^\s+([A-Z][a-z]+-[A-Za-z]+)", MAIN, re.MULTILINE))
         if not name.startswith("Write-") and not name.endswith(("-InstallLock", "-InstallRecord"))]
LOCK = ("Test-WasHere", "Test-PathInside", "Get-InstallLockHolder", "Enter-InstallLock", "Update-InstallLock", "Exit-InstallLock",
        "Remove-InstallPath", "Test-InstallPathLeft", "Get-InstallKeptPaths", "Restore-MovedNode")

pytestmark = pytest.mark.skipif(PWSH is None, reason="PowerShell (pwsh) is not installed")


def _script(home: Path, lines: list[str]) -> str:
    """The lock, the record and the rollback loaded; the installer's folders all under *home*."""
    names = dict.fromkeys([*OUTPUT, *rollback.FUNCTIONS, *LOCK])
    return "\n".join([
        '$ErrorActionPreference = "Stop"', f"$HermesHome = '{home / '.hermes'}'", "$BlackboxHome = Join-Path $HermesHome 'blackbox'",
        f"$DefaultRepoDir = '{home / 'agent-blackbox'}'; $DkgHome = Join-Path $DefaultRepoDir '.dkg'",
        "$DkgCliDir = Join-Path $DefaultRepoDir 'dkg'; $DkgBin = Join-Path $DkgCliDir 'none'; $DkgDaemonUrl = 'http://127.0.0.1:9'",
        f"$BlackboxShimDir = '{home / '.local' / 'bin'}'; $StartupTaskNames = @(); $SetupOnly = $false; $SkipDkg = $false",
        "$script:MovedNode = $null; $script:InstallRecord = $null; $script:InstallCommitted = $false; $script:InstallIncomplete = $false; $script:AddedUserPath = $null",
        "$InstallLockDir = Join-Path $BlackboxHome '.install.lock'; $script:InstallLock = ''; $script:InstallLockMadeFolders = @()",
        "function Invoke-BlackboxDkgControl { }", *(_function(name) for name in names), *lines])


def _run(tmp_path: Path, script: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    file = tmp_path / "under-test.ps1"
    file.write_text(script, encoding="utf-8")
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(file)], capture_output=True, text=True, timeout=60,
                          stdin=subprocess.DEVNULL, env={**os.environ, **(env or {})}, check=False)


def _main(tmp_path: Path, home: Path, fails_at: str = "") -> subprocess.CompletedProcess[str]:
    """The installer's real Main, lock, record and rollback; every other step only asks the engine whether it sees the lock."""
    ask = tmp_path / "ask.py"
    ask.write_text("import sys\nfrom plugins.blackbox.kernel import upgrade_window\n"
                   "print('SEEN' if upgrade_window.under_way(sys.argv[1]) else 'NOT-SEEN', sys.argv[2])\n", encoding="utf-8")
    say = f"& '{sys.executable}' '{ask}' $BlackboxHome"
    steps = [f"function {name} {{ {say} {name} | Write-Host; {'exit 1' if name == fails_at else ''} }}" for name in STEPS]
    steps += ["function Write-Banner { }", "function Test-RunsFromBlackboxCheckout { $true }", "function Test-EarlierInstall { $false }",
              f"function Undo-InstallCheckout {{ {say} ROLLBACK | Write-Host }}",
              "function Resolve-Repo { New-Item -ItemType Directory -Force -Path $DefaultRepoDir, (Join-Path $BlackboxHome 'state') | Out-Null }"]
    real = [_function("Start-InstallManifest"), _function("Write-InstallManifest")]
    real += [_function(name) for name in ("Stop-UnreadableSettings", "Invoke-SettingsPython", "Get-BlackboxSettings", "Get-BlackboxMode")]
    return _run(tmp_path, _script(home, [f"$env:TEMP = '{tmp_path}'; $VenvPython = '{sys.executable}'", *steps, *real, MAIN]),
                {"PYTHONPATH": str(REPO)})


# The install lock.

def test_the_engine_sees_the_lock_at_every_step_and_it_is_gone_at_the_end(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    done = _main(tmp_path, home)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "NOT-SEEN" not in done.stdout and done.stdout.count("SEEN") >= 10, done.stdout
    listed = (home / ".hermes" / "blackbox" / "install-manifest" / "manifest.tsv").read_text(encoding="utf-8")
    assert f"host\t{home / '.hermes'}\n" in listed   # made by this run (the lock was first in it), so uninstall offers it
    assert (home / ".hermes" / "blackbox" / "state").is_dir() and not (home / ".hermes" / "blackbox" / ".install.lock").exists()


@pytest.mark.parametrize("fails_at", ["Test-MachineMemory", "Protect-AllAgents"])
def test_a_failed_install_holds_the_lock_through_its_rollback_and_then_leaves_nothing(tmp_path, fails_at):
    home = tmp_path / "home"
    home.mkdir()
    done = _main(tmp_path, home, fails_at)
    assert done.returncode == 1 and f"SEEN {fails_at}" in done.stdout and "NOT-SEEN" not in done.stdout, done.stdout + done.stderr
    if fails_at == "Protect-AllAgents":
        assert "SEEN ROLLBACK" in done.stdout and "Checked: the Blackbox program and your settings are as they were before this attempt." in done.stdout, done.stdout
    assert list(home.iterdir()) == [], done.stdout


def test_a_failed_upgrade_keeps_what_was_there_and_takes_only_its_lock(tmp_path):
    home = tmp_path / "home"
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    (home / ".hermes" / "blackbox" / "audit.jsonl").write_text("history\n", encoding="utf-8")
    done = _main(tmp_path, home, "Install-Dkg")
    assert done.returncode == 1 and "SEEN ROLLBACK" in done.stdout, done.stdout + done.stderr
    assert [path.name for path in home.iterdir()] == [".hermes"]
    assert not (home / ".hermes" / "blackbox" / ".install.lock").exists()
    assert (home / ".hermes" / "blackbox" / "audit.jsonl").read_text(encoding="utf-8") == "history\n"


@pytest.mark.parametrize("content", ["", "model: [a,\n"], ids=["empty", "cut off"])
def test_an_upgrade_stops_at_damaged_settings_before_the_node_is_touched(tmp_path, content):
    """An earlier install's manifest answered "is this an upgrade?" before the settings were read, so the stop came after."""
    home = tmp_path / "home"
    (home / ".hermes" / "blackbox" / "install-manifest").mkdir(parents=True)
    config = home / ".hermes" / "config.yaml"
    config.write_text(content, encoding="utf-8")
    done = _main(tmp_path, home)
    assert done.returncode == 1 and "SEEN Install-PythonEnv" in done.stdout, done.stdout + done.stderr
    assert "Install-Dkg" not in done.stdout and "Install-BlackboxCommand" not in done.stdout, done.stdout
    assert f"the settings in {config} could not be read" in done.stdout and config.read_text(encoding="utf-8") == content


def _lock(home: Path) -> Path:
    return home / ".hermes" / "blackbox" / ".install.lock"


def test_a_second_install_is_refused_except_the_setup_the_first_one_started(tmp_path):
    """`hermes blackbox setup` runs this installer again, as a child of the one that holds the lock."""
    (tmp_path / "one").mkdir()
    (tmp_path / "two").mkdir()
    home = tmp_path / "home"
    file = tmp_path / "one" / "first.ps1"
    file.write_text(_script(home, ["Enter-InstallLock", "Start-Sleep -Seconds 50"]), encoding="utf-8")
    first = subprocess.Popen([PWSH, "-NoProfile", "-NonInteractive", "-File", str(file)], stdin=subprocess.DEVNULL)
    try:
        wait_until(lambda: (_lock(home) / "pid").exists() and (_lock(home) / "pid").read_text(encoding="utf-8-sig").strip() == str(first.pid),
                   timeout=30, what="the first run holding the lock")
        assert upgrade_window.under_way(str(home / ".hermes" / "blackbox"))
        body = _script(home, ["try { Enter-InstallLock; 'TOOK'; \"HERE=$(Test-WasHere $BlackboxHome)\" } finally { Exit-InstallLock }"])
        second = _run(tmp_path / "two", body)
        assert second.returncode == 1 and "TOOK" not in second.stdout
        assert f"Another Blackbox install is already running (process {first.pid})" in second.stdout
        child = _run(tmp_path / "two", body, {"BLACKBOX_INSTALL_LOCK_HOLDER": str(first.pid),
                                                "BLACKBOX_INSTALL_LOCK_MADE": f"{home / '.hermes' / 'blackbox'}|{home / '.hermes'}"})
        assert child.returncode == 0 and "TOOK" in child.stdout and "HERE=False" in child.stdout, child.stdout + child.stderr
        assert (_lock(home) / "pid").read_text(encoding="utf-8-sig").strip() == str(first.pid)   # still the first run's
    finally:
        first.kill()
        first.wait(timeout=10)


def test_the_setup_an_existing_hermes_runs_is_told_who_holds_the_lock(tmp_path):
    done = _run(tmp_path, _script(tmp_path / "home", [
        "$StoreBackend = 'auto'", "function Fake-Hermes { \"$args|$env:BLACKBOX_INSTALL_LOCK_HOLDER|\" | Write-Host; $global:LASTEXITCODE = 0 }",
        _function("Install-IntoExistingHermes"), "\"ME=$PID\"", "Install-IntoExistingHermes 'Fake-Hermes'"]))
    me = re.search(r"ME=(\d+)", done.stdout)
    assert me and f"blackbox setup|{me[1]}|" in done.stdout, done.stdout + done.stderr


@pytest.mark.parametrize("holder", ["gone", "another program's by now", "never written"])
def test_a_lock_a_killed_install_left_is_taken_over(tmp_path, holder):
    """Windows gives a process id out again soon: a process younger than the lock does not hold it."""
    home = tmp_path / "home"
    _lock(home).mkdir(parents=True)
    gone = subprocess.run([sys.executable, "-c", "import os; print(os.getpid())"], capture_output=True, text=True, check=True).stdout.strip()
    if holder != "never written":
        (_lock(home) / "pid").write_text((gone if holder == "gone" else str(os.getpid())) + "\n", encoding="utf-8")
        os.utime(_lock(home) / "pid", (1_600_000_000, 1_600_000_000))
    done = _run(tmp_path, _script(home, ["try { Enter-InstallLock; 'TOOK' } finally { Exit-InstallLock }"]))
    assert done.returncode == 0 and "TOOK" in done.stdout, done.stdout + done.stderr
    assert not _lock(home).exists()


def test_each_step_keeps_a_long_install_inside_the_time_a_lock_counts(tmp_path):
    """On Windows the engine can not ask whether the holder still runs: only the folder's age says it (LOCK_COUNTS_SECONDS)."""
    home = tmp_path / "home"
    done = _run(tmp_path, _script(home, ["Enter-InstallLock", "[IO.Directory]::SetLastWriteTimeUtc($InstallLockDir, [DateTime]::UtcNow.AddHours(-1))",
                                         "Update-InstallLock", "([DateTime]::UtcNow - (Get-Item -LiteralPath $InstallLockDir -Force).LastWriteTimeUtc).TotalSeconds"]))
    assert done.returncode == 0 and abs(float(done.stdout.split()[-1])) < 60, done.stdout + done.stderr


# The node of the oldest layout.

@pytest.mark.parametrize("can_go_back", [True, False])
def test_a_failed_install_never_deletes_the_keys_of_a_node_it_moved(tmp_path, can_go_back):
    home = tmp_path / "home"
    old = home / ".hermes" / "blackbox" / "dkg"
    old.mkdir(parents=True)
    (old / "config.json").write_text('{"name": "mine"}', encoding="utf-8")
    (old / "agent-keystore.json").write_text("the only copy", encoding="utf-8")
    broken = "" if can_go_back else "function Move-Item { throw 'a program has it open' }"
    done = _run(tmp_path, _script(home, [
        f"Set-Variable -Name HOME -Value '{home}' -Force", _function("Move-LegacyBlackboxDkgHome"),
        "try {", "Start-InstallRecord", "$null = Move-LegacyBlackboxDkgHome",
        "Set-Content -LiteralPath (Join-Path $DkgHome 'config.json') -Value 'the new settings'", broken, "exit 1", "} finally { Undo-Install }"]))
    where = old if can_go_back else home / "agent-blackbox" / ".dkg"
    assert (where / "agent-keystore.json").read_text(encoding="utf-8") == "the only copy", done.stdout + done.stderr
    if can_go_back:
        assert (old / "config.json").read_text(encoding="utf-8") == '{"name": "mine"}'
        assert not (home / "agent-blackbox").exists() and "Checked: the Blackbox program and your settings are as they were before this attempt." in done.stdout
    else:
        assert str(where) in done.stdout.split("still here:")[1], done.stdout


# Protect new agents.

def _agents(tmp_path: Path, config: str | None, *, typed: bytes | None = b"", traces: tuple[str, ...] = (),
            env: dict[str, str] | None = None) -> tuple[list[str], str, str]:
    """The installer's real steps about new agents, in Main's order. *typed* at the question on a terminal (b"": nobody
    answers; None: no terminal); *traces*: files of an earlier install. Returns the hermes calls, the config, the output."""
    home, log = tmp_path / "home", tmp_path / "calls"
    (home / ".hermes").mkdir(parents=True)
    (tmp_path / "temp").mkdir()
    log.write_text("", encoding="utf-8")
    if config is not None:
        (home / ".hermes" / "config.yaml").write_text(config, encoding="utf-8")
    for trace in traces:
        (home / trace).parent.mkdir(parents=True, exist_ok=True)
        (home / trace).write_text("{}", encoding="utf-8")
    names = ("Stop-UnreadableSettings", "Invoke-SettingsPython", "Get-BlackboxSettings", "Get-BlackboxMode", "Restore-LostSettings", "Enable-AndConfigure",
             "Test-InteractiveConsole", "Read-AnswerWithin", "Test-BlackboxDkgState", "Test-EarlierInstall", "Get-AutoAttachAnswer",
             "Request-ProtectEveryAgent", "Protect-AllAgents")
    file = tmp_path / "agents.ps1"
    file.write_text(_script(home, [
        f"$env:TEMP = '{tmp_path / 'temp'}'; $VenvPython = '{sys.executable}'; $HermesBin = 'Fake-Hermes'",
        f"function Fake-Hermes {{ Add-Content -LiteralPath '{log}' -Value ($args -join ' '); $global:LASTEXITCODE = 0 }}",
        f"Set-Variable -Name HOME -Value '{home}' -Force", "$ContextGraphId = 'g'; $GraphPeerId = 'p'; $RepoDir = '/none'",
        _setting("AutoAttachPromptSeconds"), *(_function(name) for name in names),
        "$script:EarlierInstall = Test-EarlierInstall", "Enable-AndConfigure", "Protect-AllAgents"]), encoding="utf-8")
    environment = {**{k: v for k, v in os.environ.items() if k not in ("BLACKBOX_AUTO_ATTACH", "BLACKBOX_ATTACH_ALL")},
                   "PYTHONPATH": str(REPO), "BLACKBOX_AUTO_ATTACH_PROMPT_SECONDS": "3" if typed else "1", "TERM": "xterm", **(env or {})}
    if typed is None:
        output = subprocess.run([PWSH, "-NoProfile", "-File", str(file)], capture_output=True, text=True, stdin=subprocess.DEVNULL,
                                timeout=60, env=environment, check=False).stdout
    else:
        output = _on_a_terminal([PWSH, "-NoProfile", "-File", str(file)], typed, environment)
    calls = [line for line in log.read_text(encoding="utf-8").splitlines() if line.startswith("blackbox attach")]
    path = home / ".hermes" / "config.yaml"
    return calls, path.read_text(encoding="utf-8") if path.exists() else "", output


def _on_a_terminal(command: list[str], typed: bytes, environment: dict[str, str]) -> str:
    pid, terminal = pty.fork()
    if pid == 0:
        os.execvpe(command[0], command, environment)
    seen, deadline = b"", time.monotonic() + 20
    try:
        while True:
            if not select.select([terminal], [], [], max(0.0, deadline - time.monotonic()))[0]:
                os.kill(pid, signal.SIGKILL)   # it waits for an answer for good
                break
            chunk = os.read(terminal, 4096)
            if not chunk:
                break
            seen += chunk
            if b"\x1b[6n" in chunk:
                os.write(terminal, b"\x1b[1;1R")   # .NET asks a terminal where its cursor is, and waits
            if typed and b"[Y/n]" in seen:
                os.write(terminal, typed)
                typed = b""
    except OSError:
        pass   # the terminal closed: the script ended
    os.waitpid(pid, 0)
    os.close(terminal)
    return seen.decode(errors="replace")


def _own(tmp_path: Path) -> str:
    return f"blackbox attach {tmp_path / 'home' / '.hermes'} --leave-switched-off"


EVERY = "blackbox attach --all --auto --leave-switched-off"
SAVED_NO = "model: mine\nplugins:\n  entries:\n    blackbox:\n      mode: audit\n      auto_attach: false\n"


def test_the_main_hermes_home_the_person_switched_off_stays_off(tmp_path):
    assert _agents(tmp_path, SAVED_NO, typed=None)[0][:1] == [_own(tmp_path)]


def test_an_upgrade_from_1_5_0_nobody_answers_leaves_new_agents_unprotected_as_they_were(tmp_path):
    calls, config, output = _agents(tmp_path, SETTINGS_OF_1_5_0)
    assert "[Y/n]" in output and "no change in 1s" in output, output
    assert calls == [_own(tmp_path)] and "auto_attach" not in config and "model: mine" in config


@pytest.mark.parametrize("trace", [".hermes/blackbox/install-manifest/installed-at", "agent-blackbox/.dkg/config.json",
                                   ".hermes/blackbox/dkg/config.json", ".local/bin/blackbox.cmd"])
def test_an_earlier_installs_other_traces_prove_it_too(tmp_path, trace):
    assert _agents(tmp_path, "model: mine\n", traces=(trace,))[0] == [_own(tmp_path)]


@pytest.mark.parametrize("config", [None, "model: mine\n",   # and what `hermes plugins enable` itself writes
                                    "plugins:\n  entries:\n    blackbox:\n      allow_tool_override: false\n"])
def test_a_first_install_nobody_answers_still_protects_every_agent(tmp_path, config):
    calls, _config, output = _agents(tmp_path, config)
    assert calls == [_own(tmp_path), EVERY] and "yes in 1s" in output, output


def test_a_saved_no_is_kept_without_asking(tmp_path):
    calls, config, output = _agents(tmp_path, SAVED_NO, typed=b"y\r")
    assert calls == [_own(tmp_path)] and "[Y/n]" not in output and "auto_attach: false" in config


@pytest.mark.parametrize("typed, then", [(b"n\r", "blackbox attach --no-auto"), (b"\r", EVERY), (b"y\r", EVERY)])
def test_an_answer_on_an_upgrade_is_taken_and_a_no_is_saved(tmp_path, typed, then):
    assert _agents(tmp_path, SETTINGS_OF_1_5_0, typed=typed)[0] == [_own(tmp_path), then]


@pytest.mark.parametrize("value, calls", [("1", [EVERY]), ("0", [])])
def test_the_variable_answers_over_a_saved_one(tmp_path, value, calls):
    assert _agents(tmp_path, SAVED_NO, typed=None, env={"BLACKBOX_AUTO_ATTACH": value})[0] == [_own(tmp_path), *calls]


def test_with_no_terminal_nothing_is_decided(tmp_path):
    assert _agents(tmp_path, "model: mine\n", typed=None)[0] == [_own(tmp_path)]
