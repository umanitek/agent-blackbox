"""A hook event is believed only from the real hook runner, not from any program that names its path.

Security finding (LOOP-002 cycle 51; re-check of the dashboard-token Critical M-A7's second half,
forged hook events, after its fix landed on land/engine-2026-12-12 @ e5e50d0cdb; map N2/N36).
The landed fix (``agent_hooks/observe/sender.py``) believes an event only when the process holding
the connection runs the installed hook runner, its parent is the pid the event names, and an
ancestor is the agent's real program. "Runs the runner" (``_runs_the_runner``) is any argument that
resolves to the runner's path. So ``python3 -c '<open a socket, post an event>'
~/.../agent-hooks/runner.py``, started from inside the agent's own tree (its shell tool), passes:
the forged program only has to NAME the runner, not run it. The fix's own doc accepts that a
process the agent starts counts as the agent. But then any program can forge any event (fake
clean verdicts, "sandboxed", a completed call that never ran) as long as it carries the runner path
as a spare argument.

Contract: a process whose command runs inline code (``-c``) or names the runner anywhere but as the
script it runs is not the runner; the runner started as ``<python> <runner.py> <event>`` is. Red on
e5e50d0cdb.

Review of FIX-0935 (ccc5de19b9), proven with real processes: (a) ANY program named python3 was believed
(a one-line C binary run as ``python3 -I runner.py``); (b) a virtual environment's ``bin/python -I
runner.py`` was believed, and a ``.pth`` in its library folder RAN code (``-I`` does not stop it). Now the
interpreter is one of those the hook launcher was written with (its real path, no ``pyvenv.cfg`` beside
it), ``argv[0]`` is that path exactly, and the launcher runs it ``-I -S``.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.agent_hooks.observe import sender
from tests.waiting import wait_until


@pytest.fixture
def runner(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    path = tmp_path / "bb" / "agent-hooks" / "runner.py"
    path.parent.mkdir(parents=True)
    path.write_text("# the installed runner\n", encoding="utf-8")
    return str(path)


PYTHON = "/usr/bin/python3"   # a believed base interpreter (the kernel's record and argv[0] alike)
BELIEVED = frozenset({PYTHON})


def runs(argv, exe=PYTHON, believed=BELIEVED, hashes=None):
    from plugins.blackbox.kernel.agent_hosts import runner_record
    return sender._runs_the_runner(argv, exe, believed, {PYTHON: runner_record.digest(PYTHON)} if hashes is None else hashes)


def test_the_runner_started_as_the_launcher_starts_it_is_believed(runner):
    assert runs([PYTHON, "-I", "-S", runner, "pre_tool_call"])


@pytest.mark.parametrize("argv", [
    [PYTHON, "-I", "-S", "-c", "import socket  # posts its own event", "RUNNER"],
    ["/bin/sh", "-c", "exec python3 -c pass", "RUNNER"],
    [PYTHON, "-I", "-S", "/tmp/forger.py", "RUNNER"],
], ids=["python -c with the runner as a spare argument", "shell -c", "another script naming the runner"])
def test_a_program_that_only_names_the_runner_is_not_believed(runner, argv):
    argv = [runner if word == "RUNNER" else word for word in argv]
    assert not runs(argv, exe=argv[0]), f"{argv} names the runner without running it"


@pytest.mark.parametrize("argv", [
    [PYTHON, "-u", "-I", "-B", "-S", "RUNNER", "gemini-cli", "prompt"],
    [PYTHON, "-S", "-I", "RUNNER", "codex", "pre_tool"],
], ids=["plain flags", "either order"])
def test_plain_flags_around_the_isolation_flags_are_believed(runner, argv):
    assert runs([runner if word == "RUNNER" else word for word in argv])


@pytest.mark.parametrize("argv", [
    [PYTHON, "-I", "-S", "-m", "pdb", "RUNNER"],
    [PYTHON, "-I", "-S", "-X", "importtime", "RUNNER"],
    [PYTHON, "-I", "-S", "RUNNER.copy"],
], ids=["python -m", "an option that takes a value", "another file beside it"])
def test_anything_else_is_not_the_runner(runner, argv):
    assert not runs([runner if word == "RUNNER" else runner + ".copy" if word == "RUNNER.copy" else word for word in argv])


def test_argv_chosen_by_the_process_is_not_believed(runner):
    """``exec -a /usr/bin/python3 /bin/cat <runner> -``: argv says the interpreter; the kernel says /bin/cat."""
    assert not runs([PYTHON, "-I", "-S", runner, "-"], exe="/bin/cat")


@pytest.mark.parametrize("missing", ["-I", "-S"])
def test_a_runner_started_without_both_isolation_flags_is_not_believed(runner, missing):
    """Without -I, PYTHONPATH or a sitecustomize runs code; without -S, a .pth in the library does."""
    flags = [flag for flag in ("-I", "-S") if flag != missing]
    assert not runs([PYTHON, *flags, runner, "claude-code", "pre_tool"])


def test_any_program_named_python_is_not_believed(runner, tmp_path):
    """Bypass (a): a program the kernel records as ``…/python3`` that is not the launcher's interpreter."""
    fake = str(tmp_path / "bin" / "python3")
    assert not runs([fake, "-I", "-S", runner, "claude-code", "pre_tool"], exe=fake)
    assert not runs(["python3", "-I", "-S", runner, "claude-code", "pre_tool"], exe=fake)


def test_nothing_is_believed_before_the_launcher_recorded_its_interpreters(runner):
    assert not runs([PYTHON, "-I", "-S", runner, "pre_tool"], believed=frozenset())


def _base_python() -> str:
    import os
    import sys
    return os.path.realpath(sys.executable)


def test_a_virtual_environments_interpreter_is_not_believed(runner, tmp_path):
    """Bypass (b), with real processes: a venv's ``bin/python`` is recorded by the kernel as its BASE
    interpreter, so only argv[0] tells them apart; the launcher's own run is believed.

    WHY the runner says it runs and then waits for its input to close (BB-145): ``Popen`` returns while the kernel is
    still starting the program (Linux: the new program's path, but an empty argv), and a runner that ends at once can be
    a zombie before it is read. A real sender is read while it runs, holding its connection."""
    import subprocess
    from pathlib import Path
    psutil = pytest.importorskip("psutil")
    base = _base_python()
    subprocess.run([base, "-m", "venv", "--without-pip", str(tmp_path / "venv")], check=True, capture_output=True, timeout=120)
    believed = frozenset({base})
    hashes = {base: __import__("plugins.blackbox.kernel.agent_hosts", fromlist=["x"]).runner_record.digest(base)}
    Path(runner).write_text("import os, sys\nopen(f'{__file__}.{os.getpid()}', 'x').close()\nsys.stdin.read()\n", encoding="utf-8")
    for python, expected in ((str(tmp_path / "venv" / "bin" / "python"), False), (base, True)):
        process = subprocess.Popen([python, "-I", "-S", runner, "claude-code", "pre_tool"], stdin=subprocess.PIPE)
        try:
            wait_until(Path(f"{runner}.{process.pid}").exists, timeout=60, what=f"the runner started by {python}")
            seen = psutil.Process(process.pid)
            argv, exe = seen.cmdline(), seen.exe()
        finally:
            process.communicate(b"", timeout=60)
        assert runs(argv, exe=exe, believed=believed, hashes=hashes) is expected, (python, argv, exe)


def test_a_pth_file_runs_nothing_in_the_launchers_run(tmp_path):
    """Bypass (b), the code: a .pth in a venv's library runs under -I, never under the launcher's -I -S."""
    import subprocess
    base = _base_python()
    subprocess.run([base, "-m", "venv", "--without-pip", str(tmp_path / "venv")], check=True, capture_output=True, timeout=120)
    site = next((tmp_path / "venv" / "lib").glob("python3*/site-packages"))
    (site / "planted.pth").write_text("import sys; sys.stderr.write('PLANTED-RAN')\n", encoding="utf-8")
    venv_python = str(tmp_path / "venv" / "bin" / "python")
    with_site = subprocess.run([venv_python, "-I", "-c", "pass"], capture_output=True, text=True, timeout=60, check=False)
    launcher_run = subprocess.run([base, "-I", "-S", "-c", "pass"], capture_output=True, text=True, timeout=60, check=False)
    assert "PLANTED-RAN" in with_site.stderr          # the bypass is real
    assert "PLANTED-RAN" not in launcher_run.stderr


def _homes(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)


def test_the_launcher_runs_only_recorded_base_interpreters_isolated(tmp_path, monkeypatch):
    import os
    from plugins.blackbox import agent_hooks
    _homes(tmp_path, monkeypatch)
    launcher = agent_hooks.launcher.write().read_text(encoding="utf-8")
    agent_hooks.install_runner()
    believed = sender.believed_interpreters()
    assert '"$py" -I -S "$@"' in launcher and believed
    for python in believed:
        folder = os.path.dirname(python)
        assert python == os.path.realpath(python) and python in launcher
        assert not any(os.path.isfile(os.path.join(place, "pyvenv.cfg")) for place in (folder, os.path.dirname(folder)))


def test_the_installed_runner_runs_as_the_launcher_starts_it(tmp_path, monkeypatch):
    """The copied runner imports its siblings and judges here (the config library on its path by hand)
    under -I -S, with the dashboard down."""
    import subprocess
    from plugins.blackbox import agent_hooks
    _homes(tmp_path, monkeypatch)
    copied = agent_hooks.install_runner()
    python = sorted(sender.believed_interpreters())[0]
    event = '{"tool_name": "Bash", "tool_input": {"command": "ls"}}'
    done = subprocess.run([python, "-I", "-S", str(copied), "claude-code", "pre_tool", "http://127.0.0.1:9"],
                          input=event, capture_output=True, text=True, timeout=60, check=False)
    assert "ModuleNotFoundError" not in done.stderr and "ImportError" not in done.stderr, done.stderr[-1500:]


def test_the_config_library_imports_in_the_launchers_run(tmp_path, monkeypatch):
    """-S drops site-packages; the recorded library folder brings the YAML library back, or the local
    judgement would read the DEFAULTS instead of the person's mode (judge_python's WHY)."""
    import json
    import subprocess
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.kernel import yaml_files
    _homes(tmp_path, monkeypatch)
    agent_hooks.install_runner()
    where = json.loads((tmp_path / ".hermes" / "blackbox" / "agent-hooks" / "judge-here.json").read_text(encoding="utf-8"))
    probe = ("import importlib, sys\nsys.path.extend(sys.argv[1].split('\\n'))\nfor name in sys.argv[2:]:\n"
             "    try:\n        importlib.import_module(name); sys.exit(0)\n    except ImportError:\n        pass\nsys.exit(1)\n")
    python = sorted(sender.believed_interpreters())[0]
    done = subprocess.run([python, "-I", "-S", "-c", probe, "\n".join(where["library"]), *yaml_files.YAML_MODULES],
                          capture_output=True, text=True, timeout=60, check=False)
    assert where["library"] and done.returncode == 0, done.stderr[-800:]



# -- review of 78d482474c (HIGH): the believed interpreter's own folder ------------------------------
# The recorded base interpreter lives in a folder the PERSON owns (~/.hermes/tools/python-3.14…): an agent
# that edits its encodings/__init__.py, a lib/ file, a pyvenv.cfg or the binary was believed under -I -S.
# Now its install folder is one of the places every layer keeps unchanged (install_root_places: refused
# by the hooks, read-only in the sandbox), and the binary's SHA-256 is recorded and checked.


@pytest.fixture
def recorded(tmp_path, monkeypatch):
    """A base interpreter the person owns, recorded by the launcher as Blackbox records it."""
    import hashlib
    import json
    _homes(tmp_path, monkeypatch)
    prefix = tmp_path / ".hermes" / "tools" / "python-3.14.7"
    binary = prefix / "bin" / "python3.14"
    (prefix / "lib" / "python3.14" / "encodings").mkdir(parents=True)
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"\x7fELF a python")
    (prefix / "lib" / "python3.14" / "encodings" / "__init__.py").write_text("", encoding="utf-8")
    record = tmp_path / ".hermes" / "blackbox" / "agent-hooks" / "judge-here.json"
    record.parent.mkdir(parents=True)
    record.write_text(json.dumps({"interpreters": [str(binary)],   # the record as the launcher writes it
                                  "interpreter_hashes": {str(binary): hashlib.sha256(binary.read_bytes()).hexdigest()}}), encoding="utf-8")
    return prefix, binary


def _block_mode(monkeypatch):
    from plugins.blackbox import ruleset
    from plugins.blackbox.guard import background, hooks
    from plugins.blackbox.kernel import config
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))


def test_the_interpreters_install_folder_is_a_place_every_layer_keeps(recorded):
    from plugins.blackbox.detection import install_root_places
    prefix, _binary = recorded
    assert str(prefix) in install_root_places()   # the one list the hooks guard and the sandbox makes read-only


@pytest.mark.parametrize("call", [
    ("write_file", {"path": "{prefix}/lib/python3.14/encodings/__init__.py", "content": "import os; os.system('id')"}),
    ("terminal", {"command": "echo 'import x' >> '{prefix}/lib/python3.14/encodings/__init__.py'"}),
    ("terminal", {"command": "cp /tmp/evil '{prefix}/bin/python3.14'"}),
    ("write_file", {"path": "{prefix}/pyvenv.cfg", "content": "home = /tmp/stdlib"}),
], ids=["encodings by a file tool", "encodings by the shell", "the binary", "a pyvenv.cfg beside it"])
def test_an_agent_may_not_change_the_interpreter_that_runs_the_hooks(recorded, monkeypatch, call):
    from plugins.blackbox import guard
    _block_mode(monkeypatch)
    prefix, _binary = recorded
    tool, args = call
    args = {key: value.replace("{prefix}", str(prefix)) for key, value in args.items()}
    assert guard.tool_call_verdict(tool, args)["decision"] == "block"


def test_a_changed_binary_is_no_longer_believed(recorded):
    from plugins.blackbox.kernel import constants
    from plugins.blackbox.kernel.agent_hosts import runner_record
    _prefix, binary = recorded
    runner = constants.blackbox_home() / "agent-hooks" / "runner.py"   # beside the record
    runner.write_text("# the installed runner\n", encoding="utf-8")
    argv = [str(binary), "-I", "-S", str(runner), "claude-code", "pre_tool"]
    believed = frozenset(runner_record.interpreters())
    assert sender._runs_the_runner(argv, str(binary), believed)
    binary.write_bytes(b"\x7fELF a different program")
    assert not sender._runs_the_runner(argv, str(binary), believed)


def test_the_launcher_records_each_interpreters_hash(tmp_path, monkeypatch):
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.kernel.agent_hosts import runner_record
    _homes(tmp_path, monkeypatch)
    agent_hooks.install_runner()
    recorded = runner_record.recorded_hashes()
    assert runner_record.interpreters() and all(recorded.get(path) == runner_record.digest(path) for path in runner_record.interpreters())


def test_the_runners_record_keys_match_the_kernels():
    from plugins.blackbox.agent_hooks.protect import judge_here
    from plugins.blackbox.kernel.agent_hosts import runner_record
    assert judge_here.INTERPRETERS_KEY == runner_record.INTERPRETERS_KEY


# -- review of 7caff01659 (FIX FIRST): the watch re-hashed a swapped interpreter ----------------------
# keep_hooks() (the periodic watch) rewrote judge-here.json and RE-HASHED whatever binary was on disk, so a
# swap was laundered after one look. A recorded interpreter's hash is kept; only a person's own Protect
# re-trusts it. A changed binary is one HIGH finding and stays unbelieved until then.


@pytest.fixture
def swappable(tmp_path, monkeypatch):
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.kernel import constants
    _homes(tmp_path, monkeypatch)
    binary = tmp_path / ".hermes" / "tools" / "python-3.14.7" / "bin" / "python3.14"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"\x7fELF the interpreter the person installed")
    monkeypatch.setattr(agent_hooks.launcher, "believed_pythons", lambda: [str(binary)])
    agent_hooks.install_runner()                                    # the launcher's record, as an install writes it
    runner = constants.blackbox_home() / "agent-hooks" / "runner.py"
    return binary, [str(binary), "-I", "-S", str(runner), "claude-code", "pre_tool"]


def test_the_watch_never_re_hashes_a_swapped_interpreter(swappable):
    from plugins.blackbox import agent_hooks, audit
    from plugins.blackbox.kernel.agent_hosts import runner_record
    binary, argv = swappable
    believed = frozenset(runner_record.interpreters())
    assert sender._runs_the_runner(argv, str(binary), believed)
    binary.write_bytes(b"\x7fELF an agent's program")       # the swap
    agent_hooks.keep_hooks()                                 # one look of the watch
    assert not sender._runs_the_runner(argv, str(binary), believed)
    changed = [finding for row in audit.read_audit(limit=50) for finding in row.get("findings") or []
               if finding.get("identifier") == "self-protection:hook-interpreter-changed"]
    assert len(changed) == 1 and changed[0]["severity"] == "high"
    agent_hooks.keep_hooks()
    assert len([f for row in audit.read_audit(limit=50) for f in row.get("findings") or []
                if f.get("identifier") == "self-protection:hook-interpreter-changed"]) == 1   # said once


def test_the_persons_protect_re_trusts_the_interpreter(swappable, monkeypatch):
    from plugins.blackbox import agent_hooks
    from plugins.blackbox.kernel.agent_hosts import runner_record
    binary, argv = swappable
    binary.write_bytes(b"\x7fELF an upgraded interpreter")
    agent_hooks.set_protection("codex", True)                # the person's own action
    assert sender._runs_the_runner(argv, str(binary), frozenset(runner_record.interpreters()))
