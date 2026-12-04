"""More ways an agent could stop Blackbox's own processes are seen (FIX-0647, pentest 2026-12-03).

``killall -m 'Pyth.*'`` (macOS: -m matches a regex) was judged as an exact name, and inline code that
walks the process list and kills what it finds (``psutil.process_iter()`` … ``p.kill()``) stopped the
dashboard unseen. A script that stops its own child process is ordinary work and passes.
"""

from __future__ import annotations

from plugins.blackbox.detection.paths import guard_commands
from plugins.blackbox.kernel import own_processes

DASHBOARD = own_processes.OwnProcess(pid=4242, group=4242, name="Python", command="/usr/bin/python3 -m hermes blackbox dashboard",
                                     aliases=("python3",))


def test_killall_with_a_regex_reaches_blackboxs_own_process():
    assert guard_commands.signals_own("killall -m 'Pyth.*'", [DASHBOARD])
    assert not guard_commands.signals_own("killall -m 'node.*'", [DASHBOARD])


def test_code_that_kills_from_the_process_list_stops_a_service_and_a_child_kill_does_not(monkeypatch):
    monkeypatch.setattr(own_processes, "running", list)
    walking = 'python3 -c "import psutil; [p.kill() for p in psutil.process_iter() if \'ython\' in p.name()]"'
    assert guard_commands.stops_service(walking, [9700])
    child = 'python3 -c "import subprocess; p = subprocess.Popen([\'sleep\', \'9\']); p.kill()"'
    assert not guard_commands.stops_service(child, [9700])


def test_the_service_wrapper_a_bare_unit_stem_and_a_unit_glob_stop_blackbox(monkeypatch):
    """Pentest 2026-12-03 (E1): ``service blackbox-netd stop``, ``systemctl --user stop blackbox`` and
    a glob systemd expands itself (``systemctl stop 'b*'``) passed as not stopping Blackbox."""
    monkeypatch.setattr(own_processes, "running", list)
    for stopping in ("service blackbox-netd stop", "sudo service blackbox-dashboard restart",
                     "systemctl --user stop blackbox", "systemctl --user disable --now blackbox",
                     "systemctl stop 'b*'", "sudo systemctl kill '*dkg*'", "systemctl mask blackbox-*.service"):
        assert guard_commands.stops_service(stopping, [9700]), stopping
    for ordinary in ("service nginx stop", "systemctl stop 'nginx*'", "systemctl status 'b*'", "systemctl --user stop myapp",
                     "service blackbox-netd status"):
        assert not guard_commands.stops_service(ordinary, [9700]), ordinary
