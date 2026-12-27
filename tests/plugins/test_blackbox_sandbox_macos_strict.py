"""The STRICT agent sandbox on macOS (DEC-198; LOOP-001 cycle 46; ``platform/macos/strict.py``): deny by
default with a measured allow-list, so every Mach service and device driver Blackbox did not list is
refused to the agent. The allow-default profile names 15 of ~2,030 services and no IOKit rule.

Every test runs the REAL launcher and Seatbelt, local work only (no internet, no listener beyond
127.0.0.1, no protected folder: LES-120), 3 runs where it decides (LES-138).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import psutil
import pytest

from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import platform
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import Allowances, catalogue, section
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import launchers, processes, profile as macos_profile, strict
from plugins.blackbox.shields.files.sandbox.platform.macos.launch import smart_ports
from tests.waiting import wait_until

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
STRICT = Allowances(refused=frozenset({strict.PERMISSION}))
#: Inside the sandbox: launchd's answer per service (0 handed over, 1100 refused by the sandbox).
LOOK_UP = """import ctypes, sys
system = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
port = ctypes.c_uint(0)
print(" ".join(str(system.bootstrap_look_up(ctypes.c_uint.in_dll(system, "bootstrap_port"), name.encode(), ctypes.byref(port)))
               for name in sys.argv[1:]))
"""
#: An agent's everyday work, all local: git, python (ssl, subprocess, multiprocessing), ssh, a dev server.
WORK = """set -e
cd "$1"
git init -q repo && cd repo && git config user.email a@b.c && git config user.name agent
echo hi > f && git add f && git commit -qm one && git log --oneline | wc -l | tr -d ' '
python3 -c 'import ssl, json, subprocess; print(subprocess.run(["/bin/echo", "sub"], capture_output=True, text=True).stdout.strip())'
"$2" -c 'import multiprocessing as m
if __name__ == "__main__":
    with m.Pool(2) as pool: print(sum(pool.map(abs, [-1, -2])))'
/usr/bin/ssh -V 2>&1 | cut -c1-7
"$2" -c 'import socket, threading
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
threading.Thread(target=lambda: s.accept()[0].sendall(b"served"), daemon=True).start()
print(socket.create_connection(s.getsockname(), timeout=5).recv(16).decode())'
"""


def _launch(tmp_path, allowances: Allowances, *argv: str) -> subprocess.CompletedProcess:
    profiles = tmp_path / "sandbox" / "profiles"
    profiles.mkdir(parents=True, exist_ok=True)
    profile = profiles / "codex.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances), encoding="utf-8")
    snapshot = tmp_path / "listening-ports"
    snapshot.write_text("", encoding="utf-8")
    runner = launchers.runner(owner=os.getuid(), listening=str(snapshot))
    return subprocess.run(["/bin/sh", "-c", f'profile="$1"; shift; exec {runner} "$@"', "launcher", str(profile), *argv],
                          capture_output=True, text=True, timeout=120, check=False)


@REAL
@pytest.mark.skipif(not shutil.which("git"), reason="git is not installed")
@pytest.mark.parametrize("run", range(3))
def test_everyday_agent_work_runs_in_the_strict_sandbox(tmp_path, run):
    work = tmp_path / "work"
    work.mkdir()
    done = _launch(tmp_path, STRICT, "/bin/sh", "-c", WORK, "work", str(work), sys.executable)
    assert done.stdout.split() == ["1", "sub", "3", "OpenSSH", "served"], done.stderr


@REAL
@pytest.mark.parametrize("run", range(3))
def test_unlisted_services_are_refused_and_the_listed_ones_answer(tmp_path, run):
    """The control: the allow-default profile hands every one of them over."""
    unlisted = ("com.apple.pasteboard.1", "com.apple.coreservices.launchservicesd", "com.apple.windowserver.active",
                "com.apple.tccd", "com.apple.securityd.xpc")
    names = (*strict.STRICT_MACH, *unlisted)
    inside = _launch(tmp_path / "strict", STRICT, sys.executable, "-c", LOOK_UP, *names).stdout.split()
    outside = _launch(tmp_path / "default", Allowances(), sys.executable, "-c", LOOK_UP, *unlisted).stdout.split()
    assert inside == ["0"] * len(strict.STRICT_MACH) + ["1100"] * len(unlisted)
    assert outside.count("1100") == 0, outside


@REAL
@pytest.mark.parametrize("run", range(3))
def test_the_security_server_follows_the_keychain_permission_in_the_strict_sandbox(tmp_path, run):
    """BB-352: Codex asks it before it trusts any server, and reached no model without it. It is the keychain's door too, so
    it stays closed while the person keeps the keychain closed (on block, or on ask), as in the default profile."""
    def answer(*refused: str) -> str:
        allowances = Allowances(refused=frozenset(refused))
        return _launch(tmp_path / "-".join(refused), allowances, sys.executable, "-c", LOOK_UP, "com.apple.SecurityServer").stdout.strip()
    assert answer(strict.PERMISSION) == "0"
    assert answer(strict.PERMISSION, "keychain") == answer("keychain") == "1100"


@REAL
@pytest.mark.parametrize("mode, answered", [("allow", "0"), ("ask", "1100"), ("block", "1100")])
def test_the_saved_keychain_setting_decides_in_the_strict_sandbox(tmp_path, mode, answered):
    """The same through the person's saved settings: on ask and on block the strict sandbox keeps the keychain closed."""
    saved = section.parse({"permissions": [{"permission": strict.PERMISSION, "mode": "block"},
                                           {"permission": "keychain", "mode": mode}]}, [])
    allowances = permissions.allowances(saved)
    assert strict.PERMISSION in allowances.refused
    assert _launch(tmp_path, allowances, sys.executable, "-c", LOOK_UP, "com.apple.SecurityServer").stdout.strip() == answered


def test_the_keychain_setting_itself_says_what_closing_it_does_to_codex():
    """BB-361: closed on ask or on block, strict or not, Codex reached no model, and only the strict setting said so."""
    told = catalogue.BY_ID["keychain"].when_blocked
    assert "Codex can not reach its model" in told and "ask or block" in told


#: Inside the sandbox: open a user client of IOSurfaceRoot (any user may; harmless), print the IOKit return.
IOKIT_OPEN = """import ctypes
iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
iokit.IOServiceMatching.restype = ctypes.c_void_p
iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint, ctypes.c_void_p]
iokit.IOServiceOpen.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint)]
service = iokit.IOServiceGetMatchingService(0, iokit.IOServiceMatching(b"IOSurfaceRoot"))
task = ctypes.c_uint.in_dll(ctypes.CDLL(None), "mach_task_self_")
print(hex(iokit.IOServiceOpen(service, task, 0, ctypes.byref(ctypes.c_uint(0))) & 0xffffffff))
"""
NOT_PERMITTED = "0xe00002e2"   # kIOReturnNotPermitted


@REAL
@pytest.mark.parametrize("run", range(3))
def test_device_drivers_are_refused(tmp_path, run):
    """IOKit: the allow-default profile has no rule (the control opens it); strict refuses every user client.
    (Reading the registry's properties is not mediated by Seatbelt: ioreg still lists devices.)"""
    assert _launch(tmp_path / "default", Allowances(), sys.executable, "-c", IOKIT_OPEN).stdout.split() == ["0x0"]
    assert _launch(tmp_path / "strict", STRICT, sys.executable, "-c", IOKIT_OPEN).stdout.split() == [NOT_PERMITTED]


@REAL
def test_blackboxs_own_refusals_still_hold_in_the_strict_sandbox(tmp_path):
    """The permission and never-list lines follow the strict base: the canary stays unreadable."""
    canary = tmp_path / "canary"
    canary.write_text("secret", encoding="utf-8")
    done = _launch(tmp_path, STRICT, "/bin/cat", str(canary))
    assert done.returncode != 0 and "secret" not in done.stdout


#: Inside the sandbox: whether macOS itself trusts the first ten root certificates it ships (no network).
TRUST = """import ctypes, re, ssl
cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
pointer = ctypes.c_void_p
cf.CFDataCreate.restype = sec.SecCertificateCreateWithData.restype = sec.SecPolicyCreateBasicX509.restype = pointer
cf.CFDataCreate.argtypes = [pointer, ctypes.c_char_p, ctypes.c_long]
sec.SecCertificateCreateWithData.argtypes = [pointer, pointer]
sec.SecTrustCreateWithCertificates.argtypes = [pointer, pointer, ctypes.POINTER(pointer)]
sec.SecTrustEvaluateWithError.argtypes, sec.SecTrustEvaluateWithError.restype = [pointer, pointer], ctypes.c_bool
roots = re.findall("-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", open("/etc/ssl/cert.pem", encoding="utf-8").read(), re.S)
trusted = 0
for pem in roots[:10]:
    der, trust = ssl.PEM_cert_to_DER_cert(pem), pointer()
    certificate = sec.SecCertificateCreateWithData(None, cf.CFDataCreate(None, der, len(der)))
    sec.SecTrustCreateWithCertificates(certificate, sec.SecPolicyCreateBasicX509(), ctypes.byref(trust))
    trusted += sec.SecTrustEvaluateWithError(trust, None)
print(trusted)
"""


@REAL
def test_macos_trusts_the_same_certificates_in_the_strict_sandbox(tmp_path):
    """BB-338: Codex asks macOS whether a server's certificate is trusted; refused ``trustd``, every one was unknown."""
    default = _launch(tmp_path / "default", Allowances(), sys.executable, "-c", TRUST).stdout.split()
    assert int(default[0]) > 0, "the control: macOS trusts roots it ships"
    assert _launch(tmp_path / "strict", STRICT, sys.executable, "-c", TRUST).stdout.split() == default


@pytest.fixture
def agents(tmp_path, monkeypatch):
    """``start(permissions)``: Blackbox's own launcher starts an agent (its ``claude`` a stand-in that waits) with them."""
    home = tmp_path.resolve()
    entry: dict = {"mode": "block"}
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: entry)
    (home / "bb").mkdir(mode=0o700)   # as installed: made later, the profile gains its key files between two launches
    (home / "fakebin").mkdir()
    (home / "fakebin" / "claude").write_text("#!/bin/sh\nexec /bin/cat\n", encoding="utf-8")
    (home / "fakebin" / "claude").chmod(0o755)
    running = []

    def start(permissions: list[dict]) -> int:
        entry["agent_sandbox"] = {"permissions": permissions}
        sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
        env = {**os.environ, "PATH": f"{sandbox.launcher_dir()}:{home / 'fakebin'}:/usr/bin:/bin"}
        env.pop("BLACKBOX_AGENT_SANDBOX", None)
        agent = subprocess.Popen(["claude"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env=env, cwd=str(home))
        running.append(agent)
        wait_until(lambda: psutil.Process(agent.pid).exe() == "/bin/cat", what="the agent Blackbox's launcher started")
        return agent.pid
    try:
        yield start
    finally:
        for agent in running:
            agent.kill()
            agent.wait(timeout=30)


BLOCKED = [{"permission": strict.PERMISSION, "mode": "block"}]


@REAL
def test_a_strict_agent_is_known_as_sandboxed_and_only_by_its_own_launch(agents):
    """BB-338: the strict profile refused EVERY launch's probe name, so an older launch's record answered for the agent
    and Block mode refused all it did. Each launch must refuse its own name alone, and allow every other."""
    from plugins.blackbox.shields.files.sandbox import layout, profiles
    first = [agents([]), *(agents(BLOCKED) for _ in range(3))]
    own = {launch.pid: launch.nonce for launch in processes.launches()}
    digests = {profiles.digest_of(str(layout.agent_profile("claude-code")))}   # what is rendered now: the strict one
    for pid in first[1:]:
        refused = {nonce for nonce in own.values() if processes.refuses_service(pid, launchers.LAUNCH_PROBE_PREFIX + nonce)}
        assert refused == {own[pid]}
        answer = processes.process_is_sandboxed(pid, digests=digests, started=psutil.Process(pid).create_time())
        assert answer is platform.SandboxCheck.SANDBOXED


@REAL
def test_a_strict_agent_carries_its_own_smart_ports_id(agents):
    """The root helper reads an agent's id from the made-up names its sandbox refuses: strict refused all sixteen bits."""
    def stamp(pid: int) -> list[bool]:
        return [processes.refuses_service(pid, name) for name in
                (smart_ports.AGENT_MARK, *(f"{smart_ports.AGENT_MARK}.{bit}" for bit in range(smart_ports.AGENT_ID_BITS)))]
    default = stamp(agents([]))
    assert default[0] and not all(default), "the control: marked as an agent, with some bits clear"
    assert stamp(agents(BLOCKED)) == default


def test_the_mach_allow_list_is_the_reviewed_five_and_the_profile_allows_no_other():
    """Drift (LES-137): a new name is a reviewed change here, and no other line opens Mach."""
    assert strict.STRICT_MACH == ("com.apple.system.opendirectoryd.libinfo", "com.apple.TrustEvaluationAgent",
                                  "com.apple.trustd.agent", "com.apple.SecurityServer", "com.apple.bsd.dirhelper")
    text = macos_profile.render(build([], [], [], "/x/canary"), "", STRICT)
    allows = [line for line in text.splitlines() if line.startswith("(allow") and "mach" in line]
    assert allows == ['(allow mach-lookup (global-name ' + " ".join(f'"{name}"' for name in strict.STRICT_MACH) + "))",
                      '(allow mach-lookup (global-name-prefix "ai.umanitek.blackbox.launch.") '
                      '(global-name-prefix "com.blackbox.sandbox.agent"))']   # made-up names: no service answers them
    assert "(allow default)" not in text and text.splitlines()[2].startswith("(deny default")


def test_strict_is_opt_in_and_macos_only():
    from plugins.blackbox.shields.files.sandbox import permissions
    allowances = permissions.allowances(permissions.Settings(), "claude-code")
    assert strict.PERMISSION not in allowances.refused, "opt-in until the VM round (DEC-198)"
    assert "(allow default)" in macos_profile.render(build([], [], [], "/x/canary"), "", allowances)
