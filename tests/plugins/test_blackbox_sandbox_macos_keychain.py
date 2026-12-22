"""The macOS agent sandbox refuses the keychain while the ``keychain`` permission is blocked
(LOOP-001 cycle 10, row N3 "keychain: Seatbelt mach-lookup refusal of securityd and related
services"; plugins/blackbox/shields/files/sandbox/platform/macos/profile.py ``keychain_lines``).

Until this cycle the macOS keychain permission was "not controllable yet": blocking it rendered no
rule, so a sandboxed agent could ask the keychain daemon for any item that trusts the tool it runs
(``security``, git's keychain helper). Blocked now: the keychain daemon's lookup is refused and the
person's keychain folder can not be read (no copy of the keychain files to crack offline).

The probes read NO secret: the keychain is asked for an item that does not exist (outside the
sandbox the answer is "could not be found", so the keychain was searched; inside, the search can
not even start), and the keychain folder is only listed (names, never contents). Nothing is added
to or changed in the person's keychain, so the test runs on any Mac (no live-probe gate).

Red on the base d3479619cc: with the permission blocked, the lookup still searched the keychain and
the folder was listed.

Per-item keychain (the 1.9.1 review, A2(b)): any keychain mode but Allow is refused in the profile, so the
go-between (``brokered.keychain_items``, outside the sandbox) is the only way to an item. What stays open is
certificate trust: no rule names trustd or ocspd, so TLS keeps working (the strict profile, which refuses
SecurityServer too, was measured with git, pip, npm and curl over https). The cost, a KNOWN BREAK: an in-process
keychain call (SecItemCopyMatching, which Claude Code's runtime uses) can not even search (-50, errSecParam)
where outside it answers "not found" (-25300); Claude Code's sign-in itself goes through ``security``, whose
stand-in hands it to the go-between.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.permissions import BY_ID, Allowances
from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

MAC = sys.platform == "darwin"
REAL = pytest.mark.skipif(not MAC or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
SECURITY = "/usr/bin/security"
#: An item no one has: the lookup proves only whether the keychain could be searched.
NO_SUCH_ITEM = ["find-generic-password", "-s", "com.blackbox.test.no-such-item-7f3"]
NOT_FOUND = "could not be found"
#: The search could not even be made (the keychain daemon refused): ``security`` still goes on to
#: print "could not be found" after it, so a refusal is told by this line, never by that one.
NOT_SEARCHED = "SecKeychainSearchCreateFromAttributes"
LIST_FOLDER = "import os\ntry:\n    os.listdir(os.path.expanduser('~/Library/Keychains'))\n    print('listed')\nexcept OSError as e:\n    print(f'errno-{e.errno}')"


@pytest.fixture(autouse=True)
def keychain_folder():
    """The keychain folder of the home the profile is rendered for: the test runner's own temporary
    home (it exists already in a real home; nothing is put in it)."""
    (Path.home() / "Library" / "Keychains").mkdir(parents=True, exist_ok=True)


def _profile(tmp_path, allowances: Allowances):
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary")), "sha256:" + "0" * 64, allowances),
                    encoding="utf-8")
    return [macos_profile.SANDBOX_EXEC, "-f", str(path)]


def _lookup(prefix: list[str]) -> str:
    return subprocess.run([*prefix, SECURITY, *NO_SUCH_ITEM], capture_output=True, text=True, timeout=60, check=False).stderr


def _listing(prefix: list[str]) -> str:
    return subprocess.run([*prefix, sys.executable, "-I", "-c", LIST_FOLDER], capture_output=True, text=True, timeout=60,
                          check=False).stdout.strip()


@REAL
def test_with_the_keychain_blocked_a_sandboxed_program_can_not_search_it_or_list_its_files(tmp_path):
    outside = _lookup([])
    assert NOT_FOUND in outside and NOT_SEARCHED not in outside and _listing([]) == "listed"   # LES-165: outside, both work
    blocked = _profile(tmp_path, Allowances(refused=frozenset({"keychain"})))
    for _ in range(3):   # LES-138: a sandbox rule is proven by repeated runs
        answer = _lookup(blocked)
        assert NOT_SEARCHED in answer, answer
        assert _listing(blocked) == "errno-1"


@REAL
def test_with_the_keychain_allowed_the_agent_still_reaches_it(tmp_path):
    allowed = _profile(tmp_path, Allowances())
    answer = _lookup(allowed)
    assert NOT_FOUND in answer and NOT_SEARCHED not in answer and _listing(allowed) == "listed"


@pytest.mark.skipif(not MAC, reason="the macOS catalogue")
def test_the_keychain_permission_is_controllable_on_macos():
    assert BY_ID["keychain"].controllable and not BY_ID["keychain"].note


def test_only_a_blocked_keychain_renders_its_rules(tmp_path):
    """Runs on every OS (CI included)."""
    def text(allowances: Allowances) -> str:
        return macos_profile.render(build([], [], [], str(tmp_path / "canary")), "", allowances)
    blocked, allowed = text(Allowances(refused=frozenset({"keychain"}))), text(Allowances())
    assert '(global-name "com.apple.SecurityServer")' in blocked and "Library/Keychains" in blocked
    assert "com.apple.SecurityServer" not in allowed
    # Allowed, the folder is named only by the rule that refuses a NEW keychain (keychain_creation.py), never a read or a save.
    # (and the comment line that tells the launcher which folder to read again at start, BB-079).
    assert all("blackbox:keychain-creation" in line or line.startswith("; keychain-creation-folder ")
               for line in allowed.splitlines() if "Library/Keychains" in line)


@REAL
def test_the_folders_above_the_keychain_can_not_be_renamed_to_walk_it_out_of_its_rule(tmp_path):
    """LOOP-001 cycle 34 (N3 depth): the rule names ``<home>/Library/Keychains``. Renaming a folder
    above it (``mv ~/Library ~/L2``) moved the files out from under that name, and the keychain was
    read at its new path. The rule now refuses renaming every folder from its parent up to the home
    folder. A fake home and a fake keychain file: nothing of the person's is touched."""
    home = Path(os.path.realpath(tmp_path)) / "home"
    (home / "Library" / "Keychains").mkdir(parents=True)
    (home / "Library" / "Keychains" / "login.keychain-db").write_text("fake-secret", encoding="utf-8")
    profile = tmp_path / "keychain.sb"
    profile.write_text("(version 1)\n(allow default)\n" + "\n".join(macos_profile.keychain_lines(str(home))) + "\n", encoding="utf-8")
    walks = {   # each walk renames one folder above the keychain, then reads it at its new path
        "Library": f'mv "{home}/Library" "{home}/L2" && cat "{home}/L2/Keychains/login.keychain-db"',
        "home": f'mv "{home}" "{tmp_path}/h2" && cat "{tmp_path}/h2/Library/Keychains/login.keychain-db"',
    }
    for name, walk in walks.items():
        for _ in range(3):
            done = subprocess.run([macos_profile.SANDBOX_EXEC, "-f", str(profile), "/bin/sh", "-c", walk],
                                  capture_output=True, text=True, timeout=30, check=False)
            assert "fake-secret" not in done.stdout, f"renaming {name} walked the keychain out of its rule"
            assert (home / "Library" / "Keychains" / "login.keychain-db").exists(), f"renaming {name} moved it"


#: An in-process keychain lookup of :data:`NO_SUCH_ITEM`'s service through the Security framework
#: (SecItemCopyMatching): prints its OSStatus.
IN_PROCESS = """import ctypes
sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
cf.CFStringCreateWithCString.restype = ctypes.c_void_p
cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
cf.CFDictionaryCreate.restype = ctypes.c_void_p
cf.CFDictionaryCreate.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p), ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
sec.SecItemCopyMatching.restype = ctypes.c_int32
sec.SecItemCopyMatching.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
const = lambda lib, name: ctypes.c_void_p.in_dll(lib, name).value
callbacks = lambda name: ctypes.addressof(ctypes.c_char.in_dll(cf, name))
service = cf.CFStringCreateWithCString(None, b"com.blackbox.test.no-such-item-7f3", 0x08000100)
keys = (ctypes.c_void_p * 2)(const(sec, "kSecClass"), const(sec, "kSecAttrService"))
values = (ctypes.c_void_p * 2)(const(sec, "kSecClassGenericPassword"), service)
query = cf.CFDictionaryCreate(None, keys, values, 2, callbacks("kCFTypeDictionaryKeyCallBacks"), callbacks("kCFTypeDictionaryValueCallBacks"))
found = ctypes.c_void_p()
print(sec.SecItemCopyMatching(query, ctypes.byref(found)))
"""
#: The same lookup in the data-protection keychain (``kSecUseDataProtectionKeychain``), which secd serves.
IN_PROCESS_DATA_PROTECTION = """import ctypes
sec = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
cf.CFStringCreateWithCString.restype = ctypes.c_void_p
cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
cf.CFDictionaryCreate.restype = ctypes.c_void_p
cf.CFDictionaryCreate.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p), ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
sec.SecItemCopyMatching.restype = ctypes.c_int32
sec.SecItemCopyMatching.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
const = lambda lib, name: ctypes.c_void_p.in_dll(lib, name).value
callbacks = lambda name: ctypes.addressof(ctypes.c_char.in_dll(cf, name))
service = cf.CFStringCreateWithCString(None, b"com.blackbox.test.no-such-item-7f3", 0x08000100)
keys = (ctypes.c_void_p * 3)(const(sec, "kSecClass"), const(sec, "kSecAttrService"), const(sec, "kSecUseDataProtectionKeychain"))
values = (ctypes.c_void_p * 3)(const(sec, "kSecClassGenericPassword"), service, const(cf, "kCFBooleanTrue"))
query = cf.CFDictionaryCreate(None, keys, values, 3, callbacks("kCFTypeDictionaryKeyCallBacks"), callbacks("kCFTypeDictionaryValueCallBacks"))
found = ctypes.c_void_p()
print(sec.SecItemCopyMatching(query, ctypes.byref(found)))
"""
#: SecItemCopyMatching's answers: searched and not found; the search could not be made; no keychain available.
ITEM_NOT_FOUND, NOT_SEARCHABLE, NO_KEYCHAIN = "-25300", "-50", "-25291"
#: Certificate trust: never refused with the keychain, so TLS keeps working.
TRUST_SERVICES = ("com.apple.trustd", "com.apple.trustd.agent", "com.apple.ocspd")
LIVE = pytest.mark.skipif(not MAC or os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="reaches the internet over https: only on a macOS VM with BLACKBOX_LIVE_PROBES=1")


def _in_process(prefix: list[str], script: str = IN_PROCESS) -> str:
    return subprocess.run([*prefix, sys.executable, "-I", "-c", script], capture_output=True, text=True, timeout=60,
                          check=False).stdout.strip()


@REAL
def test_with_the_keychain_refused_the_data_protection_keychain_is_closed_too(tmp_path):
    """G7: secd's keychain needs no entitlement for a plain program's own items; refused, it is not available."""
    assert _in_process([], IN_PROCESS_DATA_PROTECTION) == ITEM_NOT_FOUND   # LES-165: outside, it is searched
    assert _in_process(_profile(tmp_path, Allowances()), IN_PROCESS_DATA_PROTECTION) == ITEM_NOT_FOUND
    refused = _profile(tmp_path, Allowances(refused=frozenset({"keychain"})))
    for _ in range(3):   # LES-138
        assert _in_process(refused, IN_PROCESS_DATA_PROTECTION) == NO_KEYCHAIN


@pytest.mark.skipif(not MAC, reason="the Seatbelt profile is rendered on macOS")
def test_with_the_keychain_refused_certificate_trust_stays_open(tmp_path):
    text = open(_profile(tmp_path, Allowances(refused=frozenset({"keychain"})))[-1], encoding="utf-8").read()
    assert '"com.apple.SecurityServer"' in text
    assert not [name for name in TRUST_SERVICES if f'"{name}"' in text]


@REAL
def test_with_the_keychain_refused_an_in_process_lookup_can_not_search_it(tmp_path):
    """The known break of per-item mode: the go-between is the only way to an item."""
    assert _in_process([]) == ITEM_NOT_FOUND   # LES-165: outside, the keychain is searched
    assert _in_process(_profile(tmp_path, Allowances())) == ITEM_NOT_FOUND
    refused = _profile(tmp_path, Allowances(refused=frozenset({"keychain"})))
    for _ in range(3):   # LES-138
        assert _in_process(refused) == NOT_SEARCHABLE


@LIVE
@pytest.mark.parametrize("run", range(3))
def test_live_with_the_keychain_refused_tls_still_works(tmp_path, run):
    """curl (its own TLS) and nscurl (the system's, through trustd) reach an https site inside the profile."""
    refused = _profile(tmp_path, Allowances(refused=frozenset({"keychain"})))
    curl = subprocess.run([*refused, "/usr/bin/curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "https://www.apple.com/"],
                          capture_output=True, text=True, timeout=60, check=False)
    assert curl.returncode == 0 and curl.stdout.startswith(("2", "3")), curl.stderr
    if os.access("/usr/bin/nscurl", os.X_OK):
        system = subprocess.run([*refused, "/usr/bin/nscurl", "https://www.apple.com/"], capture_output=True, text=True,
                                timeout=60, check=False)
        assert system.returncode == 0, system.stderr


#: Every route to keychain data a sandboxed program could ask for by name (the re-review, J9): the file keychains'
#: daemon, secd's every service (the data-protection keychain and its sync, escrow and sharing), the stored web
#: sign-ins' broker (CFNetwork's URL credentials), and the keychain's own helpers.
KEYCHAIN_ROUTES = ("com.apple.SecurityServer", "com.apple.securityd.xpc", "com.apple.securityd.general",
                   "com.apple.securityd.ckks", "com.apple.security.octagon", "com.apple.security.kcsharing",
                   "com.apple.securityd.aps", "com.apple.security.escrow-update", "com.apple.securityd.sos",
                   "com.apple.cfnetwork.AuthBrokerAgent", "com.apple.security.KeychainStasher",
                   "com.apple.keychainsharingmessagingd", "com.apple.security.cloudkeychainproxy3")


def _refusals(tmp_path, allowances: Allowances, names) -> dict[str, int]:
    """``sandbox_check``'s answer for each Mach name under the profile: 1 refused, 0 allowed (a real Seatbelt process)."""
    from plugins.blackbox.shields.files.sandbox.platform.macos import processes
    child = subprocess.Popen([*_profile(tmp_path, allowances), "/bin/cat"], stdin=subprocess.PIPE)
    try:
        import psutil
        from tests.waiting import wait_until
        wait_until(lambda: psutil.Process(child.pid).exe() == "/bin/cat", what="the sandboxed process")
        return {name: processes._sandbox_check(child.pid, b"mach-lookup", name.encode()) for name in names}
    finally:
        child.kill()
        child.wait(timeout=30)


@REAL
@pytest.mark.parametrize("run", range(3))
def test_with_the_keychain_refused_every_keychain_route_is_refused_and_trust_stays_open(tmp_path, run):
    refused = _refusals(tmp_path, Allowances(refused=frozenset({"keychain"})), (*KEYCHAIN_ROUTES, *TRUST_SERVICES))
    assert {name: answer for name, answer in refused.items() if name in KEYCHAIN_ROUTES and answer != 1} == {}
    assert {name: refused[name] for name in TRUST_SERVICES} == dict.fromkeys(TRUST_SERVICES, 0)
    allowed = _refusals(tmp_path, Allowances(), KEYCHAIN_ROUTES)
    assert set(allowed.values()) == {0}, allowed
