"""No synthetic or captured HID input from inside the macOS agent sandbox (DOM-007 N1.16, N5.4;
``platform/macos/devices/hid.py``; the red test test_blackbox_sandbox_macos_synthetic_input.py).

The REAL sandbox and kernel, 3 runs (LES-138), with no event posted and no TCC asked (LES-120):
- the kernel's own sandbox_check says ``hid-control`` is refused inside and allowed outside;
- a HID event service's user client (type 2, on a VENDOR-page service only, never a keyboard, mouse
  or consumer control) opens outside and is refused inside with kIOReturnNotPermitted: an input that
  succeeds without the block (LES-165);
- the HID event system's Mach services are refused inside under every name a stock plist gives them
  (the always-running com.apple.iohideventsystem is the outside control; the others are never looked
  up outside, so nothing is started).
Drift: every IOUserClientClass of the HID family this Mac's registry names is matched by the pattern.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.devices import hid

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
#: Prints: hid-control refused (1/0), the vendor-page event service open's return ("none": no such
#: service), then each lookup's answer.
PROBE = """import ctypes, os, sys
libc = ctypes.CDLL(None)
libc.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
hid_control = libc.sandbox_check(os.getpid(), b"hid-control", 0x40000000)   # no-report
iokit = ctypes.CDLL("/System/Library/Frameworks/IOKit.framework/IOKit")
cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
iokit.IOServiceMatching.restype = ctypes.c_void_p
iokit.IOServiceGetMatchingServices.argtypes = [ctypes.c_uint, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint)]
iokit.IOIteratorNext.argtypes = [ctypes.c_uint]
iokit.IORegistryEntryCreateCFProperty.restype = ctypes.c_void_p
iokit.IORegistryEntryCreateCFProperty.argtypes = [ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint]
iokit.IOServiceOpen.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.POINTER(ctypes.c_uint)]
cf.CFStringCreateWithCString.restype = ctypes.c_void_p
cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint]
cf.CFNumberGetValue.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
page_key = cf.CFStringCreateWithCString(None, b"PrimaryUsagePage", 0x08000100)
services = ctypes.c_uint(0)
iokit.IOServiceGetMatchingServices(0, iokit.IOServiceMatching(b"IOHIDEventService"), ctypes.byref(services))
opened = "none"
while True:
    service = iokit.IOIteratorNext(services)
    if not service:
        break
    page, ref = ctypes.c_int(-1), iokit.IORegistryEntryCreateCFProperty(service, page_key, None, 0)
    if ref:
        cf.CFNumberGetValue(ref, 9, ctypes.byref(page))
    if page.value < 0xFF00:
        continue   # vendor-defined pages only: never a keyboard, a mouse or a consumer control
    connection = ctypes.c_uint(0)
    code = iokit.IOServiceOpen(service, ctypes.c_uint.in_dll(libc, "mach_task_self_"), 2, ctypes.byref(connection)) & 0xffffffff
    if code == 0:
        iokit.IOServiceClose(connection)
    opened = hex(code)
    break
port = ctypes.c_uint(0)
names = sys.argv[1:] or ["com.apple.iohideventsystem"]
lookups = [libc.bootstrap_look_up(ctypes.c_uint.in_dll(libc, "bootstrap_port"), name.encode(), ctypes.byref(port)) for name in names]
print(hid_control, opened, *lookups)
"""
NOT_PERMITTED = "0xe00002e2"


def _run(argv: list[str]) -> list[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=60, check=True).stdout.split()


@REAL
@pytest.mark.parametrize("run", range(3))
def test_the_sandbox_refuses_the_hid_input_routes(tmp_path, run):
    profile = tmp_path / "agent.sb"
    profile.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    control = _run([sys.executable, "-I", "-c", PROBE])
    hid_control, opened, *lookups = _run([macos_profile.SANDBOX_EXEC, "-f", str(profile), sys.executable, "-I", "-c", PROBE,
                                          *hid.HID_SERVICES])
    assert control[0] == "0" and control[2] == "0", f"the control: outside, both are allowed ({control})"
    assert hid_control == "1" and lookups == ["1100"] * len(hid.HID_SERVICES)
    if control[1] == "none":
        pytest.skip("this Mac has no vendor-page HID event service to open: the IOKit part has no input that succeeds")
    assert control[1] == "0x0", f"the control: outside, the event service opens ({control[1]})"
    assert opened == NOT_PERMITTED


@pytest.mark.skipif(sys.platform != "darwin", reason="the IOKit registry is macOS's")
def test_every_hid_user_client_class_on_this_mac_is_refused_by_the_pattern():
    """Drift (LES-207: scope named): the user-client classes this Mac's registry names, any case."""
    registry = subprocess.run(["/usr/sbin/ioreg", "-l"], capture_output=True, timeout=60, check=True).stdout.decode("utf-8", "replace")
    classes = set(re.findall(r'"IOUserClientClass" = "([A-Za-z0-9_]+)"', registry))
    family = {name for name in classes if "hid" in name.lower()}
    assert family, "no HID user-client class read from this Mac's registry"
    assert not [name for name in family if not re.search(hid.HID_USER_CLIENT_PATTERN, name)]
    rendered = macos_profile.render(build([], [], [], "/x/canary"))
    assert f'(iokit-user-client-class-regex #"{hid.HID_USER_CLIENT_PATTERN}")' in rendered
