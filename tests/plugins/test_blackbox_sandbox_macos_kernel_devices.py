"""The macOS agent sandbox refuses the packet-capture devices (LOOP-001 cycle 18, map N6: the macOS
side of Linux's seccomp row for the kernel keyrings, bpf, perf and userfaultfd).

/dev/bpf* is root's alone on a stock Mac, but Wireshark's ChmodBPF gives the person's group read and
write: an agent could then read every packet and write raw frames that leave past every network rule
of the sandbox. Every profile refuses them. The proof tells the sandbox's refusal (EPERM) from the
file mode's (EACCES): outside the sandbox the person is refused by the mode, inside by the rule.
The rest of the row does not apply on macOS (no kernel keyrings or userfaultfd in XNU; DTrace and
kperf refuse an unprivileged caller in the kernel), proven here for DTrace.
"""

from __future__ import annotations

import errno
import glob
import os
import subprocess
import sys

import pytest

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
from plugins.blackbox.shields.files.sandbox.platform.macos.sbpl import tagged

REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK),
                          reason="a real Seatbelt sandbox needs macOS")
OPEN = """import os, sys
for path in sys.argv[1:]:
    for flags in (os.O_RDONLY, os.O_RDWR):
        try:
            os.close(os.open(path, flags)); print("open")
        except OSError as error:
            print(error.errno)
"""


def _profile(tmp_path) -> str:
    path = tmp_path / "agent.sb"
    path.write_text(macos_profile.render(build([], [], [], str(tmp_path / "canary"))), encoding="utf-8")
    return str(path)


def _opened(argv: list[str], *paths: str) -> list[str]:
    return subprocess.run([*argv, sys.executable, "-c", OPEN, *paths], capture_output=True, text=True,
                          timeout=60, check=False).stdout.split()


def test_every_profile_refuses_the_packet_capture_devices(tmp_path):
    text = open(_profile(tmp_path), encoding="utf-8").read()
    assert tagged([f"(deny file-read* file-write* (regex {macos_profile.KERNEL_DEVICES}))"], macos_profile.PROTECTED)[0] in text


@REAL
def test_a_sandboxed_agent_is_refused_the_bpf_devices_by_the_sandbox_not_only_by_their_mode(tmp_path):
    devices = sorted(glob.glob("/dev/bpf*"))[:2]
    if not devices:
        pytest.skip("this Mac has no packet-capture device")
    outside = _opened([], *devices)
    assert str(errno.EPERM) not in outside, "control: outside the sandbox nothing but the file mode refuses"
    for _ in range(3):   # LES-138
        assert _opened([macos_profile.SANDBOX_EXEC, "-f", _profile(tmp_path)], *devices) == [str(errno.EPERM)] * (2 * len(devices))


@REAL
def test_dtrace_refuses_an_unprivileged_caller_in_the_kernel():
    """The perf row's macOS counterpart: not applicable to an agent that cannot gain root."""
    if os.geteuid() == 0 or not os.access("/usr/sbin/dtrace", os.X_OK):
        pytest.skip("needs an unprivileged user and dtrace")
    done = subprocess.run(["/usr/sbin/dtrace", "-n", "BEGIN { exit(0); }"], capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode != 0 and "privilege" in (done.stderr + done.stdout).lower(), done.stderr
