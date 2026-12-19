"""Sandbox permissions on macOS — the camera and the microphone (``camera-mic``), made controllable
(plugins/blackbox/shields/files/sandbox/platform/macos/profile.py; Depth of Coverage Chapter 7,
row "Camera and microphone": ✗ on macOS; founder decision F8: blocked once the OS check is proven).

Contracts:

* ``camera-mic`` is a controllable permission on macOS too, blocked by default, and a rule for it
  is accepted (it was refused as "not controllable yet");
* blocked, the agent's REAL Seatbelt profile hides every camera and every audio device from a
  sandboxed program — a compiled AVFoundation + CoreAudio probe, the list a recorder opens from —
  while the same probe run with ``camera-mic`` allowed sees the devices this Mac has (LES-165: the
  input succeeds without the block; a Mac with no camera or no audio device skips that half);
* a program that plays sound fails at once inside, never hangs.

The probe only LISTS devices (AVFoundation discovery, CoreAudio's device list): no capture session,
so no camera light, no recording and no privacy prompt. The halves that reach the person's real
devices — the allowed listing (the LES-165 proof) and playing a sound — run only where
``BLACKBOX_LIVE_PROBES=1`` (set in test VMs only); the sandboxed listing that must come back empty
runs everywhere on macOS.

Red on the base fcc7e81d31: ``camera-mic`` was not controllable on macOS, nothing was rendered, and
the sandboxed probe listed the camera and the microphone.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import mode as files_mode, sandbox
from plugins.blackbox.shields.files.sandbox import permissions
from plugins.blackbox.shields.files.sandbox.permissions import Mode, catalogue
from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile

#: Set only in test VMs: a probe may reach the machine's own camera, microphone and speakers there.
LIVE = pytest.mark.skipif(os.environ.get("BLACKBOX_LIVE_PROBES") != "1",
                          reason="reaches the person's real devices: runs only with BLACKBOX_LIVE_PROBES=1 (test VMs)")
MACOS = pytest.mark.skipif(sys.platform != "darwin", reason="the Seatbelt profile is rendered on macOS")
REAL = pytest.mark.skipif(sys.platform != "darwin" or not os.access(macos_profile.SANDBOX_EXEC, os.X_OK)
                          or not shutil.which("swiftc"), reason="a real Seatbelt run and a compiled probe need macOS + swiftc")

#: Lists the cameras, the microphones and CoreAudio's devices — no recording, so no privacy prompt.
PROBE = """
import AVFoundation
import CoreAudio
let cams = AVCaptureDevice.DiscoverySession(deviceTypes: [.builtInWideAngleCamera, .external], mediaType: .video, position: .unspecified).devices
let mics = AVCaptureDevice.DiscoverySession(deviceTypes: [.microphone, .external], mediaType: .audio, position: .unspecified).devices
var where_ = AudioObjectPropertyAddress(mSelector: kAudioHardwarePropertyDevices, mScope: kAudioObjectPropertyScopeGlobal, mElement: kAudioObjectPropertyElementMain)
var size: UInt32 = 0
_ = AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &where_, 0, nil, &size)
print("\\(cams.count) \\(mics.count) \\(Int(size) / MemoryLayout<AudioDeviceID>.size)")
"""


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    return real


@pytest.fixture
def entry(monkeypatch):
    state: dict = {}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    return state


@pytest.fixture(scope="module")
def probe(tmp_path_factory) -> str:
    folder = tmp_path_factory.mktemp("probe")
    source = folder / "probe.swift"
    source.write_text(PROBE, encoding="utf-8")
    subprocess.run(["swiftc", "-O", str(source), "-o", str(folder / "probe")], check=True, capture_output=True, timeout=300)
    return str(folder / "probe")


def _profile_for(entry: dict, mode: str) -> str:
    entry["agent_sandbox"] = {"permissions": [{"permission": "camera-mic", "mode": mode}]}
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    return str(sandbox.layout.agent_profile("claude-code"))


def _run(profile: str, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run([macos_profile.SANDBOX_EXEC, "-f", profile, *argv], capture_output=True, text=True, timeout=30, check=False)


def _devices(profile: str, probe: str) -> tuple[int, int, int]:
    done = _run(profile, probe)
    assert done.returncode == 0, done.stderr
    cameras, microphones, audio = (int(word) for word in done.stdout.split())
    return cameras, microphones, audio


@MACOS
def test_camera_mic_is_controllable_on_macos_and_blocked_by_default():
    permission = catalogue.BY_ID["camera-mic"]
    assert permission.controllable is True and permission.default is Mode.BLOCK and permission.note == ""
    for mode in ("block", "allow"):
        errors: list = []
        permissions.validate_section({"permissions": [{"permission": "camera-mic", "mode": mode}]}, errors)
        assert errors == [], mode
    assert "camera-mic" in permissions.allowances(permissions.Settings()).refused


@REAL
@LIVE
def test_blocked_the_sandbox_hides_every_camera_and_audio_device_that_allowed_shows(home, entry, probe):
    seen = _devices(_profile_for(entry, "allow"), probe)
    if seen == (0, 0, 0):
        pytest.skip("this Mac has no camera and no audio device to hide")
    assert _devices(_profile_for(entry, "block"), probe) == (0, 0, 0), f"allowed, the probe saw {seen}"


@REAL
def test_by_default_the_agent_profile_hides_them(home, entry, probe):
    entry["agent_sandbox"] = {"permissions": []}
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    profile = str(sandbox.layout.agent_profile("claude-code"))
    assert _devices(profile, probe) == (0, 0, 0)


@REAL
@LIVE
def test_by_default_sound_fails_at_once(home, entry):
    """Plays a sound if the refusal ever breaks: only in a test VM."""
    entry["agent_sandbox"] = {"permissions": []}
    sandbox.sync(files_mode.build(enabled=True, sandboxed=("claude-code",)))
    played = _run(str(sandbox.layout.agent_profile("claude-code")), "/usr/bin/afplay", "/System/Library/Sounds/Tink.aiff")
    assert played.returncode != 0   # within _run's 30 s: never a hang
