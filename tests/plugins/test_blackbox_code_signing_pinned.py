"""A self-signed app is trusted by its own certificate, pinned when the person first confirmed it (DEC-317;
``kernel.code_signing.pinned``). The system's ``codesign`` is stood in for by a runner that answers each command
the way it does and writes the leaf certificate where ``--extract-certificates`` writes it. Contracts:

* ``pin_of`` reads an intact program's identifier and its leaf certificate's SHA-256 and SHA-1; a program that is
  not intact, names an identifier that could write into a requirement, or whose certificate can not be read has no
  pin;
* ``holds`` is True only for an intact program meeting ``identifier "<id>" and certificate leaf = H"<sha1>"`` whose
  leaf's SHA-256 is the pinned one too (a SHA-1 collision alone never passes); False for another identity; None
  (never trust) when a tool could not run.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from _blackbox_loader import load_blackbox

APP = "/Applications/Companion.app/Contents/MacOS/Companion"
LEAF, OTHER = b"\x30\x82leaf-certificate-der", b"\x30\x82another-certificate"


#: What codesign prints for a program signed with no entitlements (the companion app's build signs none).
NO_ENTITLEMENTS = ""


def _plist(**entitlements: bool) -> str:
    keys = "".join(f"<key>{name}</key><{'true' if value else 'false'}/>" for name, value in entitlements.items())
    return ('<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            f'"http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>{keys}</dict></plist>')


#: codesign -dv's CodeDirectory line for a program signed with the hardened runtime (flag 0x10000).
RUNTIME = "CodeDirectory v=20500 size=1234 flags=0x10000(runtime) hashes=28+7 location=embedded"


def _runner(*, leaf=LEAF, intact=0, identifier="com.example.companion", requirement=0, down=(),
            entitlements=NO_ENTITLEMENTS, code_directory=RUNTIME):
    """A stand-in for codesign; *down* names the verbs that could not run (None)."""
    asked = []

    def run(command):
        asked.append(command)
        verb = next((word for word in command[1:] if word.startswith("-")), "")
        if any(name in " ".join(command) for name in down):
            return None
        if "--strict" in command:
            return intact, ""
        if verb.startswith("-R=") or any(word.startswith("-R=") for word in command):
            return requirement, ""
        if any(word.startswith("--extract-certificates=") for word in command):
            prefix = next(word for word in command if word.startswith("--extract-certificates="))
            Path(prefix.split("=", 1)[1] + "0").write_bytes(leaf)
            return 0, ""
        if "--entitlements" in command:
            return 0, entitlements
        if "-dv" in command:
            return 0, f"Executable={APP}\nIdentifier={identifier}\nFormat=app bundle with Mach-O thin (arm64)\n{code_directory}\n"
        return 1, "unexpected"
    run.asked = asked
    return run


@pytest.fixture(autouse=True)
def _macos_commands(request, monkeypatch):
    """codesign's own command lines on every OS the suite runs on (the runner stands in for the tool itself); the
    not-macOS test keeps the real platform."""
    if request.node.name == "test_where_there_is_no_codesign_nothing_is_pinned_and_nothing_holds":
        return
    macos, seam = load_blackbox("kernel.code_signing.platform.macos"), load_blackbox("kernel.code_signing.platform")
    for name in ("intact_command", "requirement_command", "display_command", "extract_command", "entitlements_command"):
        monkeypatch.setattr(seam, name, getattr(macos, name))


def _pinned():
    return load_blackbox("kernel.code_signing.pinned")


def test_an_intact_app_is_pinned_by_its_identifier_and_its_leaf_certificate():
    pinned = _pinned()
    pin = pinned.pin_of(APP, _runner())
    assert pin == pinned.PinnedApp("com.example.companion", hashlib.sha256(LEAF).hexdigest(),
                                   hashlib.sha1(LEAF).hexdigest())
    assert pin.requirement() == f'identifier "com.example.companion" and certificate leaf = H"{pin.leaf_sha1}"'


def test_no_pin_for_a_changed_program_an_injecting_identifier_or_an_unreadable_certificate():
    pinned = _pinned()
    assert pinned.pin_of(APP, _runner(intact=1)) is None
    assert pinned.pin_of(APP, _runner(identifier='com.x" or anchor apple')) is None
    assert pinned.pin_of(APP, _runner(down=("--extract-certificates",))) is None


def test_only_the_pinned_identity_holds_and_a_tool_that_could_not_run_is_never_trust():
    pinned = _pinned()
    pin = pinned.pin_of(APP, _runner())
    same = _runner()
    assert pinned.holds(APP, pin, same) is True
    assert [word for command in same.asked for word in command if word.startswith("-R=")] == [f"-R={pin.requirement()}"]
    assert pinned.holds(APP, pin, _runner(requirement=1)) is False             # another identifier or leaf
    assert pinned.holds(APP, pin, _runner(leaf=OTHER)) is False                # a SHA-1 collision alone never passes
    assert pinned.holds(APP, pin, _runner(intact=1)) is False                  # changed since it was signed
    assert pinned.holds(APP, pin, _runner(down=("--strict",))) is None
    assert pinned.holds(APP, pin, _runner(down=("-R=",))) is None


@pytest.mark.skipif(__import__("sys").platform == "darwin", reason="the not-macOS answer")
def test_where_there_is_no_codesign_nothing_is_pinned_and_nothing_holds():
    """Elsewhere than macOS no tool can say who signed a program: no pin, and never trust."""
    pinned = _pinned()
    assert pinned.pin_of(APP) is None
    assert pinned.holds(APP, pinned.PinnedApp("com.example.companion", "0" * 64, "0" * 40)) is None


#: The entitlements that let another program change an app's running code (security sweep of the 1.10 line, 4).
OPENS_ITS_CODE = ("com.apple.security.get-task-allow", "com.apple.security.cs.disable-library-validation",
                  "com.apple.security.cs.allow-dyld-environment-variables")


@pytest.mark.parametrize("entitlement", OPENS_ITS_CODE)
def test_an_app_signed_to_let_others_change_its_code_is_never_pinned_and_never_holds(entitlement):
    pinned = _pinned()
    pin = pinned.pin_of(APP, _runner())
    opened = _runner(entitlements=_plist(**{entitlement: True}))
    assert pinned.pin_of(APP, opened) is None
    assert pinned.holds(APP, pin, opened) is False


def test_an_entitlement_set_false_or_another_entitlement_still_pins():
    pinned = _pinned()
    others = _runner(entitlements=_plist(**{"com.apple.security.get-task-allow": False,
                                            "com.apple.security.network.client": True}))
    pin = pinned.pin_of(APP, others)
    assert pin is not None and pinned.holds(APP, pin, others) is True


def test_entitlements_that_can_not_be_read_are_never_trust():
    pinned = _pinned()
    pin = pinned.pin_of(APP, _runner())
    assert pinned.pin_of(APP, _runner(down=("--entitlements",))) is None
    assert pinned.holds(APP, pin, _runner(down=("--entitlements",))) is None
    assert pinned.holds(APP, pin, _runner(entitlements="<?xml version='1.0'?><plist><dict><key>")) is None


@pytest.mark.parametrize("code_directory", [
    "CodeDirectory v=20500 size=1234 flags=0x0(none) hashes=28+7 location=embedded",
    "CodeDirectory v=20500 size=1234 flags=0x2(adhoc) hashes=28+7 location=embedded",
    "",
])
def test_an_app_without_the_hardened_runtime_is_never_pinned_and_never_holds(code_directory):
    """Without the hardened runtime, another program can attach to the app or steer its loader (the 1.10 security
    sweep, finding 4); a CodeDirectory line that is missing says nothing, so it is not trust either."""
    pinned = _pinned()
    pin = pinned.pin_of(APP, _runner())
    plain = _runner(code_directory=code_directory)
    assert pinned.pin_of(APP, plain) is None
    assert pinned.holds(APP, pin, plain) is (None if not code_directory else False)


def test_the_hardened_runtime_among_other_flags_still_pins():
    pinned = _pinned()
    both = _runner(code_directory="CodeDirectory v=20500 size=1 flags=0x10002(adhoc,runtime) hashes=1 location=embedded")
    pin = pinned.pin_of(APP, both)
    assert pin is not None and pinned.holds(APP, pin, both) is True


def test_the_verdict_names_the_pinned_app_signed_without_the_hardened_runtime():
    """Only the pinned app itself (its identifier, its certificate, intact, nothing opening its code) lacking the
    runtime is "unhardened": the dashboard then says "update the companion app" instead of raising the alarm."""
    pinned = _pinned()
    pin = pinned.pin_of(APP, _runner())
    plain = "CodeDirectory v=20500 size=1234 flags=0x0(none) hashes=28+7 location=embedded"
    assert pinned.verdict(APP, pin, _runner()) == pinned.HOLDS
    assert pinned.verdict(APP, pin, _runner(code_directory=plain)) == pinned.UNHARDENED
    assert pinned.verdict(APP, pin, _runner(code_directory=plain, leaf=OTHER)) == pinned.OTHER
    assert pinned.verdict(APP, pin, _runner(code_directory=plain, requirement=1)) == pinned.OTHER
    assert pinned.verdict(APP, pin, _runner(code_directory=plain, intact=1)) == pinned.OTHER
    opened = _plist(**{"com.apple.security.get-task-allow": True})
    assert pinned.verdict(APP, pin, _runner(code_directory=plain, entitlements=opened)) == pinned.OTHER
    assert pinned.verdict(APP, pin, _runner(down=("--strict",))) == pinned.UNKNOWN
