"""The desktop session's start files get placeholders that do what their ABSENCE does (round 8 2c058e).

A placeholder at a high-priority path hides every lower-priority fallback (the module doc of
``platform/linux/session_placeholders.py`` names each program's search order and its source), so each
form must lead where the program would have gone without it — never to itself (an Xsession loop) —
and dconf's must be a database dconf reads as empty, not a 0-byte file it renames aside as corrupt.
"""

from __future__ import annotations

import os
import stat
import struct

from plugins.blackbox.shields.files.sandbox.places import build
from plugins.blackbox.shields.files.sandbox.platform.linux import placeholders, session_placeholders


def test_the_xsession_form_never_runs_xsession_again_and_is_executable(tmp_path):
    text = session_placeholders.FORMS[".xsession"]
    run = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    assert not any("/etc/X11/Xsession " in line + " " for line in run), "it would read this file again"
    for fallback in ("x-session-manager", "x-window-manager", "x-terminal-emulator", "Xclients", "xsm"):
        assert fallback in text
    assert placeholders.form(str(tmp_path / ".xsession"), str(tmp_path))[1] == 0o755


def test_the_dconf_form_is_a_valid_empty_gvdb_database():
    data = session_placeholders.FORMS[".config/dconf/user"].encode("utf-8")
    assert data[:8] == b"GVariant" and len(data) == 32
    version, options, start, end = struct.unpack("<IIII", data[8:24])
    assert (version, options, start, end) == (0, 0, 24, 32)
    bloom, buckets = struct.unpack("<II", data[24:32])
    assert bloom & ((1 << 27) - 1) == 0 and buckets == 0, "no bloom words, no buckets: an empty table"


def test_each_form_is_made_when_missing_and_taken_back_while_unchanged(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    names = list(session_placeholders.FORMS)
    unsafe = list(session_placeholders.NO_SAFE_FORM)
    places = build([], [], [], str(home / "canary"), is_folder=lambda _path: True,
                   startup=([], [str(home / name) for name in names + unsafe], []))
    manifest = tmp_path / "m.json"
    made = placeholders.ensure(places, str(home), manifest)
    for name in names:
        path = home / name
        assert str(path) in made and path.read_bytes() == session_placeholders.FORMS[name].encode("utf-8"), name
    assert stat.S_IMODE(os.stat(home / ".xsession").st_mode) == 0o755
    for name in unsafe:   # a window manager's config: no form is right on every version (review)
        assert not (home / name).exists(), name
    (home / ".config" / "openbox" / "autostart").write_text("# the person's own now\n", encoding="utf-8")
    gone = placeholders.remove(manifest, str(home))
    assert str(home / ".xinitrc") in gone and (home / ".config" / "openbox" / "autostart").exists(), "an edited one stays"
