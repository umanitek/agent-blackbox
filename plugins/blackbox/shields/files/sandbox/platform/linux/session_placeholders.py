"""Placeholders for the desktop session's start files (round 8 2c058e, the tester's drift test): each
holds what makes its program do exactly what it does when the file is ABSENT, so a missing one is
closed inside the sandbox without changing the person's session (standard library only).

A placeholder at a high-priority path hides every lower-priority fallback, not just the default, so
each form names the whole search order it stands in for (the program's own source, cited):

* ``~/.xinitrc`` — startx (xinit 1.4 ``startx.cpp``): the system xinitrc, else a lone xterm;
* ``~/.xsession`` (mode 0755: Debian runs a non-executable one with the person's ``$SHELL``) —
  Debian's ``50x11-common_determine-startup`` (``~/.Xsession``, then x-session-manager,
  x-window-manager, x-terminal-emulator) and Fedora's Xsession (``~/.Xclients``, the system Xclients,
  xsm); never ``exec /etc/X11/Xsession``, which would read this file again (a loop);
* Openbox ``autostart`` — ``openbox-autostart`` runs ``autostart.sh`` only while ``autostart`` is
  missing, so this runs it;
* dconf ``user`` — a valid EMPTY GVDB database (gvdb-format.h: the signature, version 0, the root
  pointing at an empty hash table): read as "no settings", replaced whole by dconf-service's first
  write outside the sandbox (an empty 0-byte file would be renamed aside as corrupt);
* ``user.conf`` (systemd's user manager) — an empty file sets nothing (it is a no-op file).

No placeholder, deliberately (:data:`NO_SAFE_FORM`, each with its reason; review of 69c22e7767): the
window managers' configs. A wrong one leaves the person in a session with no keybindings and no way
out, and no form is right on every version: sway's ``include`` takes exactly one argument, i3's
exists only from 4.20 and a config at ``~/.config/i3`` hides ``~/.i3/config``, and Hyprland writes
its own default where a shipped example may not be. Where the window manager is in use its config
exists and is closed read-only; a missing one stays creatable inside the sandbox, and the hooks
refuse that write in every mode.

Live proof for each is the tester's (an X session started with each placeholder in place).
"""

from __future__ import annotations

import struct

#: The placeholders' contents, by path relative to the home.
FORMS: dict[str, str] = {
    ".xinitrc": "#!/bin/sh\n"
                "# Blackbox placeholder: does what startx does when there is no ~/.xinitrc.\n"
                "if [ -f /etc/X11/xinit/xinitrc ]; then\n"
                "  [ -x /etc/X11/xinit/xinitrc ] && exec /etc/X11/xinit/xinitrc \"$@\"\n"
                "  exec sh /etc/X11/xinit/xinitrc \"$@\"\n"
                "fi\n"
                "exec xterm -geometry +1+1 -n login\n",
    ".xsession": "#!/bin/sh\n"
                 "# Blackbox placeholder: does what Xsession does when there is no ~/.xsession. Never exec /etc/X11/Xsession (a loop).\n"
                 "if [ -d /etc/X11/Xsession.d ]; then\n"
                 "  if [ -e \"$HOME/.Xsession\" ]; then [ -x \"$HOME/.Xsession\" ] && exec \"$HOME/.Xsession\"; exec ${SHELL:-sh} \"$HOME/.Xsession\"; fi\n"
                 "  for p in x-session-manager x-window-manager x-terminal-emulator; do [ -x \"/usr/bin/$p\" ] && exec \"$p\"; done\n"
                 "  echo \"Xsession: no session manager, window manager or terminal found\" >&2; exit 1\n"
                 "fi\n"
                 "[ -x \"$HOME/.Xclients\" ] && exec \"$HOME/.Xclients\"\n"
                 "[ -x /etc/X11/xinit/Xclients ] && exec /etc/X11/xinit/Xclients\n"
                 "exec xsm\n",
    ".config/openbox/autostart": "# Blackbox placeholder: openbox-autostart skips autostart.sh while this file exists, so run it here.\n"
                                 "f=\"${XDG_CONFIG_HOME:-$HOME/.config}/openbox/autostart.sh\"\n"
                                 "if test -f \"$f\"; then sh \"$f\"; fi\n",
    # gvdb: "GVariant", version 0, options 0, root (24, 32); an empty hash table (no bloom words, no buckets).
    ".config/dconf/user": (b"GVariant" + struct.pack("<IIIIII", 0, 0, 24, 32, 5 << 27, 0)).decode("latin-1"),
}
#: Modes other than the placeholders' default 0644.
MODES: dict[str, int] = {".xsession": 0o755, ".xinitrc": 0o755}   # xinit may run either directly
#: Session start files whose empty form sets nothing.
NOOP: tuple[str, ...] = (".config/systemd/user.conf",)

#: Home startup files that get NO placeholder, with why (the drift test reads it).
NO_SAFE_FORM: dict[str, str] = {
    ".config/i3/config": "i3's include exists only from 4.20, and this path hides ~/.i3/config",
    ".config/sway/config": "sway's include takes one argument: a search-order form is a config error",
    ".config/hypr/hyprland.conf": "Hyprland's default differs by version and its shipped example's path by install",
}

__all__ = ["FORMS", "MODES", "NOOP", "NO_SAFE_FORM"]
