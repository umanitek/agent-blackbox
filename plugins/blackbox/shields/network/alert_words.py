"""Network Shield's words for each kind of alert: a short headline and what to do, both safe on a lock screen (never
the address, the user name or the file). The notifier shows them (``notices``), and every alert row the shield serves
carries its headline as ``title`` (``api.alerts``), so the notification, the shield's page and v1 say the same thing.

Usage::

    what, then = headline(row)   # row: an alert row ({"kind", "item_kind"?, ...}); unknown kinds get a generic one
"""

from __future__ import annotations

from typing import Any, Mapping

from ...kernel.os_layout import machine_words

TITLE = "Network Shield"
#: This machine as a person names it ("this Mac", "this computer"). WHY (Linux round L8,
#: BB-LINUX-PENDING-b23ba7): the passwordless-sudo notice told a Linux user "Any program on this Mac".
HERE = machine_words()
SEE = "Open Blackbox to see the details."
#: kind → (what happened, what to do), both safe on a lock screen.
WORDS: dict[str, tuple[str, str]] = {
    "ssh-session-new": ("Someone signed in remotely", f"A new SSH session started on {HERE}. Open Blackbox to see who."),
    "remote-session-new": ("Someone connected remotely", f"A new remote session started on {HERE}. Open Blackbox to see who."),
    "ssh-session-ended": ("A remote session ended", SEE),
    "remote-session-ended": ("A remote session ended", SEE),
    "remote-connection-new": ("Something connected to SSH", "Nobody has signed in on that connection. " + SEE),
    "remote-connection-ended": ("A connection to SSH closed", "Nobody signed in on it. " + SEE),
    "remote-auth-failed": ("Failed sign-in attempt", "Someone failed to sign in remotely. Open Blackbox to see from where."),
    "remote-auto-blocked": ("Password guessing blocked", "Blackbox blocked an address that kept failing to sign in. " + SEE),
    "remote-service-changed": ("Remote access setting changed", SEE),
    "remote-login-changed": ("Remote Login switched", SEE),
    "freeze-started": ("This computer was frozen", f"{HERE} is frozen: its network is cut except for what must stay reachable, and AI agents are paused. " + SEE),
    "freeze-ended": ("The freeze was lifted", f"{HERE} is no longer frozen. " + SEE),
    "freeze-tampered": ("The freeze was tampered with", "Something changed Blackbox's freeze; Blackbox put it back. " + SEE),
    "freeze-release-refused": ("A request to lift the freeze was refused", SEE),
    "freeze-upgraded": ("The freeze was made a full one", "Only your organisation or its release code can lift it now. " + SEE),
    "remote-end-refused": ("A remote session could not be ended", SEE),
    "file-changed": ("A login file changed", f"A file that controls who can sign in to {HERE} changed. " + SEE),
    "firewall-restored": ("Threat Firewall put back", "Something removed the Threat Firewall's rules; Blackbox put them back. " + SEE),
    "dns-shield-restored": ("DNS Shield put back", "This machine's DNS had stopped going through DNS Shield; Blackbox pointed it back. " + SEE),
    "connection-cut": ("Malicious connection cut", "Blackbox ended a connection to an address on the threat list. " + SEE),
    "connection-seen": ("Connection to a listed threat",
                        f"A program on {HERE} is talking to an address on the threat list. " + SEE),
    "listener-new": ("A program is accepting connections", "A program started listening for connections from the network. " + SEE),
    "listener-closed": ("A program stopped accepting connections", SEE),
    "persistence-new": ("New startup item", f"Something set itself to run when {HERE} starts. " + SEE),
    "persistence-changed": ("A startup item changed", SEE),
    "persistence-removed": ("A startup item was removed", SEE),
    "dns-changed": ("DNS settings changed", SEE),
    "proxy-set": ("A proxy was set", "Your traffic may be going through a proxy. " + SEE),
    "proxy-removed": ("A proxy was removed", SEE),
    "vpn-added": ("A VPN was added", SEE),
    "firewall-changed": ("The macOS firewall changed", SEE),
    "helper-modified": ("Blackbox's helper was changed", "Something changed Blackbox's network helper. " + SEE),
}


#: A new program on the PATH is not something set to run at start (KI-615: a broker install was
#: titled "New startup item"): its own words, by the alert's item kind.
PATH_WORDS: dict[str, tuple[str, str]] = {
    "persistence-new": ("New program on your PATH", "A new program can now be run by name. " + SEE),
    "persistence-changed": ("A program on your PATH changed", SEE),
    "persistence-removed": ("A program left your PATH", SEE),
}


def headline(row: Mapping[str, Any]) -> tuple[str, str]:
    """The (headline, what to do) of the alert *row*: a program on the PATH by its own words, else by its kind."""
    kind = str(row.get("kind") or "")
    words = PATH_WORDS if row.get("item_kind") == "path-program" else WORDS
    return words.get(kind) or WORDS.get(kind, ("Network Shield alert", SEE))


__all__ = ["HERE", "PATH_WORDS", "SEE", "TITLE", "WORDS", "headline"]
