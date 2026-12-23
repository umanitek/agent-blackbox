"""The keychain refused to a sandboxed agent while the ``keychain`` permission is blocked (moved from
``profile.py`` unchanged; rendered with the permission lines there).

Usage::

    keychain_lines("/Users/me")   # the Security server's lookup, ~/Library/Keychains and every folder above it kept
"""

from __future__ import annotations

from pathlib import Path

from ..sbpl import quote as _quote, tagged

#: The keychain, while the ``keychain`` permission is blocked: the daemons every keychain call goes through, and
#: the person's keychain files (so they can not be copied out to be cracked offline).
#: - ``com.apple.SecurityServer`` (securityd): the file keychains. Probed on macOS 27.2 (LOOP-001 cycle 10): refused,
#:   a ``security`` lookup fails ("parameters not valid") instead of searching, and git's keychain helper fails
#:   (-50); the folder's listing is refused (EPERM), 3 of 3.
#: - ``com.apple.securityd.xpc`` (secd): the data-protection keychain (``kSecUseDataProtectionKeychain``). It needs
#:   no entitlement for a plain program's own items: measured on macOS 27.2.1, an unsigned Python searched it
#:   (-25300) even with SecurityServer refused; with this refused too it answers -25291 (no keychain), 3 of 3 (G7).
#: Certificate trust (trustd, ocspd) is never refused here: TLS keeps working.
#: - secd's other services (the data-protection keychain's sync, escrow and sharing), the stored web sign-ins' broker
#:   (``com.apple.cfnetwork.AuthBrokerAgent``: CFNetwork's URL credentials) and the keychain's own helpers: each was
#:   still open with the keychain refused (the re-review, J9; measured with ``sandbox_check`` on macOS 27.2.1).
KEYCHAIN_SERVICES = ("com.apple.SecurityServer", "com.apple.securityd.xpc", "com.apple.securityd.general",
                     "com.apple.securityd.ckks", "com.apple.security.octagon", "com.apple.security.kcsharing",
                     "com.apple.securityd.aps", "com.apple.security.escrow-update", "com.apple.securityd.sos",
                     "com.apple.cfnetwork.AuthBrokerAgent", "com.apple.security.KeychainStasher",
                     "com.apple.keychainsharingmessagingd", "com.apple.security.cloudkeychainproxy3")
KEYCHAIN_FOLDER = "~/Library/Keychains"


def keychain_lines(home: str) -> list[str]:
    """The keychain refused (:data:`KEYCHAIN_SERVICES`, :data:`KEYCHAIN_FOLDER` under *home*), and every
    folder from its parent up to *home* kept in place. WHY: the rule names the path, so renaming
    ``~/Library`` walked the files out from under it (LOOP-001 cycle 34). The private stores' closed
    folders happened to pin ``~/Library`` too, but the keychain must not depend on that."""
    folder = KEYCHAIN_FOLDER.replace("~", home, 1)
    above = [str(level) for level in Path(folder).parents if str(level).startswith(home)]
    return tagged(["(deny mach-lookup " + " ".join(f'(global-name "{name}")' for name in KEYCHAIN_SERVICES) + ")",
                   f"(deny file-read* file-write* (subpath {_quote(folder)}))",
                   "(deny file-write-unlink " + " ".join(f"(literal {_quote(level)})" for level in above) + ")"], "keychain")


__all__ = ["KEYCHAIN_FOLDER", "KEYCHAIN_SERVICES", "keychain_lines"]
