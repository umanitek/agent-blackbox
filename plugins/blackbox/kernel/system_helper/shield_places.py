"""Network Shield's own system places — THE one list of what the system protection helper puts into
the operating system, which every layer that refuses an agent's change to them reads (LES-137).

The helper (``helper/src/platform/<os>/enforce/``) owns these; a drift test holds this list to the
helper's constants. The guard refuses an agent's command that takes one down
(``detection.paths``: ``guard_places`` for the files, ``guard_commands`` for the firewalls), in
every mode, as it refuses the nftables twin. Both operating systems' names are kept here because
the guard reads a command's text, whatever system it will run on.

* :data:`PF_ANCHOR` — macOS: the pf anchor the helper loads its rules into
  (``macos/enforce/pf.rs`` ANCHOR); the stock ``/etc/pf.conf`` (:data:`PF_MAIN_RULESET`) is what
  evaluates it, so reloading or flushing the main ruleset, or disabling pf, drops it too.
* :data:`NFT_TABLES` — Linux: the nftables tables (``linux/enforce/nft.rs``, ``freeze.rs``,
  ``agent_guard.rs`` TABLE).
* :data:`DNS_DROP_INS` — Linux: DNS Shield's drop-in files (``linux/enforce/dns.rs``
  RESOLVED_DROP_IN, RESOLVED_LAST, NM_DROP_IN); removed or rewritten, the machine's DNS leaves the shield.

Usage::

    from plugins.blackbox.kernel.system_helper import shield_places
    shield_places.PF_ANCHOR            # "com.apple/250.BlackboxFirewall"
    shield_places.DNS_DROP_INS         # the files an agent may not change
"""

from __future__ import annotations

PF_ANCHOR = "com.apple/250.BlackboxFirewall"
PF_MAIN_RULESET = "/etc/pf.conf"
NFT_TABLES: tuple[str, ...] = ("inet blackbox_netd", "inet blackbox_freeze", "inet blackbox_agents")
DNS_DROP_INS: tuple[str, ...] = (
    "/etc/systemd/resolved.conf.d/90-blackbox-dns-shield.conf",
    "/etc/systemd/resolved.conf.d/zz-blackbox-dns-shield.conf",
    "/etc/NetworkManager/conf.d/90-blackbox-dns-shield.conf",
)

__all__ = ["DNS_DROP_INS", "NFT_TABLES", "PF_ANCHOR", "PF_MAIN_RULESET"]
