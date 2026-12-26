"""Two groups of v1 rows the route table splices in whole: the Network Shield page's operations and the notifications'.
Moved out of :mod:`.routes` by the size alarm; ``routes.ROUTES`` holds every row as before, so nothing reads these
names but ``routes``.

Usage::

    from .route_groups import NETWORK_ROUTES, NOTIFICATION_ROUTES
    ROUTES = (..., *NETWORK_ROUTES, ..., *NOTIFICATION_ROUTES, ...)
"""

from __future__ import annotations

from ...approvals import shield_route
from .route_shape import Param, Route, _NETWORK_SHIELD, _OWNER, _OWNER_VIEWER

_NETWORK = "/api/v1/shields/network-shield/"
#: The Network Shield page's operations (A4, §20; DEC-298). Each change is judged by Network Shield's own rule of
#: what turns protection down (the approval gate). Freezing is the owner's and applies at once, at the trusted level
#: only (the founder's change to DEC-275: freeze is public already, so it is in the SDK for the owner); lifting a
#: freeze in force waits for the person.
NETWORK_ROUTES: tuple[Route, ...] = (
    Route("GET", _NETWORK + "system", "shields.network.system", "shields",
          "The machine now: CPU, memory, disks and uptime.", _OWNER, "SystemStatus"),
    Route("GET", _NETWORK + "traffic", "shields.network.traffic", "shields",
          "Which programs talk to the internet now, and how fast.", _OWNER, "NetworkTraffic"),
    Route("POST", _NETWORK + "ssh/settings", "shields.network.ssh_settings", "shields",
          "Set SSH access's level (lowering it waits for the person) or remove stored approvals not in force.", _OWNER,
          "SshAccessStatus", "SshSettingsChange", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "ssh-settings"), may_hold=True),
    Route("POST", _NETWORK + "ssh/keys/approve", "shields.network.approve_key", "shields",
          "Let a key that can log in here log in over SSH (that waits for the person).", _OWNER, "SshAccessStatus",
          "SshKeyApproval", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "ssh-key-approve"), may_hold=True),
    Route("POST", _NETWORK + "ssh/keys/unapprove", "shields.network.unapprove_key", "shields",
          "Take back the person's own approval of a key (at once).", _OWNER, "SshAccessStatus", "SshKeyChoice",
          changes=True, judged_as=shield_route(_NETWORK_SHIELD, "ssh-key-unapprove")),
    Route("POST", _NETWORK + "ssh/keys/remove", "shields.network.remove_key", "shields",
          "Remove a key from one user's authorized-keys file (the system protection helper does it).", _OWNER,
          "SshKeyRemovalRequested", "SshKeyRemoval", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "ssh-key-remove")),
    Route("POST", _NETWORK + "freeze", "shields.network.freeze_machine", "shields",
          "Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay "
          "reachable, and the person can lift it.", _OWNER, "FreezeStatus", "Freeze", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "freeze")),
    Route("POST", _NETWORK + "freeze/lift", "shields.network.unfreeze", "shields",
          "Lift this machine's freeze: the person's own yes (that waits for them) or the organisation's release code.",
          _OWNER, "FreezeStatus", "Unfreeze", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "unfreeze"), may_hold=True),
    Route("GET", _NETWORK + "lists", "shields.network.lists", "shields",
          "The public blocklists Network Shield reads, and whether a new size waits for the person.", _OWNER_VIEWER,
          "PublicList", many=True),
    Route("POST", _NETWORK + "lists/accept-size", "shields.network.accept_list_size", "shields",
          "Accept a public list's new size (that waits for the person); answers every list.", _OWNER, "PublicList",
          "ListSizeAcceptance", many=True, changes=True, judged_as=shield_route(_NETWORK_SHIELD, "list-accept-size"), may_hold=True),
    Route("GET", _NETWORK + "remote", "shields.network.remote", "shields",
          "Remote access to this machine: its lock, the automatic block, blocked addresses and failed logins.", _OWNER,
          "RemoteAccess"),
    Route("POST", _NETWORK + "remote/settings", "shields.network.remote_settings", "shields",
          "Lock or unlock remote access, or switch the automatic block (unlocking and switching it off wait for the "
          "person).", _OWNER, "RemoteLock", "RemoteSettingsChange", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "remote-settings"), may_hold=True),
    Route("GET", _NETWORK + "overview", "shields.network.overview", "shields",
          "The page's top: the protections in force, the system protection helper's report, the threat graph's state, "
          "the busiest refused names and the shield's alerts.", _OWNER, "NetworkOverview"),
    Route("GET", _NETWORK + "exposure", "shields.network.exposure", "shields",
          "What is exposed on this machine: what listens for connections, what starts by itself, and the tamper look.",
          _OWNER, "ExposureView"),
    Route("GET", _NETWORK + "posture", "shields.network.posture", "shields",
          "How well this machine is set up: the score, each check and the fixes wanted and applied.", _OWNER,
          "PostureView"),
    Route("POST", _NETWORK + "posture/fix", "shields.network.posture_fix", "shields",
          "Ask for a one-click fix (at once) or its undo (undoing a wanted fix waits for the person).", _OWNER,
          "PostureFixes", "PostureFix", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "posture-fix"), may_hold=True),
    Route("POST", _NETWORK + "posture/refresh", "shields.network.posture_refresh", "shields",
          "Ask the system protection helper for a fresh posture look (at once).", _OWNER, "PostureRefreshRequested",
          changes=True, judged_as=shield_route(_NETWORK_SHIELD, "posture-refresh")),
    Route("POST", _NETWORK + "tamper-guard", "shields.network.tamper_guard", "shields",
          "Switch the tamper guard on (at once) or off (while it is on, that waits for the person).", _OWNER,
          "TamperGuardState", "TamperGuardChange", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "tamper-guard"), may_hold=True),
    Route("GET", _NETWORK + "address", "shields.network.address", "shields",
          "What this machine knows of an address: the name DNS Shield saw it looked up as, and when (never an outside "
          "lookup).", _OWNER, "AddressInfo", params=(Param("ip", "The IP address (v4 or v6).", required=True),)),
    Route("GET", _NETWORK + "blocks", "shields.network.blocks", "shields",
          "The latest names the helper refused, newest first, a page at a time (the latest 300 are kept).", _OWNER,
          "BlockedName", many=True,
          params=(Param("limit", "How many on this page (1 to 300; 100 when not given).", kind="integer"),
                  Param("cursor", "Where the previous page ended."))),
    Route("POST", _NETWORK + "remote/sessions/end", "shields.network.end_session", "shields",
          "End a live remote session (the system protection helper ends it; at once: it only protects more). Refused on "
          "Linux, where the helper ends none yet: block its address instead.", _OWNER,
          "SessionEndRequested", "SessionEnd", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "end-session")),
    Route("POST", _NETWORK + "remote/block", "shields.network.block_address", "shields",
          "Refuse an address inbound for some minutes (at once: it only protects more); answers the remote lock.",
          _OWNER, "RemoteLock", "AddressBlock", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "block-address")),
    Route("POST", _NETWORK + "remote/unblock", "shields.network.unblock", "shields",
          "Unblock an address the automatic block blocked (that waits for the person).", _OWNER, "RemoteLock",
          "AddressUnblock", changes=True, judged_as=shield_route(_NETWORK_SHIELD, "unblock-address"), may_hold=True),
)

_NOTIFY = "/api/v1/notifications/"
#: Notifications (a companion app's move onto v1, DEC-298): the ONE feed both deliverers read, the lease by which a
#: companion app shows it instead of the plugin's own notifier, the delivered cursor, the notifier. Every one the owner's
#: (a notice names the person's agents and projects). The policy is read and changed through ``settings``.
NOTIFICATION_ROUTES: tuple[Route, ...] = (
    Route("GET", _NOTIFY + "feed", "notifications.feed", "notifications",
          "The notifications after a cursor, oldest first (after the delivered cursor when since is not given), the "
          "feed's top, its delivered cursor and who holds the delivery lease.", _OWNER, "NotificationFeed",
          params=(Param("since", "Only notices after this seq.", kind="integer"),
                  Param("limit", "The most notices (at most 500; 100).", kind="integer"),
                  Param("wait", "Seconds (at most 25) to wait for a notice after since when there is none yet.",
                        kind="number"))),
    Route("POST", _NOTIFY + "lease", "notifications.lease", "notifications",
          "Show the notifications for some seconds (at most 120; renew before it runs out, 0 gives it up): the plugin's "
          "own notifier is silent meanwhile, and a later claim takes the lease over. The first claim of a program other "
          "than the paired companion app waits for the person; its renewals, and giving the lease up, do not.", _OWNER,
          "NotificationLease", "LeaseRequest", changes=True, may_hold=True),
    Route("POST", _NOTIFY + "delivered", "notifications.delivered", "notifications",
          "The feed is shown up to seq: the delivered cursor moves forward only, never past the feed's top. Passing notices "
          "nobody has shown waits for the person, unless the program is one they let show them.", _OWNER,
          "DeliveredCursor", "DeliveredMark", changes=True, may_hold=True),
    Route("GET", _NOTIFY + "notifier", "notifications.notifier", "notifications",
          "The plugin's own notifier on this machine: what it is, whether the person allowed it, and the way to the "
          "system's notification settings.", _OWNER, "NotifierState"),
    Route("POST", _NOTIFY + "test", "notifications.test", "notifications",
          "Hand one harmless notification to the system now and say what became of it (only an installed Blackbox "
          "sends one).", _OWNER, "NotificationTest", changes=True),
    Route("POST", _NOTIFY + "allow", "notifications.allow", "notifications",
          "The person asks to be notified: the system asks them once, from their click (never again when it asked "
          "before).", _OWNER, "NotifierState", changes=True),
)


__all__ = ["NETWORK_ROUTES", "NOTIFICATION_ROUTES"]
