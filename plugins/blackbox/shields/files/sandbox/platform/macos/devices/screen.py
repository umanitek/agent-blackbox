"""The opt-in per-agent switch "may not use the screen": the window server refused (LOOP-007; DOM-007 N1.16 /
N5.4; the live round M1, a private record).

The agent attack: a sandboxed agent posts keyboard and mouse events (CGEventPost) into the person's other
apps, its Terminal included, which runs them unsandboxed. Posting goes to the WINDOW SERVER, which judges the
poster itself: the HID refusals (:mod:`.hid`) do not reach it. Measured on the VM (macOS 26.6.2, 3 runs per
case): the default profile let a posted mouse move through 6 of 6; refusing tccd did not stop it; refusing
the window server did, 6 of 6. Seatbelt can not split posting from the rest of the window server.

What it breaks: nothing the agent starts can open a window or an app (a test browser, a plot window, an editor
it launches). Command-line work keeps working (python, git, pbcopy, defaults and say were measured). So it is
OFF by default (the founder's rule: a protection that blocks normal work is opt-in), switched on per agent
with the ``screen`` permission set to block. The opt-in disclaim (``terminal-permissions`` refused) closes
posting too where the terminal held Accessibility, and keeps windows working.

Usage::

    screen_lines()   # rendered while the agent's "screen" permission is blocked
"""

from __future__ import annotations

from ..sbpl import quote, tagged

KIND = "screen"
#: The window server's Mach services, by family: the connection every window, event and screen read goes through.
WINDOW_SERVER_PREFIXES = ("com.apple.windowserver.",)
#: EVERY Mach service WindowServer's launchd plist registers, by exact name (the review of 4c85bfb01d: the
#: plist registers ``com.apple.windowserver`` with no dot, which the prefix missed, and real Seatbelt handed it
#: over with the switch on). A drift test reads the plist's MachServices: a name it adds is a reviewed change.
#: Judged: CARenderServer is Core Animation's render server (drawing a window), VirtualDisplay makes a virtual
#: screen (another way to see and drive one), CoreDisplay the display control: refused with the rest, since
#: an agent with the switch on opens no window at all.
WINDOW_SERVER_SERVICES = ("com.apple.windowserver", "com.apple.windowserver.active", "com.apple.windowserver.watchdog",
                          "com.apple.CARenderServer", "com.apple.VirtualDisplay", "com.apple.CoreDisplay.master",
                          "com.apple.CoreDisplay.Notification", "com.apple.SpatialConnect.host", "com.apple.iohideventsystem",
                          "com.apple.backboard.hid-services.xpc")
#: WindowServer's launchd plist, read by the drift test.
WINDOW_SERVER_PLIST = "/System/Library/LaunchDaemons/com.apple.WindowServer.plist"


def screen_lines() -> list[str]:
    """The window server refused, tagged ``blackbox:screen``: its family by prefix and every service it registers."""
    prefixes = " ".join(f"(global-name-prefix {quote(prefix)})" for prefix in WINDOW_SERVER_PREFIXES)
    names = " ".join(f"(global-name {quote(name)})" for name in WINDOW_SERVER_SERVICES)
    return tagged([f"(deny mach-lookup {prefixes} {names})"], KIND)


__all__ = ["KIND", "WINDOW_SERVER_PLIST", "WINDOW_SERVER_PREFIXES", "WINDOW_SERVER_SERVICES", "screen_lines"]
