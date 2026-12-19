"""No synthetic or captured keyboard and mouse input from inside the agent sandbox (DOM-007 N1.16 and
N5.4; LOOP-007 cycle 2; the red test 4ff512cf3c).

The agent attack: input an agent synthesises lands in another app OUTSIDE the sandbox. The person's
Terminal runs the keystrokes unsandboxed. Input an agent reads from the HID system is a keylogger. The
profile refused the other routes into another app (Apple Events, osascript, TIOCSTI) but had no rule
for the input system itself, and by default the agent keeps its terminal's Accessibility grant
(terminal-permissions is allowed, DEC-200 as the founder changed it).

What is refused, in every profile (measured on macOS 27.2.1, real Seatbelt, 3 runs):
- ``hid-control``: the sandbox operation for posting HID events. The kernel's own sandbox_check says
  refused for a process inside;
- every HID user client, by pattern (:data:`HID_USER_CLIENT_PATTERN`): an event service's client opens
  outside (type 2 on a vendor-page service) and is refused inside with kIOReturnNotPermitted; reading
  a HID device (IOHIDLibUserClient, the Input Monitoring route) is refused the same way;
- the HID event system's Mach services (:data:`HID_SERVICES`), refused inside under every name.

Command-line work does not use any of them (git, python, ssh, cc, pbcopy and defaults run unchanged).
Posting through WindowServer (CGEventPost) is judged by WindowServer itself, not by these rules. Whether
it honours ``hid-control`` for a sandboxed poster is proven only on the VM
(``BLACKBOX_LIVE_PROBES=1``): posting an event, or asking whether it could, stays off the person's Mac.

Usage::

    hid_lines()   # rendered with the never-list
"""

from __future__ import annotations

from ..sbpl import tagged

KIND = "input"
#: Every IOKit user-client class of the HID family, by pattern (Seatbelt's
#: ``iokit-user-client-class-regex``, the filter Apple's own profiles use): reading a HID device
#: (IOHIDLibUserClient), its event services (IOHIDEventServiceUserClient), creating a virtual device
#: (IOHIDResourceDeviceUserClient) and the HID transport's own (AppleHIDTransport…UserClient), and any
#: later class with HID in its name. WHY a pattern: a named list missed the transport classes, and a
#: new class would pass. The drift test reads this Mac's IOUserClientClass values for the family.
HID_USER_CLIENT_PATTERN = "HID"
#: The HID event system's Mach services: events in and out of the HID stack, under each name a stock
#: macOS 27.2 plist gives it (read from the LaunchDaemons and LaunchAgents plists, LOOP-007 cycle 2).
HID_SERVICES = ("com.apple.iohideventsystem",          # WindowServer: the HID event system
                "com.apple.backboard.hid-services.xpc",  # WindowServer: the same system's XPC face
                "com.apple.hidpreferenceshelper",       # hidd: HID settings
                "com.apple.accessories.hid")            # accessoryd: HID accessories


def hid_lines() -> list[str]:
    """The refusals, tagged ``blackbox:input``."""
    services = " ".join(f'(global-name "{name}")' for name in HID_SERVICES)
    return tagged(["(deny hid-control)", f'(deny iokit-open (iokit-user-client-class-regex #"{HID_USER_CLIENT_PATTERN}"))',
                   f"(deny mach-lookup {services})"], KIND)


__all__ = ["HID_SERVICES", "HID_USER_CLIENT_PATTERN", "KIND", "hid_lines"]
