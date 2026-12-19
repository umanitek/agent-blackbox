"""Device refusals of the macOS agent sandbox (entry): what an agent may not do to the machine's devices.

- :mod:`.hid`: synthetic and captured keyboard and mouse input (DOM-007 N1.16, N5.4).
- :mod:`.mounts`: the opt-in "may not mount disk images or network shares" switch (N27, M-S-83).
- :mod:`.screen`: the opt-in "may not use the screen" switch (the window server refused).

Usage::

    from .devices import hid_lines
"""

from __future__ import annotations

from .hid import HID_SERVICES, HID_USER_CLIENT_PATTERN, hid_lines
from .mounts import mount_lines
from .screen import WINDOW_SERVER_PREFIXES, screen_lines

__all__ = ["HID_SERVICES", "HID_USER_CLIENT_PATTERN", "WINDOW_SERVER_PREFIXES", "hid_lines", "mount_lines", "screen_lines"]
