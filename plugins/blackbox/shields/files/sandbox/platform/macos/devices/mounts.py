"""The opt-in per-agent switch "may not mount disk images or network shares" (DOM-007 N27, M-S-83; LOOP-007
cycle 11).

The agent attack: from inside the sandbox an agent can mount a disk image it made (``hdiutil attach``) or a
network share (``mount_smbfs``, ``mount_nfs``): a crafted filesystem image puts the kernel's filesystem code
in its reach, a share can carry the person's stored sign-in to a server the agent names, and a mounted
volume outlives the agent.

Two routes, both refused while the switch is on (measured on macOS 27.2.1, 2026-12-14, 3 runs):
- a mount the sandboxed process makes itself (``hdiutil attach -mountpoint``, ``mount_*``): Seatbelt's
  ``file-mount``;
- a mount made FOR it by the system's daemons, outside the sandbox (the review of 05bc294909:
  ``hdiutil attach -nobrowse`` mounted in /Volumes and ``-nomount`` attached with ``file-mount`` alone):
  their services, :data:`MOUNT_SERVICES` (the disk-image daemons, DiskArbitration, FSKit's user-space
  filesystems, NetAuth for shares). Then ``hdiutil attach``, ``-nobrowse``, ``-nomount`` and ``diskutil image
  attach`` attach nothing.

What it breaks: disk images can not be attached, mounted or MADE (``hdiutil create`` needs the disk-image
daemons too), and ``diskutil`` can not list disks; tools that build or lay out a disk image (``create-dmg``)
fail. So it is OPT-IN (the founder's rule: a protection that blocks normal work is opt-in), switched on per
agent with the ``mounts`` permission set to block. A share's own mount (``mount_smbfs``) is proven on a VM
with a real share (no share answers here).

Usage::

    mount_lines()   # rendered while the agent's "mounts" permission is blocked
"""

from __future__ import annotations

from ..sbpl import quote, tagged

KIND = "mounts"
#: The services that mount or attach for a caller, outside its sandbox: family prefixes (end in ``.``) or names.
MOUNT_SERVICES = ("com.apple.diskimages", "com.apple.DiskArbitration.", "com.apple.diskarbitrationd", "com.apple.netauth.",
                  "com.apple.filesystems.")


def mount_lines() -> list[str]:
    """Every mount refused, the process's own and the daemons' for it, tagged ``blackbox:mounts``."""
    names = " ".join(f"(global-name-prefix {quote(name)})" if name.endswith(".") or name == "com.apple.diskimages"
                     else f"(global-name {quote(name)})" for name in MOUNT_SERVICES)
    return tagged(["(deny file-mount)", f"(deny mach-lookup {names})"], KIND)


__all__ = ["KIND", "MOUNT_SERVICES", "mount_lines"]
