"""The machine's SSH host public keys (``/etc/ssh/ssh_host_*_key.pub``), for the incident
report's ``ssh`` section: an organisation's investigator pins them (``StrictHostKeyChecking
yes``) instead of trusting the first key the machine shows.

Only the ``.pub`` files are opened — never a private host key — each without following a link
and capped in size. A file that is there but can not be read or is not a public key makes the
answer incomplete with its name (could-not-tell is never "none"); no host keys at all (no SSH
server) is a complete, empty answer.

Usage::

    keys, reason = read()     # (tuple[HostKey, ...], "" | why some could not be read)
"""

from __future__ import annotations

import glob
import os

from ....kernel.bounded_files import read_small_text
from .. import ssh_access
from .model import HostKey

#: Where OpenSSH keeps the host keys (tests point it at a temp folder).
HOST_KEY_DIR = "/etc/ssh"
#: The public half only: ``ssh_host_<type>_key.pub``.
PUBLIC_PATTERN = "ssh_host_*_key.pub"
#: At most this many keys (a server has one per type: ed25519, ecdsa, rsa).
MAX_HOST_KEYS = 8
#: A public key file is one line; an RSA 16384 key is under 3 KB.
MAX_KEY_FILE = 16 * 1024


def read() -> tuple[tuple[HostKey, ...], str]:
    """The host public keys in :data:`HOST_KEY_DIR` and, when some could not be read, why."""
    paths = sorted(glob.glob(os.path.join(HOST_KEY_DIR, PUBLIC_PATTERN)))
    keys: list[HostKey] = []
    unread: list[str] = []
    for path in paths[:MAX_HOST_KEYS]:
        text = read_small_text(path, MAX_KEY_FILE, nofollow=True)
        parsed = ssh_access.parse_public_key(text.strip()) if text else None
        if parsed is None:
            unread.append(os.path.basename(path))
            continue
        keys.append(HostKey(key_type=parsed[0], fingerprint=ssh_access.fingerprint_of_blob(parsed[1]),
                            public_key=ssh_access.key_without_comment(text)))
    reasons = []
    if unread:
        reasons.append(f"host keys that could not be read as public keys: {', '.join(unread)}")
    if len(paths) > MAX_HOST_KEYS:
        reasons.append(f"more than {MAX_HOST_KEYS} host keys: only the first are listed")
    return tuple(keys), "; ".join(reasons)
