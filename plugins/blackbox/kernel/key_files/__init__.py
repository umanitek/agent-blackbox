"""The names of the key files Blackbox keeps in its home: ONE list, read by every module that writes one and by
every layer that keeps them from agents (LES-137).

A key file is one whose contents are the harm when an agent reads them: the dashboard's change token (the v1 owner
key is derived from it), the read-only view's key and its opaque-id secret, the paired browsers' cookie hashes, this
node's reporter key, and on a curator node the curator, root and reputation-index keys in ``curate/``. Each writer
names its file from here, and the hooks' self-protection (``detection.paths.guard_secrets``) refuses a read of each
by its path and in the code an interpreter runs, so a name is never spelled twice in the engine.

Usage::

    constants.blackbox_home() / key_files.DASHBOARD_CHANGE      # where the change token lives
    for relative in key_files.IN_HOME: ...                      # every key file, relative to Blackbox's home
"""

from __future__ import annotations

#: The dashboard's change token, the read-only view's key, its opaque-id secret and the paired browsers' hashes.
DASHBOARD_CHANGE = "dashboard-change.key"
DASHBOARD_VIEWER = "dashboard-viewer.key"
DASHBOARD_BROWSERS = "dashboard-browsers.key"
VIEWER_OPAQUE = "viewer-opaque.key"
#: This node's reporter signing key.
REPORTER = "reporter_key.pem"
#: The curator node's folder in Blackbox's home, and the keys it keeps there: the curator key, the sandbox's root
#: keys, the key console's encrypted root and the key that opens the reputation ledger's index (the name the
#: ledger's default ``reputation.json`` gives it).
CURATE_FOLDER = "curate"
CURATOR = "curator_key.pem"
ROOT = "root_key.pem"
COMMUNITY_ROOT = "community_root_key.pem"
ROOT_ENCRYPTED = "root_a.enc.pem"
REPUTATION_INDEX = "reputation_index.key"

#: Every key file above, as a path relative to Blackbox's home (``/``-separated).
IN_HOME: tuple[str, ...] = (
    DASHBOARD_CHANGE, DASHBOARD_VIEWER, DASHBOARD_BROWSERS, VIEWER_OPAQUE, REPORTER,
    *(f"{CURATE_FOLDER}/{name}" for name in (CURATOR, ROOT, COMMUNITY_ROOT, ROOT_ENCRYPTED, REPUTATION_INDEX)),
)

__all__ = ["COMMUNITY_ROOT", "CURATE_FOLDER", "CURATOR", "DASHBOARD_BROWSERS", "DASHBOARD_CHANGE", "DASHBOARD_VIEWER",
           "IN_HOME", "REPORTER", "REPUTATION_INDEX", "ROOT", "ROOT_ENCRYPTED", "VIEWER_OPAQUE"]
