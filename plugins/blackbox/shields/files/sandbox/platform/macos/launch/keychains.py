"""The launcher refreshes which keychains the person has, at each start (BB-079, the live round M8: a save
into an existing non-login keychain was refused 3/3, because the list of keychains kept was read only when
the profile was rendered, ``credentials/keychain_creation.py``).

At start, outside the sandbox, the launcher rewrites the profile's ``blackbox:keychain-creation`` rule from
the keychains in the folder the profile names (:data:`~..credentials.keychain_creation.FOLDER_MARK`) now:
each one's own name and its ``.sb-`` companion stay creatable (saving renames onto them), every other
name is refused. Still ONE deny with ``require-not``, no allow (LES-262). A name holding a quote, a
backslash or a line break is left out (its rule could not be written safely: it stays unsaveable).
Without the marker, or when the folder can not be listed, the rendered rule stands.

Usage::

    keychains_script()   # the launcher's shell, after the profile text ``$t`` (with its nonce ``$n``) is made
"""

from __future__ import annotations

from ..credentials.keychain_creation import FOLDER_MARK, KIND, LOGIN, SAVE_SUFFIX
from ..sbpl import REFUSAL_TAG


def keychains_script() -> str:
    """POSIX shell: rebuild the keychain-creation rule in ``$t`` from the keychains present now."""
    tag = f"{REFUSAL_TAG}{KIND}"
    return f"""bb_kf=$(printf '%s\\n' "$t" | /usr/bin/sed -n 's/^{FOLDER_MARK}//p' | /usr/bin/head -n 1)
if [ -n "$bb_kf" ] && [ -d "$bb_kf" ]; then
  bb_kr=""
  for bb_k in "$bb_kf"/*.keychain-db "$bb_kf"/*.keychain {" ".join(f'"$bb_kf/{name}"' for name in LOGIN)}; do
    case "$bb_k" in *'*'*) [ -e "$bb_k" ] || continue;; esac
    case "$bb_k" in *'"'*|*\\\\*|*'
'*) continue;; esac
    bb_e=$(printf '%s' "$bb_k" | /usr/bin/sed 's/[]\\\\.*^$+?(){{}}|[]/\\\\&/g')
    bb_kr="$bb_kr (require-not (literal \\"$bb_k\\")) (require-not (regex #\\"^$bb_e{SAVE_SUFFIX}\\$\\"))"
  done
  bb_rule="(deny file-write-create (require-all (subpath \\"$bb_kf\\")$bb_kr) (with message \\"{tag}:$n\\"))"
  t=$(printf '%s\\n' "$t" | BB_RULE="$bb_rule" /usr/bin/awk 'index($0, "\\"{tag}") && index($0, "(deny file-write-create") == 1 {{ print ENVIRON["BB_RULE"]; next }} {{ print }}')
fi
"""


__all__ = ["keychains_script"]
