"""What the public repository must never name: the private products, and the project's founder.

The ONE definition of the private-name rule (the project's Safety rule, LES-121). Two checks
read it:

- the private-name guard, ``tests/plugins/test_blackbox_no_private_products.py``, which reads
  every one of Blackbox's tracked files;
- the pre-push guard, ``devtools/message_labels.py``, which reads the commit messages and the
  added lines of each push before they reach a remote.

Blackbox's own files (:data:`OWN_PATHS`) speak only of generic "add-ons" and "companion apps".
They never name a private product, its package or link scheme, its download page, its private
documents or how it works inside, nor the founder (first name, surname or GitHub handle).
Files kept exactly as a third party publishes them (:data:`THIRD_PARTY`) are read for product
names only.

WHY the patterns are built from pieces: the repository is public, so this file must not carry
the very words it keeps out. Each forbidden form is assembled at import time.

Usage::

    mentions(text)                 # [(line number, form name)] for each line naming a form
    mentions(text, founder=False)  # the product forms only

Stdlib only, and nothing in the plugin imports it. The pre-push hook runs a copy of it from the
clone's hooks folder (see ``devtools/push_hook.py``).
"""
from __future__ import annotations

import re

#: Blackbox's own files (git pathspecs). Everything else in the repository is the Hermes host.
OWN_PATHS = (
    "plugins/blackbox",
    "tests/plugins/test_blackbox_*",
    "tests/plugins/fixtures/shields_api_payload.json",
    "tests/plugins/architecture_baseline.json",
    ".github/workflows/blackbox-*.yml",   # Blackbox's own CI workflow (LES-207: a scope names what it covers)
    "tests/test_blackbox_*",
    "tests/scripts/test_blackbox_*",
    "tests/scripts/install/test_blackbox_*",
    "tests/integration/test_blackbox_*",
    "scripts/blackbox-install.sh",
    "scripts/blackbox-install.ps1",
    "scripts/blackbox-readme-inventory.py",
    "integrations/openclaw",
    "README.md",
    "docs",
)
#: Files kept exactly as a third party publishes them: the names in them are their authors'.
THIRD_PARTY = frozenset({
    # Mozilla's Public Suffix List, vendored whole: each entry names who submitted it.
    "plugins/blackbox/kernel/public_suffix/public_suffix_list.dat",
})

# The pieces. Joined, they spell what the public files must not.
_BRAND = "black" + "box"
_PRODUCTS = ("desk" + "top", "enter" + "prise", "fle" + "et")
_APP = "Desk" + "top"

#: (name, pattern): each one form that names a private product or describes its insides.
FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    # the product names, their package names and their link scheme (brand + separator + product)
    ("product name", re.compile(_BRAND + r"[ _-]?(?:" + "|".join(_PRODUCTS) + ")", re.IGNORECASE)),
    # the private servers' names
    ("private server", re.compile(r"\b(?:" + _PRODUCTS[1] + "|" + _PRODUCTS[2] + r")[ _-]core\b", re.IGNORECASE)),
    # the app's add-on, named by the app
    ("named add-on", re.compile(_PRODUCTS[0] + r"[ -]add-?on", re.IGNORECASE)),
    # the app's download page
    ("download page", re.compile(r"command\.com/" + _PRODUCTS[0], re.IGNORECASE)),
    # a private document's path
    ("private document", re.compile(r"docs/security/" + "appro" + r"vals\.md", re.IGNORECASE)),
    # how the app's collector works inside
    ("collector internals", re.compile(r"250\s?ms[^\n]{0,40}collector|collector[^\n]{0,40}250\s?ms", re.IGNORECASE)),
    # the app by its short name: a capitalised word that is not one of the public apps of that
    # name, not a wallet's "<word> app" label (a quoted or "·"-joined label), not a folder path and
    # not the freedesktop.org desktop-file group ``<word> Entry]`` (the XDG standard's own name)
    ("short name", re.compile(r"(?<![\w~/.])(?<!Hermes )(?<!Docker )(?<!Remote )(?<!Jump )(?<!Windows )"
                              r"(?<!\")(?<!· )" + _APP + r"\b(?!/)(?! Entry\])")),
)

# The founder's names, in pieces like the product names above.
_FIRST, _SURNAME, _ZONE = "am" + "os", "tho" + "mas", "zo" + "ne"
_HANDLE = "famous" + _FIRST
#: (name, pattern): each one form of the founder's name. Whole words, any case: a sample user, an
#: e-mail or a home folder named after them is caught as well as a byline.
FOUNDER_NAMES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("founder's name", re.compile(r"\b(?:" + _FIRST + "|" + _SURNAME + r")\b", re.IGNORECASE)),
    ("founder's handle", re.compile(_HANDLE + r"|chill-?" + _ZONE + r"|trini ?" + _ZONE, re.IGNORECASE)),
)


def mentions(text: str, *, founder: bool = True) -> list[tuple[int, str]]:
    """(line number, form name) for each line of *text* naming a forbidden form.

    *founder* False reads the product forms only (for third-party files, and for commit
    messages, whose merge lines carry the fork's own address).
    """
    patterns = FORBIDDEN + FOUNDER_NAMES if founder else FORBIDDEN
    return [(number, name) for number, line in enumerate(text.splitlines(), 1)
            for name, pattern in patterns if pattern.search(line)]
