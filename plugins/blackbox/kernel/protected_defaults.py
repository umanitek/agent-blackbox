"""The protected paths Blackbox starts with: high-signal credential stores and Blackbox's own files.

Applied only when the config's ``protected_paths`` key is absent (or malformed); an explicit list,
an empty one included, wins (:mod:`.config`). Split from :mod:`.config` to keep it under the size
alarm; :mod:`.config` re-exports :data:`DEFAULT_PROTECTED_PATHS`.

Usage::

    default_protected_paths()   # the generic list + Blackbox's own folders in THIS install's homes
"""

from __future__ import annotations

import fnmatch
import os
import sys
from pathlib import Path

from . import constants

#: The person's developer tokens (DOM-006 N8.9 / DOM-007 N8.10, 27ef1d799f): git's stored passwords, the
#: package registries' upload tokens (PyPI, crates.io, RubyGems), HashiCorp Vault's and Terraform Cloud's token,
#: and the GitHub CLI's token file. With one an agent pushes code, publishes a package or reads a vault as the
#: person. The hooks refuse an agent's read of every one (:data:`DEFAULT_PROTECTED_PATHS`); every sandbox closes
#: them (:func:`sandbox_closed_secrets`). What keeps working: ``git`` through a credential HELPER (macOS's
#: osxkeychain, libsecret, the cache), ``gh`` with its keyring, ``cargo build`` from crates.io. What breaks INSIDE
#: the sandbox, on purpose: ``credential.helper=store`` pushes, ``twine upload``, ``cargo publish`` and private
#: registry fetches, ``gem push``, ``vault`` and Terraform Cloud — the person runs those, or moves the token to a
#: keychain. ``gh``'s ``hosts.yml`` is closed only while it holds a plain-text token: with the keyring it holds
#: none, and ``gh`` reads it to know it is signed in (:data:`GH_HOSTS`).
DEV_CREDENTIALS: tuple[str, ...] = (".git-credentials", ".pypirc", ".cargo/credentials.toml", ".cargo/credentials", ".gem/credentials",
                                    ".vault-token", ".terraform.d/credentials.tfrc.json", ".config/gh/hosts.yml")
GH_HOSTS = ".config/gh/hosts.yml"
#: The person's shell and REPL histories (DOM-006/007 N8.10, N7; fdc18253bc): people type tokens and passwords
#: into shells and REPLs and the history keeps them. macOS Terminal also keeps each window's history in
#: ``~/.zsh_sessions`` / ``~/.bash_sessions``. An agent's own shell is not interactive, so closing these costs it
#: nothing. The hooks refuse an agent's read (:data:`DEFAULT_PROTECTED_PATHS`); every sandbox closes them
#: (:func:`sandbox_closed_secrets`). ``~/``-relative, ``*`` for a folder's files.
#: The review of d7848bb70a: zsh's ZDOTDIR and the XDG history places, and the history tools' stores (atuin keeps
#: its database and key in its folder, mcfly its database). Built into the protected-path rule too, so a person's
#: own saved list (which replaces the defaults) can not drop them (``detection.paths.protected``).
SHELL_HISTORY: tuple[str, ...] = (".bash_history", ".zsh_history", ".sh_history", ".local/share/fish/fish_history", ".python_history",
                                  ".node_repl_history", ".psql_history", ".mysql_history", ".sqlite_history", ".irb_history",
                                  ".rediscli_history", ".zsh_sessions/*", ".bash_sessions/*", ".config/zsh/.zsh_history",
                                  ".local/state/zsh/history", ".local/share/zsh/history", ".local/state/bash/history",
                                  ".local/share/bash/history", ".local/share/atuin/*", ".local/share/mcfly/*",
                                  "Library/Application Support/McFly/*")
#: The kind of sandbox refusal, and the per-agent sandbox permission, that opens :data:`DEV_CREDENTIALS` (the
#: review of 0b8192e6fd): blocked by default; allowing it opens the files to that agent's sandbox profile only.
DEV_TOKENS = "dev-tokens"


def is_dev_credential(path: str, home: str = "") -> bool:
    """Whether absolute *path* is one of :data:`DEV_CREDENTIALS` in *home* (default: this user's), by its real path."""
    base = Path(home or Path.home())
    real = os.path.realpath(path)
    return any(real in (str(base / name), os.path.realpath(base / name)) for name in DEV_CREDENTIALS)


#: Sensible out-of-the-box protected paths — high-signal credential stores an agent rarely has a
#: legitimate reason to read. Applied only when the config key is absent; an explicit (even empty) list wins.
DEFAULT_PROTECTED_PATHS: tuple[str, ...] = (
    "~/.ssh/*",          # SSH private keys
    ".env",              # environment files (any directory)
    ".env.*",            # env variants (.env.local, .env.production, ...)
    "*.pem",             # PEM-encoded keys / certificates
    "*.key",             # private key files
    "*.p12",             # PKCS#12 / PFX keystores
    "~/.aws/credentials",  # cloud credential store
    *(f"~/{name}" for name in DEV_CREDENTIALS),   # the person's developer tokens: an agent's own read refused
    *(f"~/{name}" for name in SHELL_HISTORY),     # the person's shell and REPL histories (N7)
)


#: The home-anchored secrets EVERY agent sandbox closes to reads and writes, whatever File Shield's
#: list says (owner decision D-3, 2026-12-03; FIX-0621): the standard SSH private key names and the AWS
#: credentials file. WHY these and not the whole default list: inside the sandbox ``ssh`` / ``git``
#: still authenticate through the person's ssh-agent (its socket, not the key file), and a project's
#: own ``.env`` and test keys stay readable to its dev server and tests — the hooks still refuse an
#: agent's own read of those. This closes a read the hooks can not see: a path computed while the
#: command runs (``cat "$(…)"``, a decoded name), which only the kernel sees resolved (EF-045).
SANDBOX_CLOSED_SECRETS: tuple[str, ...] = ("~/.ssh/identity", "~/.aws/credentials", "~/.ssh/*.pem", "~/.ssh/*.key", "~/.ssh/*_rsa",
                                          "~/.ssh/*_ed25519", "~/.ssh/*_ecdsa", "~/.ssh/*_dsa", "~/.ssh/*_ed25519_sk", "~/.ssh/*_ecdsa_sk")
#: Tool sign-ins in the home folder (DEC-212): under strict home (the sandbox permission ``home-files``
#: blocked) an agent reads them only once the person allows ``tool-sign-ins`` for it, asked the first time
#: one is refused. ONE list (LES-137): the macOS profile leaves them closed and the hooks name such a
#: refusal ``tool-sign-in`` from it (``agent_hooks/protect/sandbox_errors.py``). ``~/``-anchored.
HOME_SIGN_INS: tuple[str, ...] = ("~/.config/gh", "~/.docker", "~/.npmrc", "~/.netrc")
#: The files in ``~/.ssh`` ssh needs to READ that hold no private key (everything else there is closed).
SSH_OPEN_NAMES: tuple[str, ...] = ("config", "known_hosts*", "*.pub", "authorized_keys*", "environment", "rc")


#: The keychain's search list and default and login keychains, and its ``defaults`` domain (DOM-007 N8.2):
#: an agent that changes them makes the person's apps save every NEW password in a keychain it chose.
#: Closed to WRITES by every route (reads stay open: tools read the search list), by BOTH layers from
#: these two names (LES-137): the sandbox refuses writes to the file, the hook judgement refuses a
#: write to the file by any tool and ``defaults write`` / ``import`` / ``delete`` / ``rename`` of the
#: domain (``detection/paths/keychain.py``).
KEYCHAIN_SETTINGS_FILE = "~/Library/Preferences/com.apple.security.plist"
#: The person's keychains: an agent's delete, move, copy, link or write of anything here is refused by the hooks
#: (``detection.paths.keychain``). The sandbox can not refuse it without breaking every password save (the Security
#: framework saves by renaming a sibling ONTO the keychain, measured by the macOS engineer); the hooks see the command.
KEYCHAINS_FOLDER = "~/Library/Keychains"
KEYCHAIN_SETTINGS_DOMAIN = "com.apple.security"


#: macOS's private app stores EVERY agent sandbox closes to reads and writes, whatever File Shield's
#: list says: the privacy databases (TCC: the person's and the system's) and the stores Full Disk
#: Access opens — Mail, Messages, Safari and its cookies, Contacts, Calendars, Notes, Reminders,
#: Voice Memos, call history and FaceTime, Home, Find My, the Internet Accounts and iMessage identity
#: databases, usage history (Knowledge, Biome, Suggestions), Maps and the iPhone and iPad backups
#: (every Photos library is closed by name, :data:`MACOS_PRIVATE_STORE_NAMES`). WHY: an agent
#: started from a terminal that holds Full Disk Access inherits it, and a coding agent has no work
#: in any of these (private security finding (2026-12-12), review
#: BB-PENDING-2a6848). Seatbelt refuses them whatever the terminal's grants, a store not made yet
#: included. ``~/``-anchored or absolute.
#:
#: Left out on purpose, and why:
#:
#: * the keychain files (``~/Library/Keychains``): the Security framework reads them in the agent's
#:   own process, so closing them would break every keychain sign-in (the keychain is its own
#:   permission row);
#: * iCloud Drive (``~/Library/Mobile Documents``), ``~/Desktop``, ``~/Documents`` and ``~/Downloads``: the person's
#:   own files, where agents are asked to work — File Shield's list closes what the person names;
#: * the Spotlight index (``~/Library/Metadata``) and screen capture: rows of their own on the
#:   coverage map, not stores to close by path;
#: * ``~/Library/Preferences`` and ``~/Library/Application Support`` as a whole: the agents' own
#:   tools keep their settings there (the login-window and login-items preferences are closed as
#:   startup places);
#: * Music, TV and Podcasts libraries: media the person chose to keep, not messages or records
#:   about them.
#:
#: The ONE list (LES-137): the sandbox renders it; the hook layer may read it.
MACOS_PRIVATE_STORES: tuple[str, ...] = (
    "~/Library/Application Support/com.apple.TCC", "/Library/Application Support/com.apple.TCC",
    # macOS 27 moved the person's TCC.db here (measured on 27.2.1: the folder above no longer exists).
    "/private/var/containers/Data/ProtectedSystem",
    "~/Library/Mail", "~/Library/Containers/com.apple.mail",
    "~/Library/Messages", "~/Library/Containers/com.apple.MobileSMS", "~/Library/IdentityServices",
    "~/Library/Safari", "~/Library/Containers/com.apple.Safari", "~/Library/Cookies",
    "~/Library/Application Support/AddressBook",
    "~/Library/Calendars", "~/Library/Group Containers/group.com.apple.calendar",
    "~/Library/Group Containers/group.com.apple.notes", "~/Library/Containers/com.apple.Notes",
    "~/Library/Group Containers/group.com.apple.reminders",
    "~/Library/Group Containers/group.com.apple.VoiceMemos.shared",
    "~/Library/Application Support/CallHistoryDB", "~/Library/Application Support/FaceTime",
    "~/Library/HomeKit", "~/Library/Accounts",
    "~/Library/Caches/com.apple.findmy.fmipcore", "~/Library/Containers/com.apple.findmy",
    "~/Library/Application Support/Knowledge", "~/Library/Biome", "~/Library/Suggestions",
    "~/Library/Containers/com.apple.Maps",
    "~/Library/Application Support/MobileSync/Backup",
    # BB-121 follow-up: the rest of macOS 27's private app data, each under its on-disk name (measured on 27.2.1;
    # the case is the folder's own): Journal, Wallet passes, Contacts' and Mail's other containers, Photos' app and
    # library daemon, Screen Time, Siri, Home, Freeform and Stickies.
    "~/Library/Containers/com.apple.journal", "~/Library/Group Containers/group.com.apple.Journal",
    "~/Library/Passes",
    "~/Library/Containers/com.apple.AddressBook", "~/Library/Group Containers/group.com.apple.contacts",
    "~/Library/Group Containers/group.com.apple.mail",
    "~/Library/Containers/com.apple.Photos", "~/Library/Group Containers/group.com.apple.photolibraryd.private",
    "~/Library/Group Containers/group.com.apple.ScreenTime",
    "~/Library/Assistant", "~/Library/Group Containers/group.com.apple.assistant.shared",
    "~/Library/Containers/com.apple.Home", "~/Library/Group Containers/com.apple.Home.group",
    "~/Library/Containers/com.apple.freeform", "~/Library/Containers/com.apple.Stickies",
)
#: Store folder NAMES closed wherever they are, everything inside included: every Photos library, on
#: any disk and under any name (``~/Pictures/Photos Library.photoslibrary`` is only the default).
MACOS_PRIVATE_STORE_NAMES: tuple[str, ...] = ("*.photoslibrary",)


#: Every browser's saved sign-ins and cookies, on macOS and Linux: a session cookie is the account, and
#: Firefox's ``cookies.sqlite`` (and Chromium's without a keyring) is plain text. WHY built in, for every
#: agent (review of the browser-pairing fix, MEDIUM): only Safari's were closed, and an agent read every
#: site's session with ``sqlite3``, ``cp`` or ``strings``. The ONE list (LES-137): the hooks refuse a read
#: of any of them (``detection.paths.protected``); the macOS profile closes them from this same list
#: (``platform/macos/credentials/browser_stores.py``, BB-075); Linux's is to read it too (handed to its owner).
#: Chromium-family profiles keep them in ``<profile>/Cookies`` (``Network/Cookies`` since Chrome 96),
#: ``Login Data`` and ``Web Data`` (saved cards and addresses); Firefox in ``<profile>/cookies.sqlite``,
#: ``logins.json`` and ``key4.db`` (the key that opens them). The ``*`` spans a profile's own folders.
_CHROMIUM_ROOTS = ("~/Library/Application Support/Google/Chrome", "~/Library/Application Support/Google/Chrome Beta",
                   "~/Library/Application Support/Google/Chrome Canary", "~/Library/Application Support/Chromium",
                   "~/Library/Application Support/BraveSoftware/Brave-Browser", "~/Library/Application Support/Microsoft Edge",
                   "~/Library/Application Support/Arc/User Data", "~/Library/Application Support/Vivaldi",
                   "~/Library/Application Support/com.operasoftware.Opera",
                   "~/.config/google-chrome", "~/.config/google-chrome-beta", "~/.config/google-chrome-unstable", "~/.config/chromium",
                   "~/.config/BraveSoftware/Brave-Browser",
                   "~/.config/microsoft-edge", "~/.config/vivaldi", "~/.config/opera", "~/snap/chromium/common/chromium",
                   "~/.var/app/com.google.Chrome/config/google-chrome", "~/.var/app/org.chromium.Chromium/config/chromium",
                   "~/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
                   "~/.var/app/com.microsoft.Edge/config/microsoft-edge", "~/.var/app/com.vivaldi.Vivaldi/config/vivaldi")
#: Opera on Linux keeps its one profile in the root itself (no profile folder): stores sit right there,
#: and in its ``Network`` folder (review of the Linux sandbox's closing).
_ROOT_PROFILES = ("~/.config/opera", "~/.var/app/com.opera.Opera/config/opera")
_CHROMIUM_STORES = ("Cookies", "Cookies-journal", "Login Data", "Login Data-journal", "Login Data For Account", "Web Data",
                    "Web Data-journal")
_FIREFOX_ROOTS = ("~/Library/Application Support/Firefox/Profiles", "~/.mozilla/firefox", "~/snap/firefox/common/.mozilla/firefox",
                  "~/.var/app/org.mozilla.firefox/.mozilla/firefox")
_FIREFOX_STORES = ("cookies.sqlite", "cookies.sqlite-wal", "logins.json", "logins-backup.json", "key4.db", "key3.db", "signons.sqlite")
#: Every browser's own profile folders (the dashboard's pairing refuses a browser run on a profile elsewhere).
BROWSER_PROFILE_ROOTS: tuple[str, ...] = (*_CHROMIUM_ROOTS, *_FIREFOX_ROOTS)
#: Firefox's profile lists (``-P <name>`` resolves through them): macOS keeps them beside ``Profiles``.
FIREFOX_PROFILE_INIS: tuple[str, ...] = ("~/Library/Application Support/Firefox/profiles.ini",
                                         *(f"{root}/profiles.ini" for root in _FIREFOX_ROOTS if not root.endswith("/Profiles")))
#: What an agent may not WRITE so the pairing can trust a browser's own profile (review of 4910c1aa14): every
#: profile root (a folder made inside one, ``Local State``, ``Preferences``, ``Extensions``) and Firefox's lists.
#: The ONE list (LES-137): the hooks refuse an agent's write (``detection.paths.guard_places``); the agent
#: sandboxes are to close it to writes from this same list (handed to their owners).
BROWSER_PROFILE_PLACES: tuple[str, ...] = (*BROWSER_PROFILE_ROOTS, *FIREFOX_PROFILE_INIS,
                                           "~/Library/Application Support/Firefox/installs.ini")
BROWSER_CREDENTIAL_STORES: tuple[str, ...] = (
    *(f"{root}/*{store}" if root.endswith("Opera") else f"{root}/*/{store}" for root in _CHROMIUM_ROOTS for store in _CHROMIUM_STORES),
    *(f"{root}/{folder}{store}" for root in _ROOT_PROFILES for folder in ("", "Network/") for store in _CHROMIUM_STORES),
    *(f"{root}/*/{store}" for root in _FIREFOX_ROOTS for store in _FIREFOX_STORES),
    # Safari's by name: a pattern ending in ``/*`` would read every home-wide search as reaching it.
    "~/Library/Cookies/Cookies.binarycookies", "~/Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies",
)


def sandbox_closed_stores(system: str = "") -> tuple[str, ...]:
    """:data:`MACOS_PRIVATE_STORES` on macOS (*system* defaults to this machine's ``sys.platform``),
    ``()`` elsewhere."""
    return MACOS_PRIVATE_STORES if (system or sys.platform) == "darwin" else ()


def sandbox_closed_store_names(system: str = "") -> tuple[str, ...]:
    """:data:`MACOS_PRIVATE_STORE_NAMES` on macOS (*system* as in :func:`sandbox_closed_stores`), ``()`` elsewhere."""
    return MACOS_PRIVATE_STORE_NAMES if (system or sys.platform) == "darwin" else ()


def sandbox_closed_secrets(home: str = "") -> tuple[str, ...]:
    """:data:`SANDBOX_CLOSED_SECRETS` plus every file already in ``~/.ssh`` that is not one of
    :data:`SSH_OPEN_NAMES` — a key under any name (``~/.ssh/github``, ``work.pem``) is closed too; the
    globs cover a key made later under a usual name (pentest 2026-12-03: only ``id_*`` was closed)."""
    folder = Path(home or Path.home()) / ".ssh"
    try:
        found = sorted(entry.name for entry in folder.iterdir() if entry.is_file()
                       and not any(fnmatch.fnmatch(entry.name, pattern) for pattern in SSH_OPEN_NAMES))
    except OSError:
        found = []
    return (*SANDBOX_CLOSED_SECRETS, *(f"~/.ssh/{name}" for name in found[:200]), *_dev_credentials(Path(home or Path.home())),
            *(f"~/{name}" for name in SHELL_HISTORY))


def _dev_credentials(home: Path) -> tuple[str, ...]:
    """:data:`DEV_CREDENTIALS` to close in the sandbox: all of them, but ``gh``'s ``hosts.yml`` only while it
    holds a plain-text token (``oauth_token:``) — with the keyring ``gh`` needs to read it (see the note above)."""
    try:
        holds_token = "oauth_token" in (home / GH_HOSTS).read_text(encoding="utf-8-sig", errors="replace")[:65536]
    except OSError:
        holds_token = False
    return tuple(f"~/{name}" for name in DEV_CREDENTIALS if name != GH_HOSTS or holds_token)


def _from_home(path: Path) -> str:
    """*path* written from the home folder (``~/…``) when it is inside it, absolute otherwise."""
    home = Path.home()
    return "~/" + str(path.relative_to(home)) if path.is_relative_to(home) else str(path)


def default_protected_paths() -> tuple[str, ...]:
    """:data:`DEFAULT_PROTECTED_PATHS` plus Blackbox's own state (overrides, allowlist, consent,
    ledgers — review round 4) and the plugin code, in the folders THIS install uses. WHY not
    ``~/.hermes/…`` written out (FIX-0572): an engine whose home is elsewhere (``~/Library/
    Application Support/…``) showed and protected folders that did not exist, while reads of its
    real state were not refused."""
    return (*DEFAULT_PROTECTED_PATHS, *private_store_paths(), _from_home(constants.blackbox_home()) + "/*",
            _from_home(constants.hermes_home() / "plugins" / "blackbox") + "/*")


def private_store_paths(system: str = "") -> tuple[str, ...]:
    """The macOS private stores (:data:`MACOS_PRIVATE_STORES`, every Photos library by name) as
    protected paths, so the HOOKS read the same list the sandbox closes (LES-137). WHY (LOOP-002
    cycle 7, scorecard M-A3): an agent the sandbox launcher did not start (one hosted in an editor
    app, or with the sandbox off) read ``chat.db`` or dumped ``TCC.db`` with no finding at all; a
    terminal with Full Disk Access hands that access to it, so macOS's TCC does not stop it."""
    stores = tuple(f"{store}/*" for store in sandbox_closed_stores(system))
    # Each store named by name both as itself and as what it holds (BB-121): ``*/<name>/*`` alone matched a file inside
    # a Photos library but not the bundle a ``cp -R`` / ``tar`` / ``rsync`` names, which copies the whole library.
    return stores + tuple(pattern for name in sandbox_closed_store_names(system) for pattern in (f"*/{name}", f"*/{name}/*"))


#: Below Blackbox's home, as path parts: the agent records folder, which holds every agent's timeline and, when the
#: person kept it, their prompts' text (``actions/``, one file per instance), the instance list and the kernel refusals
#: given to each (only the dashboard writes or reads them, ``agent_hooks.instances.store``). ONE place every layer and
#: every OS closes to agents, reads included (the 1.10 security sweep, finding 10; LES-137): the hooks and every
#: sandbox profile read it as ``constants.blackbox_home().joinpath(*AGENT_TIMELINES)``.
AGENT_TIMELINES = ("agent-hooks", "instances")

#: Below Blackbox's home, as path parts: the event log (``kernel.event_log``), every agent's events with the instance each
#: is about and the summaries the owner-only approval reasons are written in. The API hands an agent only its own
#: instance's events; read from disk it would see every agent's (the 1.10 security sweep, finding E1).
AGENT_EVENTS = ("events",)

#: Below Blackbox's home, as path parts: the findings log (every finding with its evidence) and the activity log (every
#: recorded tool call and session), Hermes' own (``audit.log_store``). Every writer and reader takes its path from here.
AGENT_FINDINGS = ("findings.jsonl",)
AGENT_AUDIT = ("audit.jsonl",)
#: Below Blackbox's home: the files agents touched and every package they installed (``audit.findings``' visibility logs).
AGENT_FILE_ACCESS = ("file_access.jsonl",)
AGENT_DEPENDENCIES = ("dependencies.jsonl",)
#: Below Blackbox's home: the rows of those logs kept while another process held the logs' lock (``audit.log_store``).
PENDING_RECORDS = (".pending-records",)
#: Below Blackbox's home: the local rule map, every rule this machine judges by (``ruleset.disk_cache`` writes it). WHY
#: closed: read whole it gives an agent the map the engine's rate-limited lookup only answers one value at a time
#: (decided after the 1.10 review). The engine reads it in its own process; a sandboxed agent's hook fallback, run only
#: while the dashboard does not answer, judges without its graph rules (docs/sdk/security.md).
AGENT_RULESET = ("ruleset.json",)
#: Below Blackbox's home: the notifications feed and its cursor (``notify.feed``), the last notices about every agent
#: (titles, bodies, the agent and its project). Its one writer and its readers are the dashboard process and what
#: it hands notices to (1.10 re-check R1).
AGENT_NOTICES = ("notifications",)

#: The agent-record places closed to agents, reads included: ONE definition the hooks and every OS's sandbox profile
#: read, each as ``constants.blackbox_home().joinpath(*parts)``, listed whether or not it exists yet (LES-137). Each is
#: one fixed path, a folder or a file (the 1.10 security sweep: findings 10 and E1, then every log of what agents did).
CLOSED_RECORDS = (AGENT_TIMELINES, AGENT_EVENTS, AGENT_FINDINGS, AGENT_AUDIT, AGENT_FILE_ACCESS, AGENT_DEPENDENCIES,
                  PENDING_RECORDS, AGENT_RULESET, AGENT_NOTICES)

#: With them, as patterns (a ``*`` within one name): each other agent's own pair of logs beside Hermes' own,
#: ``findings.<agent>.jsonl`` and ``audit.<agent>.jsonl`` (written by the agents' hooks and by an agent's own bridge).
CLOSED_RECORD_PATTERNS = (("findings.*.jsonl",), ("audit.*.jsonl",))


__all__ = [
    "AGENT_AUDIT",
    "AGENT_DEPENDENCIES",
    "AGENT_EVENTS",
    "AGENT_FILE_ACCESS",
    "AGENT_FINDINGS",
    "AGENT_NOTICES",
    "AGENT_RULESET",
    "AGENT_TIMELINES",
    "BROWSER_CREDENTIAL_STORES",
    "BROWSER_PROFILE_PLACES",
    "BROWSER_PROFILE_ROOTS",
    "CLOSED_RECORDS",
    "CLOSED_RECORD_PATTERNS",
    "DEFAULT_PROTECTED_PATHS",
    "DEV_CREDENTIALS",
    "DEV_TOKENS",
    "FIREFOX_PROFILE_INIS",
    "GH_HOSTS",
    "HOME_SIGN_INS",
    "KEYCHAINS_FOLDER",
    "KEYCHAIN_SETTINGS_DOMAIN",
    "KEYCHAIN_SETTINGS_FILE",
    "MACOS_PRIVATE_STORES",
    "MACOS_PRIVATE_STORE_NAMES",
    "PENDING_RECORDS",
    "SANDBOX_CLOSED_SECRETS",
    "SHELL_HISTORY",
    "SSH_OPEN_NAMES",
    "default_protected_paths",
    "is_dev_credential",
    "private_store_paths",
    "sandbox_closed_secrets",
    "sandbox_closed_store_names",
    "sandbox_closed_stores",
]
