"""The Linux policy text for one :class:`~...places.Places` policy: the line-oriented file
``blackbox-sandbox run --policy`` reads STRICTLY (``helper/src/platform/linux/sandbox/policy.rs``
— its module doc is the format). Line 2 carries the digest the launcher exports, as on macOS.

How each place is enforced (see the package doc): a protected item or key → ``hide-*`` (a mode-0000
mask, EACCES); Blackbox's own places, the shell startup files, every hook config and the startup
places → ``ro`` / ``startup-ro`` (EROFS); the folders above an item → ``pin`` (EBUSY). A place that
does not exist when the agent starts is skipped there (a mount needs something to cover), which is
why the startup FOLDERS get an empty placeholder (:mod:`.placeholders`).

Unlike Seatbelt, no line here can lift another: the launcher keeps the STRONGEST action per path
(hide over read-only over pin), so the never-list holds whatever the permissions above it say. It is
still rendered last, after its mark, so the file reads like the macOS profile.

Usage::

    text = render(places, "sha256:…", allowances)
"""

from __future__ import annotations

import fnmatch
import os

from ......kernel import protected_defaults
from ...permissions import Allowances
from ...places import Places
from ..codex_start import own_sandbox_lines
from . import agent_placeholders, closing, placeholders, sysfs_identity

#: The launcher, installed root-owned beside the system protection helper (no agent can replace it).
SANDBOX = "/usr/local/libexec/blackbox/blackbox-sandbox"
PROFILE_SUFFIX = ".policy"
HEADER = "# blackbox-sandbox policy 1"
NEVER_MARK = "# never-list — rendered last: the launcher keeps the strongest rule per place, so nothing above lifts it"

#: The container engines' sockets on Linux (Docker, rootless Docker, Docker Desktop, Podman,
#: colima, Lima): a container runs OUTSIDE the sandbox and can mount any folder (KI-622).
#: ``{runtime}`` is ``$XDG_RUNTIME_DIR``. Docker's TCP ports are refused by the helper's
#: per-agent rules (``docker refuse``).
DOCKER_SOCKETS = ("/run/docker.sock", "/var/run/docker.sock", "{runtime}/docker.sock", "{home}/.docker/desktop/docker.sock",
                  "{home}/.docker/run/docker.sock", "/run/podman/podman.sock", "{runtime}/podman/podman.sock")
DOCKER_SOCKET_GLOBS = ("{home}/.colima/*/docker.sock", "{home}/.lima/*/sock/docker.sock")
#: The OTHER container and VM managers' control sockets (BB-LINUX-052): LXD (deb + snap), Incus,
#: containerd / CRI-O and libvirt (system and the user session). Each is the same escape as Docker —
#: a container or VM the daemon starts runs OUTSIDE the sandbox and can mount any folder (KI-622) —
#: and each is reachable whenever the person is in that daemon's group (lxd/incus/libvirt). These
#: live in SYSTEM paths, so the runtime-dir drift guard never sees them: the list must name them.
#: Hidden under the same refused ``docker`` permission as the rest; a TCP endpoint is refused by the
#: helper's per-agent rules.
CONTAINER_SOCKETS = ("/var/lib/lxd/unix.socket", "/var/snap/lxd/common/lxd/unix.socket", "/run/incus/unix.socket",
                     "/var/lib/incus/unix.socket", "/run/containerd/containerd.sock", "/run/crio/crio.sock",
                     "/run/libvirt/libvirt-sock", "/var/run/libvirt/libvirt-sock", "{runtime}/libvirt/libvirt-sock")
#: The display servers' sockets: the clipboard, typing into other windows and screenshots all go
#: through them (X11 is a full escape: any client reads and drives every window).
DISPLAY_SOCKET_GLOBS = ("/tmp/.X11-unix/*", "{runtime}/wayland-*")   # no-tmp: ok — X11 fixes its sockets in /tmp
#: The camera and the microphone: the devices and the sound servers.
DEVICE_GLOBS = ("/dev/video*", "/dev/media*")
DEVICE_PLACES = ("/dev/snd", "{runtime}/pipewire-0", "{runtime}/pulse/native")
#: The kernel's input devices, refused to EVERY agent (LOOP-003 N13): keystrokes read or typed without
#: the display. /dev/uinput makes a virtual keyboard that types into the person's session (udev rules
#: of Steam and input remappers give the logged-in user access); /dev/input/event* reads every key
#: pressed (the ``input`` group); /dev/hidraw* talks to a keyboard, a security key or a card reader
#: directly. No agent needs them. What it costs: a FIDO2 security key is reached only through
#: hidraw, so inside the sandbox `ssh` with an `-sk` key and no agent, `ssh-keygen -Y sign` with one,
#: and `fido2-token` do not work; signing through an agent that holds the key (gpg-agent, ssh-agent,
#: gcr) still does, because the agent runs outside.
INPUT_DEVICES = ("/dev/uinput", "/dev/uhid", "/dev/input", "/dev/hidraw*")   # uhid: a virtual HID keyboard, as uinput (audit #10)
#: Raw USB and the GPU's render nodes (the inventory L-S-85, L-S-86): ``/dev/bus/usb`` talks to any
#: USB device directly through libusb — a FIDO key, a phone, a hardware wallet — and is hidden as a
#: FOLDER, so a device plugged in after the agent started is hidden too; ``/dev/dri/renderD*`` runs
#: GPU work and can read memory other programs left on the GPU. What it costs: GPU compute inside the
#: sandbox (Vulkan, OpenCL, ROCm; NVIDIA's CUDA uses /dev/nvidia* and stays available), a browser's GPU
#: acceleration inside the sandbox, adb and libusb flashers.
#:
#: DOM-006 DN-2103 adds the rest of the class: ``/dev/usb`` (USB HID through hiddev, USB printers;
#: a FOLDER, so a later device is hidden too); the USB serial adapters ``/dev/ttyACM*`` and
#: ``/dev/ttyUSB*`` (a modem's AT commands send texts and place calls, a board or a phone is
#: flashed through them; the ``dialout`` group); ``/dev/dri/card*`` and ``/dev/fb*`` (the display
#: GPU and the framebuffer: what is on screen); ``/dev/rfkill`` (any logged-in person may switch
#: Wi-Fi and Bluetooth off through it — an agent cutting the machine's network). What it costs
#: inside the sandbox: serial consoles and flashers (screen, minicom, esptool, arduino-cli),
#: hardware-accelerated graphics in an app started there (it falls back to software rendering),
#: and rfkill. The raw device folders are hidden whole, so a device plugged in later there is too.
RAW_DEVICE_FOLDERS = ("/dev/bus/usb", "/dev/usb")
#: The vhost back ends and tun (audit #10): refused with Docker (``docker`` covers containers: rootless
#: Podman and its network helpers need /dev/net/tun). /dev/fuse stays: a FUSE mount lives only in the
#: agent's own mount namespace (AppImages and fuse-overlayfs need it).
VM_DEVICES = ("/dev/vhost-net", "/dev/vhost-vsock", "/dev/net/tun")
#: ``/dev/kvm`` is hidden from every agent whatever it is allowed (DOM-006 N1.9.2, red test a10b8be518):
#: a virtual machine is kernel attack surface and a second machine the file rules do not see into, and
#: no container engine an agent uses through its permission needs it inside the sandbox (the Docker
#: daemon runs outside). What it costs: running a VM (qemu, firecracker) inside the sandbox.
RAW_DEVICE_FILES = ("/dev/dri/renderD*", "/dev/dri/card*", "/dev/fb*", "/dev/ttyACM*", "/dev/ttyUSB*", "/dev/rfkill", "/dev/kvm")
#: The D-Bus buses: the session bus starts jobs OUTSIDE the sandbox (``systemd-run --user``,
#: ``gio launch``, the desktop portal) and holds the keyring (F4: hidden in phase 1, so the
#: keychain is blocked in effect); the system bus asks polkit, whose dialog the person may accept.
BUS_SOCKETS = ("{runtime}/bus", "/run/dbus/system_bus_socket", "/var/run/dbus/system_bus_socket")
#: The person's own systemd (the user manager) and the other session services that start or change
#: things OUTSIDE the sandbox, hidden whole. ``{runtime}/systemd`` holds the manager's control
#: sockets — ``private`` (what ``systemctl --user`` and ``systemd-run --user`` fall back to when the
#: bus is hidden), ``notify`` and, on newer systemd, its varlink endpoints. Linux round L2 (kernel
#: 7.0): through ``private`` a sandboxed agent ran ``systemd-run --user`` OUTSIDE and read a
#: protected file, made a timer and restarted Blackbox's dashboard (private security
#: finding (2026-11-24, Critical)). Also: the accessibility bus (a D-Bus bus that
#: reads and drives every window), snapd's session agent (starts snap user services) and
#: PackageKit's debconf socket. No agent's work needs any of them.
USER_MANAGER_FOLDERS = ("{runtime}/systemd", "{runtime}/at-spi")
#: Blackbox's own folder in the runtime folder: the launcher's marks for starts without their
#: network rules (``probe.UNBOUND_FOLDER``), written BEFORE the sandbox is entered. Read-only
#: inside: an agent that could delete a mark turned the status page's warning off.
OWN_RUNTIME_FOLDER = "{runtime}/blackbox"
SESSION_SERVICE_SOCKETS = ("{runtime}/snapd-session-agent.socket", "{runtime}/pk-debconf-socket")
#: Privileged system services an agent would reach by their OWN socket, not the bus (LOOP-003 N14):
#: pcscd hands any local process the person's smartcard or security key (a PIV key, an OpenPGP card).
#: Signing through gpg-agent still works (its socket is kept; its scdaemon runs outside). snapd
#: (root) installs snaps for a caller holding the person's `snap login` token
#: (:data:`SNAP_LOGIN_FILES`); a snap app can not run inside anyway (snap-confine is setuid).
PRIVILEGED_SERVICE_SOCKETS = ("/run/pcscd/pcscd.comm", "/var/run/pcscd/pcscd.comm", "/run/snapd.socket", "/run/snapd-snap.socket",
                              # gnome-keyring outside D-Bus (F4): its control socket and its PKCS#11 slot
                              # serve the login keyring's items and the person's certificates and keys.
                              "{runtime}/keyring/control", "{runtime}/keyring/pkcs11",
                              # CUPS: print jobs and queue changes to the LAN's printers.
                              "/run/cups/cups.sock",
                              # systemd's varlink services: some check polkit themselves for an active session,
                              # no bus needed. A glob matches ONE path part, so each folder is named: the ones
                              # directly in /run/systemd (Credentials, Hostname, sysext…), machined's and homed's.
                              # Resolve (/run/systemd/resolve) stays: name lookups use it; the user database
                              # (/run/systemd/userdb) and the journal stay too.
                              "/run/systemd/io.systemd.*", "/run/systemd/machine/io.systemd.*", "/run/systemd/home/io.systemd.*")
#: The person's snap store login, which snapd honours for installs (N14, verifier).
SNAP_LOGIN_FILES = ("{home}/.snap/auth.json",)
#: The servers that run what they are sent IN THE PERSON'S SESSION, outside the sandbox: terminal
#: multiplexers (tmux ``new-window '<cmd>'``, GNU screen ``-X stuff``, zellij), editor servers (VS
#: Code's IPC and git-askpass sockets, ``emacsclient --eval``, Neovim's default ``--listen`` socket)
#: and terminals' remote control (kitty, WezTerm). Security Critical L-B1, proven live in round 7: a
#: sandboxed agent drove the person's tmux server. Each is its server's own default place, by glob
#: where the name carries a uid, user, pid or id. The launcher ALSO gives the agent a private /tmp
#: (``helper/src/platform/linux/sandbox/system.rs`` ``private_tmp``), which hides a /tmp server the
#: person starts after the agent; a name here hides what exists when the agent starts, whatever the
#: launcher's version.
#: A glob is matched by the launcher one path part at a time (``plan::matches``).
SESSION_SERVER_PLACES = ("/tmp/tmux-*", "/run/screen/S-*", "/tmp/screens/S-*", "/tmp/zellij-*",   # no-tmp: ok — servers' own places
                         "/tmp/vscode-ipc-*.sock", "/tmp/vscode-git-*.sock", "{runtime}/vscode-ipc-*.sock",   # no-tmp: ok — servers' own places
                         "{runtime}/vscode-git-*.sock", "/tmp/emacs*", "{runtime}/emacs", "{runtime}/nvim.*",   # no-tmp: ok — servers' own places
                         "/tmp/nvim*", "/tmp/kitty*", "{runtime}/wezterm", "{runtime}/tmux-*", "{runtime}/zellij")   # no-tmp: ok — each server's own default place
#: The cgroup tree, read-only: every cgroup of the person's own systemd is theirs to write, so an
#: agent could move itself out of its scope (``echo $$ > …/app.slice/x.scope/cgroup.procs``, proven
#: on kernel 7.0 in fix wave L-W1) — out of reach of the helper's per-agent network rules, which
#: match the scope. Reading it (Node's memory limit, ``systemd-cgls``) still works.
CGROUP_TREE = "/sys/fs/cgroup"
#: The runtime folder's sockets that stay reachable ON PURPOSE, with why. The drift test fails on
#: any socket a real machine has that is neither hidden by the never-list, nor behind a permission
#: (Docker, the display, the camera and microphone), nor named here.
REACHABLE_ON_PURPOSE = {
    "{runtime}/gnupg": "gpg-agent: signs the agent's git commits and serves ssh keys for git pushes; the key files "
                       "themselves stay hidden, and ssh back into this machine is refused by the helper's rules",
    "{runtime}/keyring/ssh": "gnome-keyring's ssh agent: the same class as gpg-agent's, kept for git pushes over ssh; "
                             "the keyring itself (control, pkcs11) is hidden",
    "{runtime}/gcr/ssh": "gcr's ssh agent (Ubuntu 24.04 GNOME's default SSH_AUTH_SOCK): kept for git pushes over ssh, "
                         "like gpg-agent's; ssh back into this machine is refused by the helper's rules",
}


def runtime_dir() -> str:
    """``$XDG_RUNTIME_DIR``, or systemd's usual ``/run/user/<uid>``."""
    return os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"   # windows-footgun: ok (Linux module)


def _escape(path: str) -> str:
    return path.replace("\\", "\\\\").replace("\n", "\\n")


def _line(directive: str, path: str) -> str:
    return f"{directive} {_escape(path)}"


def _wild(path: str) -> bool:
    return "*" in path or "?" in path


#: The local name-lookup services' sockets (systemd-resolved's varlink, nscd): hidden from an agent
#: whose internet is confined, beside the helper's refusal of port 53 (N3, verifier review).
RESOLVER_SOCKETS = ("/run/systemd/resolve/io.systemd.Resolve", "/run/systemd/resolve/io.systemd.Resolve.Monitor",
                    "/run/nscd/socket", "/var/run/nscd/socket")

def _places(directive: str, paths: tuple[str, ...] | list[str], home: str, runtime: str) -> list[str]:
    """One line per path (``{home}`` / ``{runtime}`` filled); a glob gets ``<directive>-glob``."""
    lines = []
    for template in paths:
        path = template.replace("{home}", home).replace("{runtime}", runtime)
        lines.append(_line(f"{directive}-glob" if _wild(path) else directive, path))
    return lines


#: The per-agent permission that lets an agent make its own namespaces (DEC-165; the catalogue's
#: entry, DN-0272). Until the person allows it for an agent, its launcher refuses them.
NESTED_PERMISSION = "nested-sandboxes"


def _launcher_knows_nested() -> bool:
    """An older launcher refuses a whole policy with a line it does not know: say `nested` only to one
    whose probe names it."""
    from . import probe   # late: probe reads this module's constants
    return probe.probe().get("nested_switch") is True


def permission_lines(allowances: Allowances, home: str = "", runtime: str = "") -> list[str]:
    """What the person's permissions refuse for one scope (each one not allowed) and the folder rules."""
    home = home or os.path.realpath(os.path.expanduser("~"))
    runtime = runtime or runtime_dir()
    refused = allowances.refused
    lines = []
    if "local-ports" in refused:
        lines.append("local-ports block")
        lines += [f"allow-port {port}" for port in sorted(set(allowances.ports))]
        if allowances.dashboard_port:
            lines.append(f"dashboard-port {allowances.dashboard_port}")
    # N3: the internet only through the agent's own egress proxy, or none (the helper's agent guard
    # enforces both). Allowances carry them only where `internet` is controllable on this system.
    if allowances.egress_port:
        lines.append(f"egress-port {allowances.egress_port}")
    elif allowances.internet_closed:
        lines.append("internet closed")
    if allowances.egress_port or allowances.internet_closed:
        # Names are looked up through these sockets as well as port 53 (nss-resolve, nscd): a
        # confined agent's lookups are its proxy's, as on macOS, where mDNSResponder is refused.
        lines += _places("hide-socket", RESOLVER_SOCKETS, home, runtime)
    if "docker" in refused:
        lines.append("docker refuse")
        lines += _places("hide-socket", DOCKER_SOCKETS + CONTAINER_SOCKETS + DOCKER_SOCKET_GLOBS + VM_DEVICES, home, runtime)
    if "clipboard" in refused:   # on Linux the clipboard IS the display server
        lines.append("display refuse")
        lines += _places("hide-socket", DISPLAY_SOCKET_GLOBS, home, runtime)
    else:
        lines.append("display allow")
    if _launcher_knows_nested():
        # New user, network, … namespaces the agent makes itself (Claude Code's bubblewrap,
        # Chromium's sandbox, rootless Podman): refused unless allowed for this agent (DEC-165).
        lines.append("nested allow" if NESTED_PERMISSION in allowances.lifted else "nested refuse")
    if "camera-mic" in refused:
        lines.append("devices refuse")
        lines += _places("hide-socket", DEVICE_GLOBS + DEVICE_PLACES, home, runtime)
    lines += _places("ro", list(allowances.tool_folders) + list(allowances.tool_globs), home, runtime)
    lines += [_line("hide-dir", path) for path in allowances.hidden]
    lines += [_line("ro", path) for path in allowances.read_only]
    return lines


def profiles_lines() -> list[str]:
    """Hermes' ``profiles/`` read-only, so no NEW profile can be made inside the sandbox, and each
    existing profile pinned writable under it (Hermes keeps its state there) — BB-LINUX-077: the
    plugin-folder glob expands when the agent starts, so a profile made AFTER held a writable
    ``plugins`` folder whose code Hermes ran outside. Only for a launcher whose probe reads
    ``pin-writable`` (an older one refuses the line)."""
    from . import placeholders
    from .probe import probe   # lazy: probe reads this module's SANDBOX
    if probe().get("pin_writable") is not True:
        return []
    return [_line("ro", placeholders.profiles_folder()), *(_line("pin-writable", path) for path in placeholders.existing_profiles())]


def browser_store_globs() -> tuple[str, ...]:
    """Every browser's saved sign-ins and cookies on Linux, as the launcher's globs (``{home}`` filled
    later), from the ONE kernel list ``protected_defaults.BROWSER_CREDENTIAL_STORES`` (LES-137; DOM-006
    N8). WHY each pattern twice: the launcher's ``*`` matches one path part, where the hooks' spans
    folders, so ``<profile>/*/Cookies`` is also rendered one level deeper for Chromium's
    ``<profile>/Network/Cookies`` (Chrome 96+). macOS's (``~/Library``) are left out."""
    globs = []
    for store in protected_defaults.BROWSER_CREDENTIAL_STORES:
        if store.startswith("~/Library/") or not store.startswith("~/"):
            continue
        pattern = "{home}" + store[1:]
        globs.append(pattern)
        root, star, name = pattern.rpartition("/*/")
        if star:
            globs.append(f"{root}/*/*/{name}")
    return tuple(dict.fromkeys(globs))


def _never(places: Places, home: str, runtime: str) -> list[str]:
    """The never-list: protected items and keys hidden, the canary hidden, Blackbox's own places,
    the startup files and places read-only, the folders above an item pinned, the buses, the user
    manager, the session services and the session servers (:data:`SESSION_SERVER_PLACES`) hidden,
    the cgroup tree read-only."""
    lines = [_line("hide-dir", path) for path in places.denied_folders]
    lines += [_line("hide-file", path) for path in places.denied_files if path != places.canary]
    lines += [_line("hide-glob", glob) for glob in places.denied_globs]
    if places.canary:
        lines.append(_line("canary", places.canary))
    lines += [_line("ro", path) for path in places.no_write]
    lines += [_line("ro-glob", glob) for glob in places.no_write_globs]
    lines += [_line("ro-file", path) for path in places.no_write_files]
    lines += [_line("startup-ro", path) for path in places.startup_folders + places.startup_files]
    lines += [_line("startup-ro-glob", glob) for glob in places.startup_globs]
    lines += [_line("pin", path) for path in places.no_rename]
    lines.append("bus refuse")
    lines += _places("hide-socket", BUS_SOCKETS + SESSION_SERVICE_SOCKETS + PRIVILEGED_SERVICE_SOCKETS + INPUT_DEVICES, home, runtime)
    lines += _places("hide-file", SNAP_LOGIN_FILES, home, runtime)
    # Every browser's sign-ins and cookies (DOM-006 N8): the hooks refuse them, and now the sandbox too.
    lines += [line.replace("hide-file-glob ", "hide-glob ", 1) for line in _places("hide-file", browser_store_globs(), home, runtime)]
    # Every browser's profile places closed to writes, reads open (the pairing trusts a browser's own
    # profile): the ONE kernel list, BROWSER_PROFILE_PLACES (LES-137). A root a folder, a list a file.
    for place in protected_defaults.BROWSER_PROFILE_PLACES:
        if place.startswith("~/") and not place.startswith("~/Library/"):
            lines.append(_line("ro-file" if place.endswith(".ini") else "ro", home + place[1:]))
    lines += _places("hide-dir", RAW_DEVICE_FOLDERS, home, runtime) + _places("hide-socket", RAW_DEVICE_FILES, home, runtime)
    lines += [_line(directive, path) for directive, path in sysfs_identity.hidden()]   # the machine's identity (DN-2102)
    lines += _places("hide-dir", USER_MANAGER_FOLDERS, home, runtime)
    lines += [line.replace("hide-dir-glob ", "hide-glob ", 1) for line in _places("hide-dir", SESSION_SERVER_PLACES, home, runtime)]
    lines += _places("ro", (OWN_RUNTIME_FOLDER,), home, runtime)
    lines.append(_line("ro", CGROUP_TREE))
    return lines


def hides_socket(text: str, socket: str) -> bool:
    """True when policy *text* (one a launcher applied) hides *socket*: a ``hide-socket`` line names
    it, or a ``hide-socket-glob`` line matches it. WHY (KI-685): the dashboard judges a sandboxed
    agent's "cannot connect to Docker" OUTSIDE the sandbox, where the socket is the live one; the
    policy the run started with is what says the sandbox hid it."""
    written = _escape(socket)   # compared as the policy writes it
    for line in text.splitlines():
        directive, _, path = line.partition(" ")
        if (directive == "hide-socket" and path == written) or (directive == "hide-socket-glob" and fnmatch.fnmatchcase(written, path)):
            return True
    return False


def render(places: Places, digest_line: str = "", allowances: Allowances = Allowances(), home: str = "",
           runtime: str = "") -> str:
    """The policy for *places* with the permissions *allowances* lets through: the permission lines,
    then the never-list after its mark. *home* / *runtime* default to this person's."""
    home, runtime = home or os.path.realpath(os.path.expanduser("~")), runtime or runtime_dir()
    places = closing.shell_startup_open(places, allowances.lifted, home)   # DEC-261: open when let through
    lines = [HEADER, f"# Blackbox agent sandbox — generated, do not edit. {digest_line}".rstrip()]
    lines += permission_lines(allowances, home, runtime) + own_sandbox_lines(allowances, "#") + [NEVER_MARK]
    whole = closing.read_only_folders(home)
    lines += closing.apart(_never(places, home, runtime), whole, places.startup_folders)
    lines += [_line(directive, path) for directive, path in (*closing.whole(home), *closing.local_databases())]
    from .probe import probe   # lazy: probe reads this module's SANDBOX
    if probe().get("placeholders") is True:   # an older launcher refuses a line it does not know
        lines += placeholder_lines(places, home)
    lines += profiles_lines()
    if probe().get("must_close") is True:
        lines += [_line(directive, path) for directive, path in closing.must_close(places, home)]
        lines += [_line("accept-open", path) for path in allowances.open_places]
    return "\n".join(dict.fromkeys(lines)) + "\n"


def placeholder_lines(places: Places, home: str) -> list[str]:
    """``placeholder-dir <path>`` and ``placeholder <mode> <hex contents> <path>`` for every
    placeholder: the launcher makes each missing one at EVERY start, before its mounts
    (BB-LINUX-PENDING-7649fb, HIGH: one the person deleted after install was creatable by the next
    agent, and ran at their next login)."""
    folders, files = placeholders.every(places, home)
    lines = [_line("placeholder-dir", folder) for folder in folders]
    known = agent_placeholders.forms(home)   # once for every file: reading it per file took half of a render (BB-324)
    for path in files:
        text, mode = placeholders.form(path, home, known)
        contents = text.encode("utf-8")
        # The launcher refuses the WHOLE policy past its bound: a form that long is left to the sync.
        if len(contents) <= MAX_PLACEHOLDER_BYTES:
            lines.append(f"placeholder {mode:o} {contents.hex()} {_escape(path)}")
    return lines


#: The launcher's bound on one placeholder's contents (``policy.rs`` ``MAX_PLACEHOLDER_BYTES``).
MAX_PLACEHOLDER_BYTES = 4096


__all__ = [
    "BUS_SOCKETS",
    "CGROUP_TREE",
    "CONTAINER_SOCKETS",
    "DEVICE_GLOBS",
    "DEVICE_PLACES",
    "DISPLAY_SOCKET_GLOBS",
    "DOCKER_SOCKETS",
    "DOCKER_SOCKET_GLOBS",
    "HEADER",
    "INPUT_DEVICES",
    "NESTED_PERMISSION",
    "NEVER_MARK",
    "PRIVILEGED_SERVICE_SOCKETS",
    "PROFILE_SUFFIX",
    "RAW_DEVICE_FILES",
    "RAW_DEVICE_FOLDERS",
    "REACHABLE_ON_PURPOSE",
    "SANDBOX",
    "SESSION_SERVER_PLACES",
    "SESSION_SERVICE_SOCKETS",
    "SNAP_LOGIN_FILES",
    "USER_MANAGER_FOLDERS",
    "VM_DEVICES",
    "browser_store_globs",
    "hides_socket",
    "permission_lines",
    "render",
    "runtime_dir",
]
