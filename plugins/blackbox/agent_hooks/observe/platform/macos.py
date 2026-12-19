"""macOS: the process list and one process's environment (read-only).

``ps`` prints an environment as words, so a value with a space cannot be told from two values;
:func:`process_variable` asks the kernel instead (``sysctl kern.procargs2``: the same data, with
each ``NAME=value`` kept whole). Both read only what macOS lets this user read: this user's own
processes, and not the programs Apple ships (``/bin/sleep``, ``/bin/sh`` answer with no
environment). Measured on macOS 27.2.1, 2026-11-22: a coding agent (a Developer ID program, or
``node`` running one) answers with its full environment; a process of ANOTHER user answers
nothing without root — such an agent's config home is learned from its first hook event instead.
"""

from __future__ import annotations

import ctypes
import errno
import functools
import ctypes.util
import os
import struct
import subprocess

TIMEOUT_SECONDS = 4.0
MAX_OUTPUT_CHARS = 4 * 1024 * 1024


def _run(argv: list[str]) -> str:
    try:
        done = subprocess.run(argv, capture_output=True, encoding="utf-8", errors="replace", timeout=TIMEOUT_SECONDS, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout[:MAX_OUTPUT_CHARS] if done.returncode == 0 else ""


def process_table() -> str:
    """Every process as ``pid ppid <lstart: 5 words> command…``, one per line."""
    return _run(["/bin/ps", "-axo", "pid=,ppid=,lstart=,command="])


def process_users() -> str:
    """Every process as ``pid ruid euid``, one per line: the user that started it and the user it
    acts as. A program ``sudo`` started has BOTH 0; a setuid system tool (``ps``, ``sudo`` while it
    still asks for the password) has only the second."""
    return _run(["/bin/ps", "-axo", "pid=,ruid=,uid="])


def process_environment(pid: int) -> str:
    """*pid*'s command line followed by its environment (``NAME=value`` words) — only for this
    user's own processes, and empty for the programs macOS keeps closed."""
    return _run(["/bin/ps", "eww", "-o", "command=", "-p", str(int(pid))])


_CTL_KERN, _KERN_PROCARGS2 = 1, 49
_KERN_PROC, _KERN_PROC_PID = 14, 1
MAX_PROCARGS_BYTES = 1024 * 1024
#: ``struct kinfo_proc`` (sys/sysctl.h) on 64-bit macOS: its size, where the start time
#: (``kp_proc.p_starttime``, a timeval), the short program name (``kp_proc.p_comm``, 17 bytes)
#: and the parent (``kp_eproc.e_ppid``) are. Checked against ``ps`` on macOS 27.2 (2026-11-22).
_KINFO_SIZE, _START_AT, _COMM_AT, _COMM_SIZE, _PPID_AT = 648, 0, 243, 17, 560


def _procargs(pid: int) -> bytes:
    """The kernel's record of *pid*'s arguments and environment (b"" when it may not be read)."""
    try:
        libc = _libc()
        mib = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, int(pid))
        size = ctypes.c_size_t(0)
        if libc.sysctl(mib, 3, None, ctypes.byref(size), None, 0) != 0 or not 0 < size.value <= MAX_PROCARGS_BYTES:
            return b""
        buffer = ctypes.create_string_buffer(size.value)
        if libc.sysctl(mib, 3, buffer, ctypes.byref(size), None, 0) != 0:
            return b""
        return buffer.raw[:size.value]
    except (OSError, ValueError, AttributeError, TypeError):
        return b""


@functools.cache
def _libc() -> ctypes.CDLL:
    """The C library, loaded once. WHY cached (BB-PENDING-24d0ec, the hook latency release blocker):
    ``find_library`` searches the disk each time and ran about five times per hook event while its
    ancestry was read: ~6 ms of a call, and 40 hooks in flight queued on it past their 0.6 s budget."""
    return ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)


def _kinfo(libc: ctypes.CDLL, pid: int) -> tuple[int, float, str] | None:
    """(parent pid, start time, short program name) of *pid* from the kernel; None when gone."""
    mib = (ctypes.c_int * 4)(_CTL_KERN, _KERN_PROC, _KERN_PROC_PID, int(pid))
    size = ctypes.c_size_t(_KINFO_SIZE)
    buffer = ctypes.create_string_buffer(_KINFO_SIZE)
    if libc.sysctl(mib, 4, buffer, ctypes.byref(size), None, 0) != 0 or size.value != _KINFO_SIZE:
        return None   # no such process (the kernel answers an empty record)
    seconds = struct.unpack_from("q", buffer.raw, _START_AT)[0]
    parent = struct.unpack_from("i", buffer.raw, _PPID_AT)[0]
    name = buffer.raw[_COMM_AT:_COMM_AT + _COMM_SIZE].split(b"\0")[0].decode("utf-8", "replace")
    return parent, float(seconds), name


def process_argv(pid: int) -> list[str]:
    """*pid*'s arguments as the kernel keeps them, each word WHOLE ([] when unreadable). WHY
    (KI-576): ``ps`` joins argv with spaces, so ``--settings '{"disableAllHooks": true}'`` reads
    back as two words without their quotes and the JSON could not be parsed."""
    raw = _procargs(pid)
    if len(raw) < 8:
        return []
    argc = struct.unpack("i", raw[:4])[0]
    _program, _, rest = raw[4:].partition(b"\0")
    return [word.decode("utf-8", "replace") for word in rest.lstrip(b"\0").split(b"\0")[:max(0, argc)]]


def _command(pid: int) -> str:
    """*pid*'s argv joined by spaces — what ``ps -o command=`` prints — or "" when unreadable."""
    return " ".join(process_argv(pid))


def process_ancestry(pid: int, limit: int) -> list[tuple[int, int, float, str]] | None:
    """*pid* and up to *limit* of its ancestors as ``(pid, ppid, started, command)``, nearest
    first — straight from the kernel, a few microseconds a process (no ``ps``, no full list).
    WHY (KI-552): a hook's ancestry was found by re-reading EVERY process with ``ps`` while the
    hook waited — hundreds of milliseconds each on a busy Mac, one at a time behind a lock — so
    under load every hook waited for it. [] when *pid* is gone; None when the kernel cannot be asked."""
    try:
        libc = _libc()
        chain = []
        current = int(pid)
        while current > 1 and len(chain) <= limit:
            found = _kinfo(libc, current)
            if found is None:
                break
            parent, started, name = found
            chain.append((current, parent, started, _command(current) or name))
            current = parent
        return chain
    except (OSError, ValueError, AttributeError, TypeError, struct.error):
        return None


def process_variable(pid: int, name: str) -> str:
    """The value of the environment variable *name* in process *pid*, whole (spaces kept); ""
    when it is not set or the process may not be read."""
    raw = _procargs(pid)
    if len(raw) < 8:
        return ""
    argc = struct.unpack("i", raw[:4])[0]
    _program, _, rest = raw[4:].partition(b"\0")
    words = rest.lstrip(b"\0").split(b"\0")
    prefix = name.encode("utf-8") + b"="
    for word in words[max(0, argc):]:
        if word.startswith(prefix):
            return word[len(prefix):].decode("utf-8", "replace")
    return ""


#: ``proc_pidinfo``'s flavour for a process's working folder (``struct proc_vnodepathinfo``: the
#: current folder's ``vnode_info`` (152 bytes) then its path (MAXPATHLEN), then the root's).
_PROC_PIDVNODEPATHINFO = 9
_VNODE_INFO_SIZE = 152
_MAXPATHLEN = 1024
_VNODEPATHINFO_SIZE = 2 * (_VNODE_INFO_SIZE + _MAXPATHLEN)


def process_cwd(pid: int) -> str:
    """The folder process *pid* works in (``proc_pidinfo``, read-only; this user's processes
    only); "" when it is gone or may not be read."""
    try:
        buffer = ctypes.create_string_buffer(_VNODEPATHINFO_SIZE)
        size = _libc().proc_pidinfo(int(pid), _PROC_PIDVNODEPATHINFO, ctypes.c_uint64(0), buffer, _VNODEPATHINFO_SIZE)
    except (OSError, ValueError, AttributeError, TypeError):
        return ""
    if size != _VNODEPATHINFO_SIZE:
        return ""
    return buffer.raw[_VNODE_INFO_SIZE:_VNODE_INFO_SIZE + _MAXPATHLEN].split(b"\0")[0].decode("utf-8", "replace")


PROC_PIDPATHINFO_MAXSIZE = 4096


def process_path(pid: int) -> str:
    """The executable *pid* runs, from the kernel (``proc_pidpath``); "" when gone or not readable."""
    try:
        libc = _libc()
        libc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        buffer = ctypes.create_string_buffer(PROC_PIDPATHINFO_MAXSIZE)
        length = libc.proc_pidpath(int(pid), buffer, PROC_PIDPATHINFO_MAXSIZE)
    except (OSError, ValueError, AttributeError, TypeError):
        return ""
    return buffer.value.decode("utf-8", "replace") if length > 0 else ""


def process_sandboxed(pid: int) -> bool | None:
    """Whether the kernel runs *pid* in a sandbox — App Sandbox, Blackbox's agent sandbox or any
    ``sandbox-exec`` profile (``sandbox_check(pid, NULL, 0)``); None when it cannot be asked."""
    try:
        libc = _libc()
        libc.sandbox_check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        answer = libc.sandbox_check(int(pid), None, 0)
    except (OSError, ValueError, AttributeError, TypeError):
        return None
    return None if answer < 0 else answer > 0


def host_pid(_sandbox_id: str, pid: int) -> int:
    """No PID namespaces here: a hook's pid is the host's."""
    return pid


def journal_marks(_tag: str, _cursor_file: str) -> list[dict[str, str]] | None:
    """No system journal of that kind here: None (the caller's spool files are the record)."""
    return None


#: libproc's socket records (sys/proc_info.h), measured with the SDK on macOS 27.2.1 (offsetof, cycle 28;
#: test_blackbox_agent_hooks_macos_socket_owner.py compiles the same probe and compares):
#: ``struct socket_fdinfo`` is 792 bytes; within it the TCP socket's state and its local / foreign ports
#: (``insi_lport`` / ``insi_fport``: an int holding the port in network order).
_SOCKET_FDINFO_SIZE, _PROC_FDINFO_SIZE = 792, 8
_SOI_KIND_AT, _LPORT_AT, _FPORT_AT, _TCP_STATE_AT = 256, 268, 264, 344
_PROC_UID_ONLY, _PROC_PIDLISTFDS, _PROC_PIDFDSOCKETINFO = 4, 1, 3
_PROX_FDTYPE_SOCKET, _SOCKINFO_TCP, _TSI_S_LISTEN, _TSI_S_ESTABLISHED = 2, 2, 1, 4
MAX_PIDS, MAX_FDS = 8192, 4096


def _port(raw: bytes, at: int) -> int:
    return int.from_bytes(raw[at:at + 2], "big")   # the low 16 bits of the int, stored big-endian


class _Truncated(Exception):
    """A process's sockets can not all be told: more descriptors than one read lists, or the listing
    failed for a reason other than the process having gone (ESRCH)."""


def _tcp_sockets(libc: ctypes.CDLL, pid: int):
    """(state, local port, foreign port) of each TCP socket *pid* holds; nothing when it can not be read;
    raises :class:`_Truncated` when the list filled the whole buffer (a socket past it would be missed)."""
    fds = ctypes.create_string_buffer(_PROC_FDINFO_SIZE * MAX_FDS)
    ctypes.set_errno(0)
    size = libc.proc_pidinfo(ctypes.c_int(int(pid)), ctypes.c_int(_PROC_PIDLISTFDS), ctypes.c_uint64(0), fds, ctypes.c_int(len(fds)))
    if size >= len(fds):
        raise _Truncated(pid)
    if size <= 0 and ctypes.get_errno() not in (0, errno.ESRCH):
        raise _Truncated(pid)   # its sockets could not be read (not "it holds none"); a process gone since is fine
    for at in range(0, max(0, size) - _PROC_FDINFO_SIZE + 1, _PROC_FDINFO_SIZE):
        fd, kind = struct.unpack_from("<iI", fds.raw, at)
        if kind != _PROX_FDTYPE_SOCKET:
            continue
        info = ctypes.create_string_buffer(_SOCKET_FDINFO_SIZE)
        if libc.proc_pidfdinfo(int(pid), fd, _PROC_PIDFDSOCKETINFO, info, _SOCKET_FDINFO_SIZE) != _SOCKET_FDINFO_SIZE:
            continue
        raw = info.raw
        if struct.unpack_from("<i", raw, _SOI_KIND_AT)[0] == _SOCKINFO_TCP:
            yield struct.unpack_from("<i", raw, _TCP_STATE_AT)[0], _port(raw, _LPORT_AT), _port(raw, _FPORT_AT)


def _socket_owner(wanted) -> int | None:
    """The ONE process of this user holding a TCP socket *wanted* (state, local, foreign) accepts; None
    when none does, when more than one does (two listeners on the same port at different addresses,
    SO_REUSEPORT: which one answers can not be told — cycle 28 review), or when a process's sockets can
    not all be read. None means could not tell: the caller trusts nothing."""
    libc = _libc()
    pids = (ctypes.c_int * MAX_PIDS)()
    count = libc.proc_listpids(_PROC_UID_ONLY, os.getuid(), pids, ctypes.sizeof(pids)) // ctypes.sizeof(ctypes.c_int)   # windows-footgun: ok (macOS module)
    if count <= 0:
        raise OSError("proc_listpids answered nothing")
    if count >= MAX_PIDS:
        return None   # the list may be cut: the owner could be past it (could not tell, never a silent cut)
    owners = set()
    for pid in pids[:count]:
        try:
            if pid > 0 and any(wanted(*sock) for sock in _tcp_sockets(libc, pid)):
                owners.add(int(pid))
        except _Truncated:
            return None
    return owners.pop() if len(owners) == 1 else None


def listening_owner(port: int) -> int | None:
    """The process of THIS user listening on TCP *port* (libproc over this user's processes); None when
    none of this user's processes does, or it can not be told (DEC-176: the hook runner takes a verdict
    only from Blackbox's own dashboard, so None means trust nothing). Another user's listener is never
    seen: never trusted. WHY no lsof fallback: the observer is a pure reader that starts no program but
    the process list (test_blackbox_agent_instances), so a libproc failure is could-not-tell."""
    try:
        return _socket_owner(lambda state, local, _foreign: state == _TSI_S_LISTEN and local == int(port))
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def connection_owner(client_port: int, server_port: int) -> int | None:
    """The process of THIS user holding the client end of a TCP connection from local port
    *client_port* to *server_port* (the dashboard's), so the dashboard can NAME who asks (DEC-176);
    None when it is not one of this user's or can not be told."""
    try:
        return _socket_owner(lambda state, local, foreign: state == _TSI_S_ESTABLISHED and local == int(client_port)
                             and foreign == int(server_port))
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def holds_connection(_pid: int, _sender_port: int, _dashboard_port: int) -> bool | None:
    """Not answered on this system: None (could not tell), so the hook-sender check asks psutil (LES-160)."""
    return None


#: The browsers whose CODE SIGNATURE may pair with the dashboard: what the kernel checks of the running
#: code, which a program an agent builds can not have (review of the pairing fix: a binary NAMED firefox
#: paired). Safari and WebKit's network process by Apple's own anchor; the others by their maker's
#: Developer ID team (Brave's and Safari's read on a Mac 2026-12-13; Google's, Mozilla's, Microsoft's and
#: The Browser Company's are their published team identifiers — to be re-read on the bench).
BROWSER_SIGNERS: dict[str, str] = {
    "Safari": 'identifier "com.apple.Safari" and anchor apple',
    "WebKit": 'identifier "com.apple.WebKit.Networking" and anchor apple',
    "Google Chrome": 'anchor apple generic and certificate leaf[subject.OU] = "EQHXZ8M8AV"',
    "Firefox": 'anchor apple generic and certificate leaf[subject.OU] = "43AQ936H96"',
    "Brave": 'anchor apple generic and certificate leaf[subject.OU] = "KL8N8XSYF4"',
    "Microsoft Edge": 'anchor apple generic and certificate leaf[subject.OU] = "UBF8T346G9"',
    "Arc": 'anchor apple generic and certificate leaf[subject.OU] = "S6N382Y83G"',
}
_UTF8 = 0x08000100   # kCFStringEncodingUTF8


def _security() -> tuple[ctypes.CDLL, ctypes.CDLL]:
    security = ctypes.CDLL(ctypes.util.find_library("Security"))   # libraries, loaded: no program is started
    core = ctypes.CDLL(ctypes.util.find_library("CoreFoundation"))
    for name in ("CFStringCreateWithCString", "CFNumberCreate", "CFDictionaryCreate"):
        getattr(core, name).restype = ctypes.c_void_p
    core.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
    core.CFNumberCreate.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    core.CFDictionaryCreate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    core.CFRelease.argtypes = [ctypes.c_void_p]
    security.SecCodeCopyGuestWithAttributes.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    security.SecRequirementCreateWithString.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    security.SecCodeCheckValidity.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
    return security, core


def browser_signer(pid: int) -> str:
    """The name in :data:`BROWSER_SIGNERS` whose requirement *pid*'s RUNNING code satisfies (the kernel's
    dynamic validity, ``SecCodeCheckValidity``); "" for any other code, unsigned or not readable."""
    try:
        security, core = _security()
        number = ctypes.c_int32(int(pid))
        key = ctypes.c_void_p.in_dll(security, "kSecGuestAttributePid")
        keys, values = (ctypes.c_void_p * 1)(key.value), (ctypes.c_void_p * 1)(core.CFNumberCreate(None, 3, ctypes.byref(number)))
        attributes = core.CFDictionaryCreate(None, keys, values, 1, ctypes.addressof(ctypes.c_char.in_dll(core, "kCFTypeDictionaryKeyCallBacks")),
                                             ctypes.addressof(ctypes.c_char.in_dll(core, "kCFTypeDictionaryValueCallBacks")))
        code = ctypes.c_void_p()
        found = security.SecCodeCopyGuestWithAttributes(None, attributes, 0, ctypes.byref(code))
        core.CFRelease(values[0])
        core.CFRelease(attributes)
        if found != 0 or not code.value:
            return ""
        try:
            for name, text in BROWSER_SIGNERS.items():
                requirement, string = ctypes.c_void_p(), core.CFStringCreateWithCString(None, text.encode(), _UTF8)
                made = security.SecRequirementCreateWithString(string, 0, ctypes.byref(requirement))
                core.CFRelease(string)
                if made == 0 and requirement.value:
                    holds = security.SecCodeCheckValidity(code, 0, requirement) == 0
                    core.CFRelease(requirement)
                    if holds:
                        return name
            return ""
        finally:
            core.CFRelease(code)
    except (OSError, ValueError, AttributeError, TypeError):
        return ""


def responsible_pid(pid: int) -> int:
    """The process macOS holds responsible for *pid* (the app that launched it, or itself): WebKit's network
    process answers for the app whose web view it serves. *pid* itself when it can not be asked."""
    try:
        call = ctypes.CDLL(None).responsibility_get_pid_responsible_for_pid
        call.argtypes, call.restype = [ctypes.c_int], ctypes.c_int
        answer = call(int(pid))
        return answer if answer > 0 else int(pid)
    except (OSError, AttributeError, TypeError, ValueError):
        return int(pid)


def agent_scope(pid: int) -> str:
    """Not supported here (LES-160): the agent sandbox scope is Linux's cgroup; the pairing check reads the ancestry."""
    return "not-supported: no agent sandbox scope on macOS"
