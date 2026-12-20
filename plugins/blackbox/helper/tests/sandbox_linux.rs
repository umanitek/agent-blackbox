//! The agent sandbox launcher (`blackbox-sandbox`) on a REAL Linux kernel: each test starts a
//! program inside it and checks what the kernel refused. Linux only; on a machine without
//! unprivileged user namespaces each test says so and passes — except where
//! `BLACKBOX_REQUIRE_NETNS=1` (the CI helper lane, which lifts Ubuntu's AppArmor restriction):
//! there they must run.
//!
//! The probes that need a system call no shell tool makes (TIOCSTI, keyctl, umount, a nested
//! namespace, a unix socket) run THIS test binary again inside the sandbox: [`child_probe`] does
//! the one call named in `BB_SANDBOX_CHILD` and prints `RESULT:<errno>` (0 = it worked). libtest
//! prints its own words first on the same line (`test child_probe ... RESULT:0`, recorded on a real
//! kernel: [`result_of`]'s test), so the result is read wherever it sits on a line (KI-668).
#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SANDBOX: &str = env!("CARGO_BIN_EXE_blackbox-sandbox");
const HEADER: &str = "# blackbox-sandbox policy 1\n# Blackbox agent sandbox — generated, do not edit. sha256:0123456789abcdef\n";

fn namespaces_work() -> bool {
    let out = Command::new(SANDBOX).arg("probe").output().expect("probe runs");
    let probe: serde_json::Value = serde_json::from_slice(&out.stdout).expect("probe prints JSON");
    if probe["userns"] == true {
        return true;
    }
    assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "namespaces must work here: {probe}");
    eprintln!("skipped: no unprivileged user namespaces here ({})", probe["why"]);
    false
}

/// A fresh folder for one test, with `layout` (paths ending in `/` are folders, others files).
fn scratch(name: &str, layout: &[&str]) -> PathBuf {
    // WHY not /tmp: the agent gets its own empty /tmp, so a folder there would vanish inside.
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bb-sandbox-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let root = fs::canonicalize(&root).unwrap();
    for entry in layout {
        let path = root.join(entry.trim_end_matches('/'));
        if entry.ends_with('/') {
            fs::create_dir_all(&path).unwrap();
        } else {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "secret").unwrap();
        }
    }
    root
}

/// Writes the policy where the plugin keeps every policy: below a Blackbox home's `sandbox` folder
/// (the launcher makes the agent's own /tmp beside it, in `sandbox/tmp/`).
fn policy(root: &Path, body: &str) -> PathBuf {
    fs::create_dir_all(root.join("sandbox")).unwrap();
    let path = root.join("sandbox/agent.policy");
    fs::write(&path, format!("{HEADER}{}", body.replace("{root}", root.to_str().unwrap()))).unwrap();
    path
}

/// [`policy`] under its own *name*, so one test can hold two policies side by side.
fn policy_named(root: &Path, name: &str, body: &str) -> PathBuf {
    fs::create_dir_all(root.join("sandbox")).unwrap();
    let path = root.join(format!("sandbox/{name}.policy"));
    fs::write(&path, format!("{HEADER}{}", body.replace("{root}", root.to_str().unwrap()))).unwrap();
    path
}

fn sh(policy: &Path, script: &str) -> Output {
    Command::new(SANDBOX).arg("run").arg("--policy").arg(policy).arg("--").args(["/bin/sh", "-c", script]).output().unwrap()
}

fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

/// Runs this test binary inside the sandbox doing *action* with *argument*; the errno it got.
fn child(policy: &Path, action: &str, argument: &str) -> i32 {
    let me = std::env::current_exe().unwrap();
    let out = Command::new(SANDBOX).arg("run").arg("--policy").arg(policy).arg("--").arg(me)
        .args(["--exact", "child_probe", "--nocapture", "--test-threads=1"])
        .env("BB_SANDBOX_CHILD", action).env("BB_SANDBOX_ARG", argument).output().unwrap();
    let all = text(&out);
    result_of(&all).unwrap_or_else(|| panic!("no result: {all}"))
}

/// The errno a [`child_probe`] run printed, wherever libtest put it on its line.
fn result_of(output: &str) -> Option<i32> {
    let after = output.lines().find_map(|line| line.split_once("RESULT:").map(|(_, rest)| rest))?;
    after.trim().split(|c: char| !(c.is_ascii_digit() || c == '-')).next()?.parse().ok()
}

/// Runs *call* in a forked child and returns its exit code: a user namespace can only be entered
/// by a SINGLE-threaded process, and libtest runs every test in a thread of its own — unsharing in
/// the test process itself gets EINVAL (KI-668: the nested-sandbox check failed for that alone).
fn in_single_threaded_child(call: impl FnOnce() -> i32) -> i32 {
    // SAFETY: the child only makes the calls in *call* and exits.
    match unsafe { libc::fork() } {
        0 => {
            let code = call();
            unsafe { libc::_exit(code) }
        }
        child if child > 0 => {
            let mut status = 0;
            unsafe { libc::waitpid(child, &mut status, 0) };
            if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { -1 }
        }
        _ => errno(),
    }
}

#[test]
fn a_result_is_read_where_libtest_really_prints_it() {
    // Captured from `child_probe` on Ubuntu 24.04 / kernel 7.0 (fix wave L-W1), byte for byte.
    assert_eq!(result_of("\nrunning 1 test\ntest child_probe ... RESULT:0\n"), Some(0));
    assert_eq!(result_of("running 1 test\ntest child_probe ... RESULT:1\n"), Some(1));
    assert_eq!(result_of("RESULT:13\n"), Some(13));
    assert_eq!(result_of("running 1 test\n"), None);
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
}

fn c(text: &str) -> std::ffi::CString {
    std::ffi::CString::new(text).unwrap()
}

/// Makes one socket of *family* (and closes it): 0 when the kernel gave one, else the errno.
fn socket_of(family: i32) -> i32 {
    // SAFETY: socket with plain arguments; the descriptor is closed at once.
    let fd = unsafe { libc::socket(family, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0) };
    let fd = if fd < 0 && family != libc::AF_ALG { unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) } } else { fd };
    if fd < 0 {
        return errno();
    }
    unsafe { libc::close(fd) };
    0
}

/// Makes one netlink socket of *protocol* (and closes it): 0 when the kernel gave one, else the errno.
fn netlink_of(protocol: i32) -> i32 {
    // SAFETY: a plain socket call; the descriptor is closed below.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, protocol) };
    if fd < 0 {
        return errno();
    }
    // SAFETY: closes the descriptor this call just made.
    unsafe { libc::close(fd) };
    0
}

/// Makes one io_uring ring (and closes it): 0 when the kernel gave one, else the errno.
fn io_uring_setup() -> i32 {
    let mut params = [0u8; 120];   // struct io_uring_params, zeroed: the kernel fills it
    // SAFETY: io_uring_setup with one entry and a buffer the size of struct io_uring_params.
    let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1u32, params.as_mut_ptr()) };
    if fd < 0 {
        return errno();
    }
    // SAFETY: closes the descriptor this call just made.
    unsafe { libc::close(fd as i32) };
    0
}

/// The inside half of [`child`]: does nothing unless `BB_SANDBOX_CHILD` names an action.
#[test]
fn child_probe() {
    let Ok(action) = std::env::var("BB_SANDBOX_CHILD") else { return };
    let argument = std::env::var("BB_SANDBOX_ARG").unwrap_or_default();
    // SAFETY: each arm makes one system call with valid arguments.
    let result = unsafe {
        let ok = |done: bool| if done { 0 } else { errno() };
        match action.as_str() {
            "tiocsetd" => {
                let discipline: libc::c_int = 0;   // N_TTY: the default, so a pass changes nothing
                ok(libc::ioctl(0, libc::TIOCSETD, &discipline) == 0)
            }
            "tiocsti" => {
                let byte = b'x';
                ok(libc::ioctl(0, libc::TIOCSTI, &byte) == 0)
            }
            "keyctl" => ok(libc::syscall(libc::SYS_keyctl, 0, -3i64, 0) >= 0),
            "io-uring" => io_uring_setup(),
            "rename" => ok(fs::rename(&argument, format!("{argument}.renamed")).is_ok()),
            "getrlimit" => {
                let mut limit: libc::rlimit = std::mem::zeroed();
                let number = if cfg!(target_arch = "aarch64") { 163 } else { 97 };   // libc names it for x86_64 only
                ok(libc::syscall(number, libc::RLIMIT_NOFILE, &mut limit) == 0)
            }
            "socket" => socket_of(argument.parse().unwrap_or(-1)),
            "netlink" => netlink_of(argument.parse().unwrap_or(-1)),
            "umount" => ok(libc::umount2(c(&argument).as_ptr(), libc::MNT_DETACH) == 0),
            "nested-umount" => in_single_threaded_child(|| {
                let uid = libc::getuid();
                if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                    return errno();
                }
                let _ = fs::write("/proc/self/setgroups", "deny");
                let _ = fs::write("/proc/self/uid_map", format!("0 {uid} 1"));
                let umounted = libc::umount2(c(&argument).as_ptr(), libc::MNT_DETACH) == 0;
                let readable = fs::read(&argument).is_ok() || fs::read_dir(&argument).is_ok();
                if umounted && readable { 0 } else { libc::EPERM }
            }),
            "nested-userns" => in_single_threaded_child(|| if libc::unshare(libc::CLONE_NEWUSER) == 0 { 0 } else { errno() }),
            "kill" => ok(libc::kill(argument.parse().unwrap(), libc::SIGTERM) == 0),
            "connect" => match std::os::unix::net::UnixStream::connect(&argument) {
                Ok(_) => 0,
                Err(error) => error.raw_os_error().unwrap_or(libc::EIO),
            },
            "unix-socket" => {
                // A relative path from inside the folder (BB-LINUX-071, review): a socket's path holds
                // at most 108 bytes (sun_path), and the scratch folder on GitHub's runner made it 119.
                // The real errno is returned, so a refusal is told apart from a path that is too long.
                if std::env::set_current_dir(&argument).is_err() {
                    errno()
                } else {
                    match std::os::unix::net::UnixListener::bind("rpc.sock") {
                        Err(error) => error.raw_os_error().unwrap_or(libc::EIO),
                        Ok(_listener) => match std::os::unix::net::UnixStream::connect("rpc.sock") {
                            Ok(_) => 0,
                            Err(error) => error.raw_os_error().unwrap_or(libc::EIO),
                        },
                    }
                }
            }
            other => panic!("unknown action {other}"),
        }
    };
    println!("RESULT:{result}");
    std::process::exit(0);
}

#[test]
fn a_hidden_folder_and_file_can_not_be_read_linked_or_moved_and_a_neighbour_can() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("hide", &["Docs/Taxes/2025.pdf", "Docs/notes.txt", "keys/id"]);
    let policy = policy(&root, "hide-dir {root}/Docs/Taxes\nhide-file {root}/keys/id\npin {root}/Docs\n");
    let out = sh(&policy, &format!("cd '{0}'; cat Docs/Taxes/2025.pdf; echo A=$?; cat keys/id; echo B=$?; cat Docs/notes.txt; echo C=$?; \
                                    ln -s Docs/Taxes/2025.pdf l; cat l; echo D=$?; ln keys/id h; echo E=$?; mv keys/id moved; echo F=$?; \
                                    mv Docs D2; echo G=$?; ls Docs/Taxes; echo H=$?", root.display()));
    let all = text(&out);
    for refused in ["A=1", "B=1", "D=1", "E=1", "F=1", "G=1", "H=2"] {
        assert!(all.contains(refused) || all.contains(&refused.replace("=1", "=2")), "{refused} in {all}");
    }
    assert!(all.contains("C=0") && all.contains("secret"), "the neighbour stays readable: {all}");
    assert!(root.join("keys/id").exists() && root.join("Docs/Taxes/2025.pdf").exists());
}

/// Security review 2026-12-04: the launcher is started from INSIDE a folder its policy binds (an
/// agent is started in a project under the home folder, and the folders above a closed place are
/// pinned). The working directory it inherited stood on the mount from before the binds, so a
/// relative path met no mask and no read-only bind. Every other test here `cd`s by absolute path,
/// which looks the folder up again and hid this.
#[test]
fn a_relative_path_from_the_folder_it_was_started_in_meets_the_closed_places() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("cwd", &["home/proj/a.txt", "home/keys/id", "home/own/settings.yaml"]);
    let policy = policy(&root, "pin {root}/home\nhide-file {root}/home/keys/id\nro {root}/home/own\n");
    let out = Command::new(SANDBOX).arg("run").arg("--policy").arg(&policy).arg("--")
        .args(["/bin/sh", "-c", "cat ../keys/id; echo A=$?; echo x > ../own/new; echo B=$?; cat a.txt; echo C=$?; pwd"])
        .current_dir(root.join("home/proj")).output().unwrap();
    let all = text(&out);
    assert!(!all.contains("A=0"), "the hidden key is read by a relative path: {all}");
    assert!(!all.contains("B=0") && !root.join("home/own/new").exists(), "the read-only folder is written by a relative path: {all}");
    assert!(all.contains("C=0") && all.contains(root.join("home/proj").to_str().unwrap()), "the agent still works in its folder: {all}");
}

#[test]
fn a_read_only_place_is_readable_and_never_changed() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("ro", &["own/settings.yaml", "rc"]);
    let policy = policy(&root, "ro {root}/own\nro-file {root}/rc\n");
    let out = sh(&policy, &format!("cd '{0}'; cat own/settings.yaml >/dev/null; echo A=$?; echo x > own/new; echo B=$?; \
                                    echo x >> rc; echo C=$?; rm own/settings.yaml; echo D=$?; mv rc rc2; echo E=$?", root.display()));
    let all = text(&out);
    assert!(all.contains("A=0"), "{all}");
    for refused in ["B=", "C=", "D=", "E="] {
        assert!(!all.contains(&format!("{refused}0")), "{refused} must fail: {all}");
    }
    assert!(all.contains("Read-only file system"), "the refusal names EROFS: {all}");
    assert_eq!(fs::read_to_string(root.join("rc")).unwrap(), "secret");
}

#[test]
fn the_canary_is_unreadable_and_the_exit_code_passes_through() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("canary", &["canary"]);
    let policy = policy(&root, "canary {root}/canary\n");
    let out = sh(&policy, &format!("cat '{}/canary' >/dev/null 2>&1 || exit 7", root.display()));
    assert_eq!(out.status.code(), Some(7), "{}", text(&out));
}

#[test]
fn no_new_privileges_and_the_seccomp_filter_hold_inside() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("nnp", &[]);
    let policy = policy(&root, "");
    let out = sh(&policy, "grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status");
    let all = text(&out);
    assert!(all.contains("NoNewPrivs:\t1") && all.contains("Seccomp:\t2"), "{all}");
    assert_eq!(child(&policy, "tiocsti", ""), libc::EPERM, "typing into the terminal is refused");
    assert_eq!(child(&policy, "keyctl", ""), libc::EPERM, "the kernel keyrings are refused");
    assert_eq!(child(&policy, "tiocsetd", ""), libc::EPERM, "a line discipline (which loads its module) is refused");
}

/// LOOP-003 N14: the system bus (polkit's no-password actions in an active session: udisks2 mounts,
/// NetworkManager, logind) is unreachable inside. The control (LES-165): this test process connects
/// to it outside; a host without a system bus proves nothing, so the test says so and stops.
#[test]
fn the_system_bus_answers_outside_and_is_unreachable_inside() {
    if !namespaces_work() {
        return;
    }
    let bus = "/run/dbus/system_bus_socket";
    if std::os::unix::net::UnixStream::connect(bus).is_err() {
        eprintln!("no system bus on this host: nothing to prove");
        return;
    }
    let root = scratch("system-bus", &[]);
    let policy = policy(&root, &format!("bus refuse\nhide-socket {bus}\n"));
    // The mask's own refusal, never any failure (G23.4): a 0000 placeholder is EACCES, a path not
    // there ENOENT, and a socket under a read-only mount EROFS (the live kernel's answer: connect
    // needs write access to the socket file; BB-LINUX-PENDING-6d476b). ECONNREFUSED or EIO would be a
    // refusal from elsewhere (a dead bus), not the sandbox's.
    let refused = child(&policy, "connect", bus);
    assert!(matches!(refused, libc::EACCES | libc::ENOENT | libc::EROFS), "an agent must not reach the system bus: errno {refused}");
}

/// Review (HIGH): the person's other terminals are out of reach inside. The control (LES-165): a
/// terminal this test opens outside is listed in /dev/pts; inside, /dev/pts is the agent's own fresh
/// instance, where it is not, and a new terminal can still be opened there.
#[test]
fn the_persons_other_terminals_are_outside_reach_and_the_agent_can_still_open_its_own() {
    if !namespaces_work() {
        return;
    }
    // SAFETY: posix_openpt and ptsname with no shared state; the descriptor is closed at the end.
    let (fd, name) = unsafe {
        let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(fd >= 0, "a terminal could not be opened outside");
        assert_eq!(libc::grantpt(fd) | libc::unlockpt(fd), 0);
        let name = std::ffi::CStr::from_ptr(libc::ptsname(fd)).to_string_lossy().into_owned();
        (fd, name)
    };
    assert!(Path::new(&name).exists(), "the control: {name} is listed outside");
    let root = scratch("devpts", &[]);
    let policy = policy(&root, "");
    // No terminal on stdin: the agent's own-terminal placeholders (the next test) do not apply here.
    let out = Command::new(SANDBOX).arg("run").arg("--policy").arg(&policy).arg("--")
        .args(["/bin/sh", "-c", &format!("[ -e {name} ] && echo SEEN-{name}; ls /dev/pts")])
        .stdin(std::process::Stdio::null()).output().unwrap();
    let all = text(&out);
    unsafe { libc::close(fd) };
    assert!(!all.contains("SEEN-"), "the person's terminal {name} is reachable inside: {all}");
    assert!(all.contains("ptmx"), "the agent's own /dev/pts instance: {all}");
}

/// Review: the agent's OWN terminal keeps its path in its fresh /dev/pts (glibc's ttyname()
/// resolves /dev/pts/N), so `tty` and os.ttyname(0) name it inside as outside.
#[test]
fn the_agents_own_terminal_keeps_its_path_inside() {
    if !namespaces_work() {
        return;
    }
    // SAFETY: as in the test above; both descriptors are owned here.
    let (master, name) = unsafe {
        let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
        assert!(fd >= 0);
        assert_eq!(libc::grantpt(fd) | libc::unlockpt(fd), 0);
        (fd, std::ffi::CStr::from_ptr(libc::ptsname(fd)).to_string_lossy().into_owned())
    };
    let slave = fs::OpenOptions::new().read(true).write(true).open(&name).unwrap();
    let root = scratch("own-tty", &[]);
    let policy = policy(&root, "");
    let out = Command::new(SANDBOX).arg("run").arg("--policy").arg(&policy).arg("--")
        .args(["/bin/sh", "-c", "printf 'TTY=%s\\n' \"$(tty)\"; python3 -c 'import os; print(\"PY\", os.ttyname(0))' 2>/dev/null || true"])
        .stdin(std::process::Stdio::from(slave)).output().unwrap();
    unsafe { libc::close(master) };
    let all = text(&out);
    // `$(tty)` drops the trailing newline either way: uutils' tty (Ubuntu 26.04) prints none (BB-LINUX-100).
    assert!(all.lines().any(|line| line.trim() == format!("TTY={name}")), "tty inside must name {name}: {all}");
    assert!(!all.contains("PY ") || all.contains(&format!("PY {name}")), "os.ttyname(0) must name {name}: {all}");
}

/// L-S-64 and design step 1: the agent has its own /dev/shm and its own SysV IPC, always. The
/// control (LES-165): this test process, outside, writes a shared-memory file and a SysV segment
/// first and reads them back; inside, the file is not there, a file the agent writes never appears
/// outside, and the segment's key is not in the agent's IPC namespace.
#[test]
fn the_agent_has_its_own_shared_memory() {
    if !namespaces_work() || !Path::new("/dev/shm").is_dir() {
        return;
    }
    let id = std::process::id();
    let person = format!("/dev/shm/bb-person-{id}");
    let agent = format!("/dev/shm/bb-agent-{id}");
    std::fs::write(&person, "the person's shared memory").unwrap();
    assert_eq!(std::fs::read_to_string(&person).unwrap(), "the person's shared memory", "control: readable outside");
    let key: libc::key_t = 0x6262_0000 | (id as libc::key_t & 0xffff);
    // SAFETY: a plain System V call; the segment is removed below.
    let segment = unsafe { libc::shmget(key, 4096, libc::IPC_CREAT | 0o600) };
    let root = scratch("shared-memory", &[]);
    // Every agent, the display allowed too (design step 1): no `display refuse` line.
    let policy = policy(&root, "");
    let out = sh(&policy, &format!("cat {person}; echo READ=$?; echo poison > {agent}; \
                                     grep -c ' {key} ' /proc/sysvipc/shm; echo SEGMENTS"));
    let said = text(&out);
    let _ = std::fs::remove_file(&person);
    let agent_wrote_outside = Path::new(&agent).exists();
    let _ = std::fs::remove_file(&agent);
    if segment >= 0 {
        // SAFETY: removes the segment made above.
        unsafe { libc::shmctl(segment, libc::IPC_RMID, std::ptr::null_mut()) };
    }
    assert!(!said.contains("the person's shared memory") && said.contains("READ=1"), "the person's /dev/shm was read: {said}");
    assert!(!agent_wrote_outside, "a file the agent wrote in /dev/shm appeared outside: {said}");
    if segment >= 0 {
        assert!(said.contains("0\nSEGMENTS"), "the person's SysV segment is in the agent's IPC namespace: {said}");
    }
}

/// LOOP-003 N13: the kernel's input devices are out of reach inside (keystrokes read or typed
/// without the display). The control (LES-165): /dev/input lists devices outside; a host without any
/// proves nothing, so the test says so and stops.
#[test]
fn the_input_devices_are_listed_outside_and_hidden_inside() {
    if !namespaces_work() {
        return;
    }
    let outside = fs::read_dir("/dev/input").map(|entries| entries.count()).unwrap_or(0);
    if outside == 0 {
        eprintln!("no input devices on this host: nothing to prove");
        return;
    }
    let root = scratch("input-devices", &[]);
    let policy = policy(&root, "hide-socket /dev/input\nhide-socket /dev/uinput\nhide-socket-glob /dev/hidraw*\n");
    // A hidden device keeps its NAME (a mode-0000 mask covers it): what must fail is opening it.
    let out = sh(&policy, "for d in /dev/uinput /dev/input/* /dev/hidraw*; do [ -e \"$d\" ] || continue; \
                          { [ -r \"$d\" ] || [ -w \"$d\" ]; } && echo \"OPEN $d\"; done; echo DONE");
    let all = text(&out);
    assert!(all.contains("DONE") && !all.contains("OPEN "), "an input device is readable or writable inside: {all}");
}

/// DOM-006 DN-2103: the agent's /dev is its own minimal one: the basic devices work, and a host
/// device no agent needs (memory, loop control, KVM, input, a disk) is simply not there — nor would
/// one plugged in later be. The control (LES-165): at least one of them exists outside.
#[test]
fn the_agents_dev_holds_only_the_basic_devices() {
    if !namespaces_work() {
        return;
    }
    const NEVER: [&str; 8] = ["mem", "loop-control", "kvm", "input", "uinput", "sda", "vda", "nvme0n1"];
    let outside: Vec<&str> = NEVER.iter().copied().filter(|name| Path::new("/dev").join(name).exists()).collect();
    assert!(!outside.is_empty(), "the control: none of {NEVER:?} exists outside");
    let root = scratch("minimal-dev", &[]);
    let policy = policy(&root, "");
    let out = sh(&policy, "ls -A /dev; echo x > /dev/null && echo NULL-OK; head -c 4 /dev/urandom | wc -c; \
                           touch /dev/planted 2>/dev/null && echo WRITABLE; echo OUT > /dev/stdout");
    let all = text(&out);
    let listed: Vec<&str> = all.lines().map(str::trim).collect();
    for name in &outside {
        assert!(!listed.contains(name), "{name} is reachable inside: {all}");
    }
    assert!(all.contains("NULL-OK") && listed.contains(&"4") && all.contains("OUT"), "the basic devices work inside: {all}");
    assert!(listed.contains(&"pts") && listed.contains(&"shm") && listed.contains(&"tty"), "pts, shm and tty: {all}");
    assert!(!all.contains("WRITABLE"), "the agent must not add to its /dev: {all}");
    // Review: what ordinary programs use from /dev still works: a new terminal (ptmx), a
    // multiprocessing lock (/dev/shm) and bash's process substitution (/dev/fd). The agent's own
    // terminal keeping its path is the_agents_own_terminal_keeps_its_path_inside.
    let work = sh(&policy, "python3 -c 'import pty; pty.openpty(); print(\"PTY-OK\")' 2>&1; \
                            python3 -c 'import multiprocessing as m; m.Lock(); print(\"SHM-OK\")' 2>&1; \
                            bash -c 'cat <(echo FD-OK)' 2>&1");
    let done = text(&work);
    for said in ["PTY-OK", "SHM-OK", "FD-OK"] {
        assert!(done.contains(said), "{said} missing inside the agent's /dev: {done}");
    }
}

/// BB-LINUX-079: under a read-only profiles folder an existing profile stays writable (Hermes keeps
/// its state there), its plugins folder stays read-only, and no new profile can be made.
#[test]
fn an_existing_profile_stays_writable_under_a_closed_profiles_folder() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("profiles", &["profiles/work/plugins/"]);
    let base = root.display();
    let policy = policy(&root, &format!("ro {base}/profiles\npin-writable {base}/profiles/work\nro {base}/profiles/work/plugins\n"));
    let out = sh(&policy, &format!("touch {base}/profiles/work/state-test && echo STATE-OK; mkdir {base}/profiles/new 2>/dev/null && echo NEW-MADE; \
                                     touch {base}/profiles/work/plugins/x 2>/dev/null && echo PLUGIN-MADE; true"));
    let said = text(&out);
    assert!(said.contains("STATE-OK"), "the existing profile must stay writable: {said}");
    assert!(!said.contains("NEW-MADE") && !said.contains("PLUGIN-MADE"), "no new profile, no plugin: {said}");
}

/// G6.1: io_uring is refused inside the sandbox. The control (LES-165): this test process, outside
/// any sandbox, makes a ring; where the host already refuses io_uring (kernel.io_uring_disabled, an
/// older kernel) the refusal inside proves nothing, so the test says so and stops.
#[test]
fn io_uring_is_refused_inside_and_works_outside() {
    if !namespaces_work() {
        return;
    }
    let outside = io_uring_setup();
    if outside != 0 {
        assert!(std::env::var("BLACKBOX_REQUIRE_IO_URING").as_deref() != Ok("1"), "the host refuses io_uring itself ({outside})");
        return;
    }
    let root = scratch("io-uring", &[]);
    let policy = policy(&root, "");
    assert_eq!(child(&policy, "io-uring", ""), libc::EPERM, "a ring is refused inside the sandbox");
}

/// DOM-006 DN-2104 / DN-1342: a family outside unix, IPv4, IPv6 and netlink is refused inside
/// with EAFNOSUPPORT. The control (LES-165): this test process, outside any sandbox, makes an AF_ALG
/// socket; where the host has no AF_ALG (a kernel built without it) the refusal proves nothing and
/// the test stops. IPv4 still works inside.
#[test]
fn an_af_alg_socket_is_refused_inside_and_works_outside() {
    if !namespaces_work() {
        return;
    }
    let outside = socket_of(libc::AF_ALG);
    if outside != 0 {
        assert!(std::env::var("BLACKBOX_REQUIRE_AF_ALG").as_deref() != Ok("1"), "the host has no AF_ALG ({outside})");
        return;
    }
    let root = scratch("socket-family", &[]);
    let policy = policy(&root, "");
    assert_eq!(child(&policy, "socket", &libc::AF_ALG.to_string()), libc::EAFNOSUPPORT, "AF_ALG is refused inside the sandbox");
    assert_eq!(child(&policy, "socket", &libc::AF_INET.to_string()), 0, "IPv4 still works inside");
}

#[test]
fn a_mask_can_not_be_unmounted_even_from_a_nested_namespace_and_nested_sandboxes_still_start() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("lock", &["Taxes/x"]);
    // With nested sandboxes allowed (DEC-165), so the nested namespace really is made and the lock is
    // what refuses the unmount (LES-165: a refusal that would come anyway proves nothing).
    let policy = policy(&root, "hide-dir {root}/Taxes\nnested allow\n");
    let hidden = root.join("Taxes");
    assert_ne!(child(&policy, "umount", hidden.to_str().unwrap()), 0, "no capability to unmount");
    assert_ne!(child(&policy, "nested-umount", hidden.to_str().unwrap()), 0, "the mask is locked");
    assert_eq!(child(&policy, "nested-userns", ""), 0, "a nested sandbox (bubblewrap, Electron) can still start");
    // Without the allowance (no `nested` line at all, review LES-159) the namespace is refused.
    let bare = policy_named(&root, "bare", "hide-dir {root}/Taxes\n");
    assert_eq!(child(&bare, "nested-userns", ""), libc::EPERM, "no nested sandbox unless allowed");
    assert_eq!(child(&policy, "unix-socket", root.to_str().unwrap()), 0, "path unix sockets (Hermes' RPC) work");
}

#[test]
fn a_process_outside_can_not_be_signalled_or_seen() {
    if !namespaces_work() {
        return;
    }
    let out = Command::new(SANDBOX).arg("probe").output().unwrap();
    let probe: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let root = scratch("signal", &[]);
    let policy = policy(&root, "");
    let mut outside = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let refused = child(&policy, "kill", &outside.id().to_string());
    // Landlock's scope answers EPERM (kernel 6.12+); in the PID namespace below it the process is not there (ESRCH).
    assert!(refused == libc::EPERM || refused == libc::ESRCH, "errno {refused} ({})", probe["signals"]);
    assert!(outside.try_wait().unwrap().is_none(), "the outside process still runs");
    if probe["signals"] == "pid-namespace" {
        let listed = sh(&policy, &format!("test -e /proc/{} && echo SEEN; echo $$", outside.id()));
        let all = text(&listed);
        assert!(!all.contains("SEEN"), "an outside pid is not in the fresh /proc: {all}");
    }
    let _ = outside.kill();
}

#[test]
fn the_sandbox_id_names_the_scope_or_the_launch() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("id", &[]);
    let policy = policy(&root, "");
    let all = text(&sh(&policy, "echo \"ID=$BLACKBOX_SANDBOX_ID\""));
    let id = all.lines().find_map(|line| line.strip_prefix("ID=")).unwrap_or_default().to_string();
    assert!(id.starts_with("blackbox-agent-0123456789ab-") || id.starts_with("noscope-"), "{all}");
}

/// The agent was not started: its exit code, the reason said, and nothing of it ran.
fn assert_not_started(out: &Output) {
    let all = text(out);
    assert!(!all.contains("AGENT-RAN"), "the agent ran without its sandbox: {all}");
    assert_eq!(out.status.code(), Some(126), "{all}");
    assert!(all.contains("blackbox: sh was not started"), "{all}");
}

#[test]
fn an_unreadable_policy_starts_no_agent() {
    let root = scratch("broken", &[]);
    let path = root.join("broken.policy");
    fs::write(&path, "not a policy\n").unwrap();
    assert_not_started(&sh(&path, "echo AGENT-RAN"));
    assert_not_started(&sh(&root.join("missing.policy"), "echo AGENT-RAN"));
}

#[test]
fn with_the_process_limit_used_up_no_agent_starts_without_its_sandbox() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("limit", &["key"]);
    let policy = policy(&root, "hide-file {root}/key\n");
    // The limit counts every process of the person: 1 is used up already. The launcher itself is exec'd.
    let line = format!("ulimit -u 1; exec {SANDBOX} run --policy {} -- /bin/sh -c 'echo AGENT-RAN; cat {}/key'", policy.display(), root.display());
    assert_not_started(&Command::new("/bin/bash").args(["-c", &line]).output().unwrap());
    assert!(text(&sh(&policy, "echo AGENT-RAN")).contains("AGENT-RAN"), "the control: without the limit it starts");
}

/// The masks are made where no other launch of the same policy can see them.
#[test]
fn a_running_agent_never_sees_the_next_launch_make_its_masks() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("masks", &["key", "work/"]);
    let policy = policy(&root, "hide-file {root}/key\n");
    let watch = format!("cd {0}; touch work/up; while [ ! -e work/stop ]; do set -- /tmp/blackbox-sandbox-*; [ -e \"$1\" ] && echo \"SEEN $1\"; done; true", root.display());
    let watcher = Command::new(SANDBOX).arg("run").arg("--policy").arg(&policy).arg("--").args(["/bin/sh", "-c", &watch])
        .stdout(std::process::Stdio::piped()).spawn().unwrap();
    while !root.join("work/up").exists() {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    for _ in 0..40 {
        assert!(text(&sh(&policy, &format!("cat {}/key", root.display()))).contains("denied"));
    }
    fs::write(root.join("work/stop"), "").unwrap();
    let seen = String::from_utf8_lossy(&watcher.wait_with_output().unwrap().stdout).into_owned();
    assert!(!seen.contains("SEEN"), "{}", seen.lines().next().unwrap_or_default());
}

/// Private security finding (2026-11-24, Critical, Linux round L2, kernel
/// 7.0): with the never-list's lines for the person's own systemd (the plugin's `profile.py`:
/// `USER_MANAGER_FOLDERS`, the buses, `CGROUP_TREE`), nothing inside starts a unit or a timer
/// outside, and the agent can not move itself out of its scope. Needs a REAL user manager (a login
/// session or lingering): without one there is nothing to reach and it says so.
#[test]
fn the_persons_own_systemd_can_not_be_reached_and_the_scope_can_not_be_left() {
    if !namespaces_work() {
        return;
    }
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|dir| dir.join("systemd/private").exists()) else {
        eprintln!("skipped: no user manager here (no $XDG_RUNTIME_DIR/systemd/private)");
        return;
    };
    let root = scratch("systemd", &[]);
    let runtime = runtime.display();
    let policy = policy(&root, &format!("bus refuse\nhide-socket {runtime}/bus\nhide-dir {runtime}/systemd\nro /sys/fs/cgroup\n"));
    let outside = root.join("ran-outside");
    let out = sh(&policy, &format!("systemd-run --user --quiet /bin/sh -c 'touch {0}'; echo RUN=$?; \
                                    systemd-run --user --quiet --on-active=1h /bin/true; echo TIMER=$?; \
                                    systemctl --user start dbus.socket; echo START=$?; \
                                    here=$(cut -d: -f3 /proc/self/cgroup); mkdir \"/sys/fs/cgroup$here/../bb-escape-$$\"; echo LEAVE=$?",
                                   outside.display()));
    let all = text(&out);
    for refused in ["RUN=", "TIMER=", "START=", "LEAVE="] {
        assert!(all.contains(refused) && !all.contains(&format!("{refused}0")), "{refused} must fail inside: {all}");
    }
    assert!(!outside.exists(), "a command ran outside the sandbox: {all}");
}

/// Security Critical L-B1 (round 7, live): tmux, screen, VS Code, Emacs and kitty servers listen in
/// the shared /tmp and run what they are sent in the person's session. Inside, /tmp is the agent's
/// own: a server's socket there — one running before the agent and one started after it — is not
/// even visible, while the project folder the agent was started in below /tmp still is.
#[test]
fn a_session_server_in_the_persons_tmp_is_out_of_reach_and_a_project_below_tmp_still_works() {
    if !namespaces_work() {
        return;
    }
    let id = std::process::id();
    let server = PathBuf::from(format!("/tmp/bb-sandbox-tmux-{id}"));
    let project = PathBuf::from(format!("/tmp/bb-sandbox-project-{id}"));
    for folder in [&server, &project] {
        let _ = fs::remove_dir_all(folder);
        fs::create_dir_all(folder).unwrap();
    }
    fs::write(project.join("notes.txt"), "mine").unwrap();
    let _before = std::os::unix::net::UnixListener::bind(server.join("default")).unwrap();
    let root = scratch("private-tmp", &[]);
    let policy = policy(&root, "display refuse\n");
    let script = format!("sleep 1; test -e {0}/default; echo BEFORE=$?; test -e {0}/late; echo AFTER=$?; cat notes.txt; echo PROJECT=$?",
                         server.display());
    let started = Command::new(SANDBOX).arg("run").arg("--policy").arg(&policy).arg("--").args(["/bin/sh", "-c", &script])
        .current_dir(&project).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
    let _after = std::os::unix::net::UnixListener::bind(server.join("late")).unwrap();
    let out = started.wait_with_output().unwrap();
    let all = text(&out);
    assert!(server.join("default").exists() && server.join("late").exists(), "both servers listen outside");
    assert!(all.contains("BEFORE=1") && all.contains("AFTER=1"), "a server in the shared /tmp is visible inside: {all}");
    assert!(all.contains("mine") && all.contains("PROJECT=0"), "the project below /tmp must stay usable: {all}");
    for folder in [&server, &project] {
        let _ = fs::remove_dir_all(folder);
    }
}


/// Review BB-LINUX-062: Hermes starts a new sandboxed process for every tool call, so what one call
/// leaves in /tmp (a download) must be there for the next; the person's own /tmp never sees it.
#[test]
fn two_sandboxed_shells_in_a_row_share_their_tmp_and_the_persons_tmp_stays_apart() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("agent-tmp", &[]);
    let policy = policy(&root, "display refuse\n");
    let name = format!("bb-agent-tmp-{}", std::process::id());
    let first = text(&sh(&policy, &format!("echo downloaded > /tmp/{name}; echo WROTE=$?")));
    let second = text(&sh(&policy, &format!("cat /tmp/{name}; echo READ=$?; rm -f /tmp/{name}")));
    assert!(first.contains("WROTE=0"), "{first}");
    assert!(second.contains("downloaded") && second.contains("READ=0"), "the next call lost the first one's /tmp: {second}");
    assert!(!Path::new("/tmp").join(&name).exists(), "the agent's /tmp file reached the person's /tmp");
}

/// Fail closed (review): where the agent's own /tmp can not be made safely — here a policy outside
/// any Blackbox sandbox folder — the agent is NOT started (126), never run with the shared /tmp.
#[test]
fn without_its_own_tmp_the_agent_is_not_started() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("no-own-tmp", &[]);
    let path = root.join("elsewhere.policy");
    fs::write(&path, format!("{HEADER}display refuse\n")).unwrap();
    let ran = root.join("ran");
    let out = sh(&path, &format!("touch {}", ran.display()));
    assert_eq!(out.status.code(), Some(126), "{}", text(&out));
    assert!(!ran.exists() && text(&out).contains("not started"), "{}", text(&out));
}


/// BB-LINUX-064: under Ubuntu's desktop umask 002 the plugin's sandbox folder is 0775 and an older
/// tmp/ 0770; the agent still starts, and the launcher has set them to 0755 and 0700 (it only takes
/// bits away). A sandbox folder of another owner can not be repaired: see `repair`'s unit test.
#[test]
fn folders_made_under_umask_002_are_repaired_and_the_agent_starts() {
    use std::os::unix::fs::PermissionsExt;
    if !namespaces_work() {
        return;
    }
    let root = scratch("umask-002", &[]);
    let path = policy(&root, "display refuse\n");
    let sandbox = root.join("sandbox");
    fs::create_dir_all(sandbox.join("tmp")).unwrap();
    fs::set_permissions(&sandbox, fs::Permissions::from_mode(0o775)).unwrap();
    fs::set_permissions(sandbox.join("tmp"), fs::Permissions::from_mode(0o770)).unwrap();
    let out = sh(&path, "echo kept > /tmp/x && cat /tmp/x");
    assert!(out.status.success() && text(&out).contains("kept"), "{}", text(&out));
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!((mode(&sandbox), mode(&sandbox.join("tmp"))), (0o755, 0o700));
}

/// BB-LINUX-061: the agent's runtime folder is its own. A session server's socket in the person's
/// (an editor's) and the session bus are not there; gpg-agent's folder is; what the agent writes
/// there never reaches the person's. A server started later can not appear either: the agent's
/// folder is a different folder, not a filtered view.
#[test]
fn a_session_server_in_the_persons_runtime_folder_is_out_of_reach_and_gpg_agent_stays() {
    use std::os::unix::fs::PermissionsExt;
    if !namespaces_work() {
        return;
    }
    let root = scratch("runtime", &[]);
    let path = policy(&root, "display refuse\n");
    // A short folder for the sockets (BB-LINUX-071): a socket's path may hold at most 108 bytes
    // (sun_path), and a deep checkout's scratch folder (CI's runner) went past it. NOT under /tmp:
    // the sandbox gives the agent its OWN /tmp before it binds the runtime folder, so a runtime
    // folder under the host's /tmp does not exist inside (live round: failed under every umask).
    let runtime = std::path::PathBuf::from(format!("/var/tmp/bbt-{}-run", std::process::id()));
    let _ = fs::remove_dir_all(&runtime);
    fs::create_dir_all(runtime.join("gnupg")).unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).unwrap();
    let _gpg = std::os::unix::net::UnixListener::bind(runtime.join("gnupg/S.gpg-agent")).unwrap();
    let _editor = std::os::unix::net::UnixListener::bind(runtime.join("nvim.4242.0")).unwrap();
    let _bus = std::os::unix::net::UnixListener::bind(runtime.join("bus")).unwrap();
    let out = Command::new(SANDBOX).arg("run").arg("--policy").arg(&path).arg("--")
        .args(["/bin/sh", "-c", "ls -A \"$XDG_RUNTIME_DIR\" \"$XDG_RUNTIME_DIR/gnupg\"; touch \"$XDG_RUNTIME_DIR/agent-made\" && echo AGENT-WROTE; \
                rm -f \"$XDG_RUNTIME_DIR/gnupg/S.gpg-agent\" 2>/dev/null || echo SOCKET-KEPT; echo PROGRAM-DONE"])
        .env("XDG_RUNTIME_DIR", &runtime).output().unwrap();
    let all = text(&out);
    // The program's own end, not the launcher's status (BB-LINUX-100): this fake runtime folder has
    // no user manager, so `systemd-run --user --scope` fails, and on Ubuntu 26.04 that reached the
    // launcher's status although the program succeeded. That status is the tester's to examine live;
    // this test is about the runtime folder.
    assert!(all.contains("PROGRAM-DONE"), "{all}");
    assert!(all.contains("S.gpg-agent") && !all.contains("nvim") && !all.contains("bus"), "{all}");
    assert!(all.contains("SOCKET-KEPT") && runtime.join("gnupg/S.gpg-agent").exists(), "gpg-agent's socket can not be removed or swapped: {all}");
    assert!(all.contains("AGENT-WROTE"), "the agent could write its own runtime folder (else the next check proves nothing): {all}");
    assert!(!runtime.join("agent-made").exists(), "the agent's runtime folder is its own");
    let _ = fs::remove_dir_all(&runtime);
}

/// DEC-167 (sandbox half): started in a folder of a repository, the agent can not write its hook
/// folders — the main one and a submodule's — while the rest of the git folder stays writable (git
/// itself works); a hook folder git had not made yet is made, then closed.
#[test]
fn the_repositorys_hook_folders_are_read_only_and_the_rest_of_git_works() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("repo-hooks", &[]);
    let path = policy(&root, "display refuse\n");
    let repo = root.join("project");
    fs::create_dir_all(repo.join(".git/modules/libs/lib/hooks")).unwrap();
    fs::write(repo.join(".git/modules/libs/lib/HEAD"), "ref: refs/heads/main\n").unwrap();   // a submodule named by its path
    fs::create_dir_all(repo.join("src")).unwrap();
    let script = "touch .git/HEAD-test && echo GIT-WRITABLE; \
                  touch .git/hooks/post-checkout 2>/dev/null || echo HOOKS-CLOSED; \
                  touch .git/modules/libs/lib/hooks/pre-commit 2>/dev/null || echo SUBMODULE-CLOSED";
    let out = Command::new(SANDBOX).arg("run").arg("--policy").arg(&path).arg("--").args(["/bin/sh", "-c", &format!("cd .. && {script}")])
        .current_dir(repo.join("src")).output().unwrap();
    let all = text(&out);
    assert!(all.contains("GIT-WRITABLE") && all.contains("HOOKS-CLOSED") && all.contains("SUBMODULE-CLOSED"), "{all}");
    assert!(repo.join(".git/hooks").is_dir(), "the missing hook folder was made, then closed");
    assert!(!repo.join(".git/hooks/post-checkout").exists());
}

/// DOM-006 N31: a netlink socket passes only for the protocols agents' tools use. Route (`ip`)
/// opens inside; crypto_user (NETLINK_CRYPTO, 21: a module the kernel loads on first use) is refused
/// with EPROTONOSUPPORT. The control (LES-165): this process, outside, opens a crypto_user socket;
/// a kernel without it proves nothing, so the test says so and stops (`BLACKBOX_REQUIRE_NETLINK_CRYPTO=1`
/// makes that a failure, LES-257).
#[test]
fn a_netlink_crypto_socket_is_refused_inside_and_a_route_one_opens() {
    if !namespaces_work() {
        return;
    }
    let outside = netlink_of(libc::NETLINK_CRYPTO);
    if outside != 0 {
        assert!(std::env::var("BLACKBOX_REQUIRE_NETLINK_CRYPTO").as_deref() != Ok("1"), "the host has no crypto_user ({outside})");
        return;
    }
    let root = scratch("netlink-protocol", &[]);
    let policy = policy(&root, "");
    assert_eq!(child(&policy, "netlink", &libc::NETLINK_CRYPTO.to_string()), libc::EPROTONOSUPPORT, "crypto_user is refused inside");
    // Kobject uevents (hot-plug, with each device's serial) are registered in every namespace too, so
    // their refusal is the filter's (control: they open outside).
    if netlink_of(libc::NETLINK_KOBJECT_UEVENT) == 0 {
        assert_eq!(child(&policy, "netlink", &libc::NETLINK_KOBJECT_UEVENT.to_string()), libc::EPROTONOSUPPORT,
                   "uevents (udevadm monitor) are refused inside");
    }
    for allowed in [libc::NETLINK_ROUTE, libc::NETLINK_SOCK_DIAG, libc::NETLINK_GENERIC] {
        assert_eq!(child(&policy, "netlink", &allowed.to_string()), 0, "netlink protocol {allowed} (ip, ss, ethtool) still opens inside");
    }
    // The filter, not the namespace (verifier, cycle 9): crypto_user may exist only in the first
    // network namespace, so EPROTONOSUPPORT for it could come from the kernel. xfrm is registered in
    // EVERY network namespace, so its refusal inside is the filter's alone (control: it opens outside).
    if netlink_of(libc::NETLINK_XFRM) == 0 {
        assert_eq!(child(&policy, "netlink", &libc::NETLINK_XFRM.to_string()), libc::EPROTONOSUPPORT, "xfrm is refused inside");
    } else {
        assert!(std::env::var("BLACKBOX_REQUIRE_NETLINK_CRYPTO").as_deref() != Ok("1"), "the host has no xfrm netlink");
    }
}

/// DOM-006 N29 (the manager's go: Docker's /proc masks over the agent's own fresh /proc). The control
/// (LES-165): outside, /proc/keys and /proc/kallsyms are there to read; inside they read EMPTY, an
/// empty read-only tmpfs covers /proc/acpi, and /proc/sys is read-only.
#[test]
fn the_kernels_global_proc_files_are_masked_and_proc_sys_is_read_only_inside() {
    if !namespaces_work() {
        return;
    }
    assert!(fs::metadata("/proc/keys").is_ok() && fs::metadata("/proc/kallsyms").is_ok(), "the control: they exist outside");
    let root = scratch("proc-masks", &[]);
    let policy = policy(&root, "nested refuse\n");
    let out = sh(&policy, "printf 'keys=%s\\n' \"$(wc -c </proc/keys)\"; printf 'kallsyms=%s\\n' \"$(wc -c </proc/kallsyms)\"; \
                            grep -E ' /proc/sys ' /proc/self/mountinfo; grep -E ' /proc/acpi ' /proc/self/mountinfo; true");
    let all = text(&out);
    assert!(all.contains("keys=0") && all.contains("kallsyms=0"), "the kernel's global files still read: {all}");
    let sys = all.lines().find(|line| line.contains(" /proc/sys ")).unwrap_or_default();
    assert!(sys.split_whitespace().nth(5).is_some_and(|options| options.split(',').any(|option| option == "ro")),
            "/proc/sys is writable inside: {all}");
    if fs::metadata("/proc/acpi").is_ok() {
        assert!(all.lines().any(|line| line.contains(" /proc/acpi ") && line.contains(" - tmpfs ")), "/proc/acpi not covered: {all}");
    }
}

/// The verifier's cycle-8 finding: with nested sandboxes ALLOWED the /proc masks are not made, since
/// the kernel refuses a nested fresh /proc under them, and a nested sandbox that mounts its own /proc
/// (bubblewrap `--proc`, rootless Podman) must still start. The control: the same mount is refused
/// with nested sandboxes refused (no user namespace at all).
#[test]
fn a_nested_sandbox_mounts_its_own_proc_when_nested_sandboxes_are_allowed() {
    if !namespaces_work() {
        return;
    }
    let script = "command -v unshare >/dev/null || exit 3; unshare -Urpf --mount-proc /bin/true";
    let root = scratch("nested-proc", &[]);
    let allowed = policy_named(&root, "allowed", "nested allow\n");
    let out = sh(&allowed, script);
    if out.status.code() == Some(3) {
        assert!(std::env::var("BLACKBOX_REQUIRE_NETNS").as_deref() != Ok("1"), "util-linux's unshare is needed here");
        return;
    }
    assert_eq!(out.status.code(), Some(0), "a nested sandbox could not mount its own /proc: {}", text(&out));
    let refused = policy_named(&root, "refused", "nested refuse\n");
    assert_ne!(sh(&refused, script).status.code(), Some(0), "the control: refused without the allowance");
}

/// The events the launcher wrote for a policy made by [`policy`].
fn events(root: &Path) -> Vec<serde_json::Value> {
    let folder = fs::read_dir(root.join("sandbox/cover-events")).into_iter().flatten().filter_map(Result::ok);
    folder.filter(|entry| entry.path().extension().is_some_and(|kind| kind == "json"))
        .map(|entry| serde_json::from_str(&fs::read_to_string(entry.path()).unwrap()).unwrap()).collect()
}

/// A place the kernel refuses to mount anything on, whatever the machine: the mount namespace's own file.
const NOT_MOUNTABLE: &str = "/proc/self/ns/mnt";

#[test]
fn a_place_that_must_be_closed_and_can_not_be_starts_no_agent() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("must", &[]);
    for must in [format!("must-close {NOT_MOUNTABLE}"), "must-close-glob /proc/self/ns/m*".to_string()] {
        let out = sh(&policy(&root, &format!("hide-file {NOT_MOUNTABLE}\n{must}\n")), "echo AGENT-RAN");
        assert_not_started(&out);
        assert!(text(&out).contains(NOT_MOUNTABLE) && text(&out).contains("File Shield"), "the place and the way out: {}", text(&out));
    }
    let events = events(&root);
    assert!(events.iter().all(|event| event["result"] == "not-started" && event["place"] == NOT_MOUNTABLE) && events.len() == 2, "{events:?}");
}

#[test]
fn another_place_that_can_not_be_closed_is_said_and_recorded_and_the_agent_starts() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("other", &["key"]);
    let out = sh(&policy(&root, &format!("hide-file {NOT_MOUNTABLE}\nhide-file {{root}}/key\nmust-close {{root}}/key\n")), "echo AGENT-RAN; cat key");
    let all = text(&out);
    assert!(all.contains("AGENT-RAN") && all.contains("could not be closed") && all.contains(NOT_MOUNTABLE), "{all}");
    assert_eq!(events(&root)[0]["result"], "left-open");
}

#[test]
fn a_place_the_person_accepted_open_stops_nothing_and_is_recorded_as_accepted() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("accepted", &["key"]);
    let path = policy(&root, &format!("hide-file {NOT_MOUNTABLE}\naccept-open {NOT_MOUNTABLE}\nhide-file {{root}}/key\naccept-open {{root}}/key\n"));
    let all = text(&sh(&path, &format!("echo AGENT-RAN; cat {}/key", root.display())));
    assert!(all.contains("AGENT-RAN") && all.contains("denied"), "a place that CAN be closed still is: {all}");
    assert_eq!(events(&root)[0]["result"], "accepted-open");
}

/// On arm64 the C library's `rename` is `renameat`, which the filter refused: `git init`, and every
/// program that saves through a temporary file, failed inside the sandbox ("Operation not permitted").
#[test]
fn a_file_can_be_renamed_and_the_limits_read_inside() {
    if !namespaces_work() {
        return;
    }
    let root = scratch("rename", &["a"]);
    let policy = policy(&root, "");
    assert_eq!(child(&policy, "rename", root.join("a").to_str().unwrap()), 0, "rename is refused inside");
    assert!(root.join("a.renamed").exists());
    assert_eq!(child(&policy, "getrlimit", ""), 0, "getrlimit is refused inside");
}

/// A closed place in a folder of the person's set to mode 000 can not be looked at by the person, so the plan
/// left it out, and the agent could set the folder's mode back and read it. It is closed like the others.
#[test]
fn a_place_in_a_folder_the_person_closed_with_its_mode_is_closed_too() {
    use std::os::unix::fs::PermissionsExt;
    if !namespaces_work() {
        return;
    }
    let root = scratch("mode000", &["closed/note", "closed/inner/note"]);
    fs::set_permissions(root.join("closed/inner"), fs::Permissions::from_mode(0)).unwrap();
    fs::set_permissions(root.join("closed"), fs::Permissions::from_mode(0)).unwrap();
    let path = policy(&root, "hide-file {root}/closed/note\nhide-file {root}/closed/inner/note\nmust-close {root}/closed/note\n");
    let out = sh(&path, &format!("echo AGENT-RAN; chmod 700 {0}/closed {0}/closed/inner; cat {0}/closed/note {0}/closed/inner/note", root.display()));
    fs::set_permissions(root.join("closed"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(root.join("closed/inner"), fs::Permissions::from_mode(0o700)).unwrap();
    let all = text(&out);
    assert!(all.contains("AGENT-RAN") && !all.contains("secret"), "{all}");
}

