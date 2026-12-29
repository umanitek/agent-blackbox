//! `blackbox-sandbox`: the agent sandbox on Linux (design "Linux deep layers" §1). The launchers
//! the plugin puts first on PATH run `blackbox-sandbox run --policy <file> -- <agent> <args>`;
//! the agent then runs for life inside:
//!
//! 1. its own cgroup scope (`systemd-run --user --scope`, [`scope`]) — the handle the root
//!    helper's per-agent network rules match (local ports, ssh back into this machine, Docker's TCP);
//! 2. a private user + mount namespace where the policy is MOUNTS ([`plan`]): each protected item
//!    under an empty mode-0000 mask (`EACCES`), Blackbox's own places and the startup places bound
//!    read-only (`EROFS`), the folders above a protected item pinned (rename / remove: `EBUSY`),
//!    the session bus, Docker's sockets and — when refused — the display and the camera and
//!    microphone hidden. Root's mounts are slaves of the person's: theirs still appear, ours never leak.
//!    Before them the agent gets its OWN `/tmp` and its OWN runtime folder (`$XDG_RUNTIME_DIR`), the
//!    same at every launch ([`system::private_folder`], [`plan::agent_tmp`], [`plan::tmp_keeps`],
//!    [`plan::runtime_keeps`]; not started when either can not be made): the servers that run
//!    commands in the person's session (tmux, screen, VS Code, Emacs, Neovim, WezTerm…) listen in the
//!    shared ones, and one started after the agent could not be hidden by name;
//!    The launcher's process outside puts a cover back when the person's own program replaces the file
//!    under it ([`covers`]: an atomic save, a service's restart), records it, and ends the agent when it
//!    can not; the agent also ends when that process does;
//! 3. a second, nested user + mount namespace, which LOCKS every mount above (the kernel refuses to
//!    unmount or remount a mount inherited from a more privileged namespace) — so nested sandboxes
//!    (Claude Code's own bubblewrap, Flatpak, an Electron app) still work and none can lift ours;
//! 4. `PR_SET_NO_NEW_PRIVS` (no setuid: `sudo`, `su`, `pkexec` fail) and a seccomp filter
//!    ([`filter`]: terminal injection, the kernel keyrings, bpf, perf, userfaultfd, io_uring);
//! 5. on Landlock ABI 6+ (kernel 6.12), Landlock's scopes: no signal to, no ptrace of and no
//!    abstract unix socket of any process outside (Blackbox's dashboard and helper among them);
//!    and on EVERY kernel a PID namespace with a fresh `/proc` (no process outside is visible, nor its
//!    arguments: Landlock does not hide /proc/<pid>/cmdline). Where the kernel refuses that `/proc`
//!    (an overmounted one: LXD's lxcfs) the agent is not started below 6.12, and runs on 6.12+ with
//!    the host's /proc (Landlock's scope still holds; the status page then claims no /proc).
//!    The hooks then see namespace pids: the launcher exports [`SANDBOX_ID`] (the scope's name)
//!    and the plugin's Linux observer maps (id, pid) back to the host pid.
//!
//! Why not Landlock for the files: Landlock only ALLOWS paths, and a right on a folder covers
//! everything below it — refusing `~/Documents/Taxes` while `~` stays usable would forbid creating
//! and renaming in `~` (Claude Code's atomic rename of `~/.claude.json`). Mounts express "everything
//! but these", the policy Seatbelt has on macOS.
//!
//! Fail closed: a policy it can not read, a namespace the machine refuses, or anything the machine ran
//! short of on the way ([`system::ran_short`]) starts NO agent: it says why and answers
//! [`NOT_STARTED`]. A machine that can not sandbox agents at all never gets here: the plugin reads
//! [`probe`] and puts no launcher on PATH there. The supervisor ([`supervisor`]) passes the agent's exit
//! code and the signals sent to it.
//!
//! `blackbox-sandbox probe` prints what this machine allows ([`probe`]). On Ubuntu 23.10+ the
//! helper's install adds the AppArmor rule that lets the launcher make its namespaces ([`apparmor`]).
//!
//! Pattern: **Template Method** — [`run`] is the fixed order of steps; each step is a function of
//! [`system`] (the kernel calls) fed by the pure planners.

pub mod allow_list;
pub mod apparmor;
mod cover_events;
mod covers;
mod exact;
pub mod dev;
mod egress_env;
pub mod filter;
pub mod placeholders;
pub mod plan;
pub mod policy;
pub mod probe;
pub mod scope;
mod supervisor;
pub(crate) mod system;
mod watches;

use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStringExt;

use policy::{Policy, Switch};
use system::{Ids, Masks, SystemDisk};

/// What the launcher exports for the session's records: the scope (or launch) id.
pub const SANDBOX_ID: &str = "BLACKBOX_SANDBOX_ID";
const USAGE: &str = "usage: blackbox-sandbox probe | run [--in-scope --ready-fd N --unit NAME] --policy FILE -- PROGRAM [ARGS…]";

/// One `run` command line.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Run {
    pub policy: String,
    pub in_scope: bool,
    pub ready_fd: Option<i32>,
    pub unit: String,
    pub program: Vec<OsString>,
}

/// Reads `run`'s words (after `run`); None when they are not a valid command line.
pub fn parse_run(words: &[OsString]) -> Option<Run> {
    let mut run = Run::default();
    let mut index = 0;
    while index < words.len() {
        let word = words[index].to_str()?;
        let value = |at: usize| words.get(at).and_then(|w| w.to_str()).map(String::from);
        match word {
            "--" => {
                run.program = words[index + 1..].to_vec();
                break;
            }
            "--in-scope" => run.in_scope = true,
            "--policy" => { run.policy = value(index + 1)?; index += 1; }
            "--unit" => { run.unit = value(index + 1)?; index += 1; }
            "--ready-fd" => { run.ready_fd = Some(value(index + 1)?.parse().ok()?); index += 1; }
            _ => return None,
        }
        index += 1;
    }
    (!run.program.is_empty() && !run.policy.is_empty()).then_some(run)
}

/// The entry of the `blackbox-sandbox` program: its exit code (only reached when nothing was exec'd).
pub fn main(args: Vec<OsString>) -> i32 {
    match args.first().and_then(|word| word.to_str()) {
        Some("probe") => probe::print(),
        Some("run") => match parse_run(&args[1..]) {
            Some(command) => run(command),
            None => {
                eprintln!("{USAGE}");
                2
            }
        },
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

/// The exit code of an agent that was not started (a shell's "found, but can not be run").
pub const NOT_STARTED: i32 = 126;

/// Says why the program was not started and what to do; answers [`NOT_STARTED`].
fn refuse(program: &[OsString], why: &str) -> i32 {
    eprintln!("{}", refusal(&system::program_name(&program[0]), why, system::ran_short()));
    NOT_STARTED
}

/// The words of [`refuse`]: *short* when the machine ran out of something on the way.
fn refusal(name: &str, why: &str, short: bool) -> String {
    let next = if short {
        "This computer ran short of processes, memory or another limit. Close programs you do not need, or restart the \
         computer, then start it again"
    } else {
        "Start it again; if this stays, open File Shield in Blackbox's dashboard, which says what the sandbox needs here"
    };
    format!("blackbox: {name} was not started: Blackbox could not set up its sandbox ({why}), and never runs an agent without \
             the sandbox you chose for it. {next}.")
}

fn exec(program: &[OsString]) -> i32 {
    use std::os::unix::process::CommandExt;
    let error = std::process::Command::new(&program[0]).args(&program[1..]).exec();
    eprintln!("blackbox: could not start {}: {error}", system::program_name(&program[0]));
    127
}

fn read_policy(path: &str) -> Result<Policy, String> {
    let bytes = std::fs::read(path).map_err(|error| format!("{path}: {error}"))?;
    policy::parse(&bytes)
}

/// The fixed order of steps (see the module doc).
fn run(command: Run) -> i32 {
    let policy = match read_policy(&command.policy) {
        Ok(policy) => policy,
        Err(why) => return refuse(&command.program, &format!("its policy can not be read: {why}")),
    };
    let mut guarded = false;
    let helper = std::path::Path::new(scope::HELPER).exists();
    let unit = if command.in_scope {
        if let Some(fd) = command.ready_fd {
            // SAFETY: one byte to the supervisor's pipe, then closed (it reads "the scope took us").
            unsafe {
                libc::write(fd, b"1".as_ptr().cast(), 1);
                libc::close(fd);
            }
        }
        let ready = scope::wait_ready(std::path::Path::new(scope::READY_FOLDER), &command.unit, helper, scope::READY_WAIT,
                                      scope::ALIVE_WAIT, &mut || eprintln!("{}", scope::WAITING_LINE));
        if ready == scope::Ready::NotBound {
            eprintln!("{}", scope::NOT_BOUND_LINE);
        }
        guarded = ready == scope::Ready::Bound;
        if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
            scope::record(std::path::Path::new(&runtime), &command.unit, ready);
        }
        command.unit.clone()
    } else {
        let unit = scope::unit_name(&policy.digest, &system::random_id());
        if let Some(code) = start_in_scope(&command, &unit) {
            return code;
        }
        format!("noscope-{}", system::random_id())
    };
    // WHY a process of its own in front, where no scope's supervisor is: the one that keeps the covers
    // leaves the terminal's session, and the shell must still have a job to wait for.
    if command.in_scope {
        // systemd-run --scope runs this launcher in its own process: its parent is the front.
        system::set_front(std::os::unix::process::parent_id() as libc::pid_t);
    } else {
        match supervisor::in_front() {
            Ok(Some(code)) => return code,
            Ok(None) => {}
            Err(why) => return refuse(&command.program, &why),
        }
    }
    std::env::set_var(SANDBOX_ID, &unit);
    let held = policy.egress_port.is_some_and(super::egress_ports::held);
    let confined = egress_env::confinement(policy.egress_port, policy.internet_closed, guarded, held, helper);
    say_and_set(confined, policy.egress_port);
    match enter(&policy, &command.policy, confined == egress_env::Confinement::Alone, &command.program) {
        Ok(Entered::Exec) => exec(&command.program),
        Ok(Entered::Ended(code)) => code,
        Err(why) => refuse(&command.program, &why),
    }
}

/// N3: an agent whose internet goes through its proxy gets the variables tools read to use it; an
/// agent whose internet is closed is told why — and it IS closed: by the bound agent guard, or by
/// the empty network namespace [`enter`] puts it in (`egress_env::confinement`).
fn say_and_set(confined: egress_env::Confinement, port: Option<u16>) {
    use egress_env::Confinement;
    match confined {
        Confinement::Free => {}
        Confinement::Proxy(port) => {
            for (name, value) in egress_env::variables(port, std::env::var_os("GIT_SSH_COMMAND").is_some()) {
                std::env::set_var(name, value);
            }
        }
        Confinement::Closed => match port {
            Some(port) => eprintln!("blackbox: this agent's internet is closed (its internet-limit proxy on port {port} is not Blackbox's or not running{})",
                                    if super::egress_ports::ipv6_missing() { "; this kernel has no IPv6 and the proxy could not hold its port" } else { "" }),
            None => eprintln!("blackbox: this agent's internet is closed (no internet-limit port was free for it)"),
        },
        Confinement::Alone => {}   // said by `enter` once its network namespace exists (then it is true)
    }
}

/// What [`enter`] leaves the caller to do.
enum Entered {
    /// Exec the program in this process (everything is in place).
    Exec,
    /// A supervisor here saw the program end with this code (the PID-namespace path).
    Ended(i32),
}

/// Starts this launcher again inside a new cgroup scope and supervises it; None when no scope
/// could be made (no systemd-run, no user manager): the caller then goes on without one.
fn start_in_scope(command: &Run, unit: &str) -> Option<i32> {
    let systemd_run = scope::SYSTEMD_RUN.iter().find(|path| std::path::Path::new(path).exists())?;
    let me = std::env::current_exe().ok()?;
    let mut fds = [0; 2];
    // SAFETY: pipe2 fills two descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return None;
    }
    let (read_end, write_end) = (fds[0], fds[1]);
    let inner: Vec<String> = vec![me.to_string_lossy().into_owned(), "run".into(), "--in-scope".into(), "--ready-fd".into(),
                                  write_end.to_string(), "--unit".into(), unit.into(), "--policy".into(), command.policy.clone(), "--".into()];
    let argv_text = scope::systemd_run_argv(systemd_run, unit, &inner);
    let mut words: Vec<CString> = argv_text.iter().filter_map(|word| CString::new(word.as_bytes()).ok()).collect();
    words.extend(command.program.iter().filter_map(|word| CString::new(word.clone().into_vec()).ok()));
    if words.len() != argv_text.len() + command.program.len() {
        return None;
    }
    let argv = supervisor::Argv::new(&words);
    let blocked = supervisor::block();
    // SAFETY: the child only clears close-on-exec, restores the mask and execs (single-threaded).
    let child = unsafe { libc::fork() };
    if child == 0 {
        unsafe {
            libc::close(read_end);
            libc::fcntl(write_end, libc::F_SETFD, 0);
        }
        supervisor::unblock(&blocked);
        argv.exec();
        unsafe { libc::_exit(127) };
    }
    unsafe { libc::close(write_end) };
    if child < 0 {
        unsafe { libc::close(read_end) };
        supervisor::unblock(&blocked);
        return None;
    }
    let mut byte = [0u8; 1];
    // SAFETY: a one-byte read into a local buffer.
    let taken = unsafe { libc::read(read_end, byte.as_mut_ptr().cast(), 1) } == 1;
    unsafe { libc::close(read_end) };
    if taken {
        return Some(supervisor::supervise(child, false));
    }
    let mut status = 0;
    unsafe { libc::waitpid(child, &mut status, 0) };
    supervisor::unblock(&blocked);
    None
}

/// Steps 2–5 of the module doc. Err: the agent is not started. A step that fails for a reason of this
/// machine's own is said on stderr and the rest still holds; one that fails because the machine ran short
/// of something starts no agent either (looked at once, before the program: [`system::ran_short`]).
///
/// The agent gets its own PID namespace on every kernel, with a fresh `/proc`: no process outside is
/// visible, so none can be signalled, traced or read through `/proc/<pid>` — its arguments included,
/// which Landlock's scope (6.12+) does not hide (Debian's and Fedora's `ptrace_scope=0` would otherwise let an
/// agent attach to the person's shell). Process 1 of that namespace is a small init (this
/// launcher, [`supervisor::supervise`] reaping every orphan) — a program run as process 1 would
/// ignore Ctrl-C.
/// *alone*: also a new, empty network namespace (only its own loopback, brought up), for a confined
/// agent whose network rules are not in force (`egress_env::Confinement::Alone`).
fn enter(policy: &Policy, policy_path: &str, alone: bool, program: &[OsString]) -> Result<Entered, String> {
    let ids = Ids::current();
    // Every start, before the plan drops missing places (BB-LINUX-PENDING-7649fb): a closed file the
    // person deleted since the last sync is made again, so its mount has something to cover.
    let home = system::passwd_home(ids.uid);
    if let Some(home) = &home {
        placeholders::make(home, &policy.placeholders, &policy.placeholder_folders);
    }
    let mut mounts = plan::build(policy, &SystemDisk);
    let unseen = unseen(policy);
    mounts.extend(repository_hooks_closed());
    mounts.extend(session_sockets_closed());
    let abi = system::landlock_abi();
    // A PID namespace with a fresh /proc on EVERY kernel (security finding, Linux /proc cmdline):
    // Landlock's scope (6.12+) refuses signals and ptrace outside but not a read of another
    // program's /proc/<pid>/cmdline, which can hold tokens. Below 6.12 it is the only guard.
    let scoped = abi >= probe::SCOPE_ABI;
    // Its own IPC namespace (SysV shared memory, semaphores, POSIX message queues) and UTS namespace
    // (hostname) for EVERY agent (design "Linux default-deny" step 1; L-S-64). Cost, stated: with the
    // display allowed, X11's shared-memory extension (MIT-SHM) can not reach the X server's segments,
    // and Xlib falls back to plain transport (slower drawing; a few old apps print a warning).
    let own_ipc = libc::CLONE_NEWIPC;
    let network = if alone { libc::CLONE_NEWNET } else { 0 };
    system::enter_namespaces(ids, libc::CLONE_NEWNS | network | libc::CLONE_NEWPID | own_ipc | libc::CLONE_NEWUTS)?;
    if alone {
        eprintln!("blackbox: this agent runs with no network but its own: Blackbox's network rules for it are not in force \
                   (no system protection helper, not in time, or no scope); restart the agent once Blackbox's system \
                   protection helper is running to give it its network back under its rules");
        // A socket inherited from the host's network namespace would still reach the internet
        // (review): every descriptor above stderr closes at the agent's exec.
        if let Err(why) = system::close_inherited_on_exec() {
            eprintln!("blackbox: inherited descriptors could not be closed for the agent ({why})");
        }
        if let Err(why) = system::loopback_up() {
            eprintln!("blackbox: the agent's own loopback could not be brought up ({why}); it has no network at all");
        }
    }
    system::make_root_slave()?;
    let started_in = std::env::current_dir().ok();
    let keeps = plan::tmp_keeps(policy.display, &|name: &str| std::env::var(name).ok(),
                                started_in.as_deref().and_then(std::path::Path::to_str));
    let own = std::fs::canonicalize(policy_path).ok().and_then(|path| plan::agent_tmp(path.to_str()?, &policy.digest))
        .ok_or_else(|| format!("{policy_path} is not in a Blackbox sandbox folder"));
    let own_sandbox = own.clone().map(|(sandbox, _)| sandbox).unwrap_or_default();
    let own_tmp = own.clone().and_then(|(sandbox, name)| system::private_folder(&sandbox, plan::AGENT_TMP_FOLDER, &name, plan::TMP, &keeps));
    match own_tmp {
        Ok(lost) if lost.is_empty() => {}
        Ok(lost) => eprintln!("blackbox: {} place(s) of /tmp could not be kept in the agent's own /tmp ({})", lost.len(), lost.join(", ")),
        // WHY not started (review, fail closed): with the shared /tmp the session servers there
        // (tmux, screen, VS Code…) run what the agent sends them, outside every rule.
        Err(why) => {
            eprintln!("blackbox: the agent was not started: its own /tmp could not be made ({why}), and the shared one holds \
                       servers that run commands outside the sandbox");
            return Ok(Entered::Ended(126));
        }
    }
    // The agent's own runtime folder (BB-LINUX-061), made the same way: only what its permissions
    // keep of the person's ([`plan::runtime_keeps`]), so a session server started there AFTER the
    // agent is never reachable. Not started when it can not be made, as for /tmp.
    let env = |name: &str| std::env::var(name).ok();
    if let Some(runtime) = plan::runtime_folder(&env, ids.uid).filter(|path| std::path::Path::new(path).is_dir()) {
        let names: Vec<String> = std::fs::read_dir(&runtime).map(|entries| {
            entries.filter_map(Result::ok).filter_map(|entry| entry.file_name().to_str().map(String::from)).collect()
        }).unwrap_or_default();
        let keeps = plan::runtime_keeps(&runtime, &names, policy.display, policy.devices, &env);
        match own.and_then(|(sandbox, name)| system::private_folder(&sandbox, plan::AGENT_RUN_FOLDER, &name, &runtime, &keeps)) {
            Ok(lost) if lost.is_empty() => {}
            Ok(lost) => eprintln!("blackbox: {} place(s) of the runtime folder could not be kept ({})", lost.len(), lost.join(", ")),
            Err(why) => {
                eprintln!("blackbox: the agent was not started: its own runtime folder could not be made ({why}), and the \
                           shared one holds servers that run commands outside the sandbox");
                return Ok(Entered::Ended(126));
            }
        }
    }
    // Its own /dev/shm (L-S-64): the person's programs' POSIX shared memory is neither read nor
    // poisoned. Not started when it can not be made, as for /tmp: it never shares the person's.
    if let Err(why) = system::private_shm(own_ipc != 0) {
        eprintln!("blackbox: the agent was not started: its own /dev/shm could not be made ({why}), and the shared one \
                   holds other programs' shared memory");
        return Ok(Entered::Ended(126));
    }
    let run = std::env::var(SANDBOX_ID).unwrap_or_default();
    let mut events = cover_events::Log::open(&own_sandbox, &run)?;   // before the covers: they close this folder too
    let unseen = look_again(unseen, &mut mounts, &mut events);
    let places = places_of(&mounts);
    let (watches, names) = covers::watch(&places)?;
    let closed = close_places(&mounts, &unseen, places, policy, &mut events)?;
    let shared = covers::share_mounts();
    stand_on_the_new_mounts(started_in.as_deref());
    let blocked = supervisor::block();
    let Ok((ready, tell)) = system::pipe() else {
        supervisor::unblock(&blocked);
        return Err("pipe".into());
    };
    // SAFETY: single-threaded; each side only makes the calls below.
    let init = unsafe { libc::fork() };
    if init < 0 {
        supervisor::unblock(&blocked);
        return Err(system::fork_failed("fork (PID namespace)"));
    }
    if init > 0 {
        drop(ready);
        let keeper = shared.and_then(|()| {
            covers::Keeper::start(closed, watches, names, home, &policy.placeholders, &policy.placeholder_folders, events)
        });
        return Ok(Entered::Ended(match keeper {
            Ok(keeper) => {
                system::say_ready(&tell);   // and held open: the agent's side sees this process end by it
                let code = supervisor::supervise_and_keep(init, keeper);
                drop(tell);
                code
            }
            // WHY not started: the first file the person saves would stay open to it.
            Err(why) => {
                supervisor::end(init);
                return Err(why);
            }
        }));
    }
    drop((watches, names, tell, events));
    system::die_with_parent();
    // The keeper stands on its own mounts before this side changes /proc and /dev.
    if !system::wait_ready(&ready) {
        unsafe { libc::_exit(126) };
    }
    // Process 1 of the new PID namespace.
    // Below 6.12, WHY refuse rather than run on (security finding, fresh /proc below 6.12): without
    // a fresh /proc the agent still sees every program outside, and `/proc/<pid>/root` of any of the
    // person's own shows every hidden file unmasked (no Landlock scope stops the reads). The plugin
    // reads the probe's `fresh_proc` and does not start agents there where it is false, so this exit
    // only meets a machine that changed since its last probe. On 6.12+ Landlock's scope still
    // refuses signals and ptrace outside, so a /proc that can not be mounted (LXD) leaves only the
    // other programs' arguments readable: said, and the agent runs. (In that case the agent's own
    // pids are its namespace's while /proc is the host's: a read of /proc/<own pid> names another
    // process; signals and ptrace stay refused.)
    if let Err(why) = system::mount_fresh_proc() {
        if scoped {
            eprintln!("blackbox: a fresh /proc could not be mounted ({why}): other programs' arguments stay readable to the agent");
        } else {
            eprintln!("blackbox: the agent was not started: a fresh /proc could not be mounted ({why}), so it would still reach \
                       every program outside the sandbox");
            unsafe { libc::_exit(126) };
        }
    }
    // The kernel's machine-wide /proc files masked and /proc/sys read-only (DOM-006 N29), while the
    // host's /dev/null is still there to cover the files with. WHY not with nested sandboxes allowed
    // (verifier, cycle 8): the kernel mounts a fresh /proc in a nested namespace only when no locked
    // mount covers anything in the /proc it sees, so bubblewrap's `--proc`, rootless Podman and
    // `unshare --mount-proc` (what that permission promises) would all be refused.
    if policy.nested == Switch::Refuse {
        let lost = system::mask_proc();
        if !lost.is_empty() {
            eprintln!("blackbox: {} of the kernel's /proc places could not be masked ({})", lost.len(), lost.join(", "));
        }
    }
    // The agent's own terminal is found by its /dev/pts path FIRST: the minimal /dev covers that path
    // (review, BB-LINUX-075). Then the agent's own minimal /dev (DOM-006 DN-2103): only the devices it
    // needs, never one plugged in later; before the fresh devpts, which mounts onto its pts folder.
    let own_terminal = system::find_own_terminal();
    let names: Vec<String> = std::fs::read_dir("/dev").map(|entries| {
        entries.filter_map(Result::ok).filter_map(|entry| entry.file_name().to_str().map(String::from)).collect()
    }).unwrap_or_default();
    match system::minimal_dev(&dev::kept(&names, policy.devices, policy.docker)) {
        Ok(lost) if lost.is_empty() => {}
        Ok(lost) => eprintln!("blackbox: {} device(s) could not be kept in the agent's /dev ({})", lost.len(), lost.join(", ")),
        Err(why) => eprintln!("blackbox: the agent's own /dev could not be made ({why}): it runs on the host's, with its hide lines"),
    }
    if let Err(why) = system::mount_fresh_devpts(own_terminal) {
        eprintln!("blackbox: a fresh /dev/pts could not be mounted ({why}): the person's other terminals stay reachable to the agent");
    }
    if let Err(why) = lock_and_restrict(ids, abi, policy.nested) {
        eprintln!("blackbox: the sandbox could not be locked ({why})");
        unsafe { libc::_exit(126) };
    }
    system::die_with_parent();   // again: a change of credentials clears it
    if !system::still_open(&ready) {
        unsafe { libc::_exit(NOT_STARTED) };   // the launcher ended in between: no signal will come
    }
    if system::ran_short() {
        let why = "a part of it could not be made, see above";
        eprintln!("{}", refusal(&system::program_name(&program[0]), why, true));
        unsafe { libc::_exit(NOT_STARTED) };
    }
    // SAFETY: as above.
    let program = unsafe { libc::fork() };
    if program == 0 {
        supervisor::unblock(&blocked);
        return Ok(Entered::Exec);
    }
    let code = if program > 0 { supervisor::supervise(program, true) } else { 126 };
    unsafe { libc::_exit(code) }
}

/// The hook folders of the repository the agent starts in, made read-only with the other places
/// (DEC-167, sandbox half: [`plan::repository_git_dir`], [`plan::repository_hook_places`]). A hook
/// folder git has not made yet is made first (an empty folder, as `git init` makes), so the agent
/// can not make it and fill it. Read-only, never hidden: git itself reads the hooks it runs.
fn repository_hooks_closed() -> Vec<plan::Mount> {
    let Some(folder) = std::env::current_dir().ok().and_then(|path| path.to_str().map(String::from)) else { return Vec::new() };
    let kind = |path: &str| plan::Disk::kind(&SystemDisk, path);
    // A .git FILE is a line or two ("gitdir: …"); anything larger is not one.
    let read = |path: &str| std::fs::read_to_string(path).ok().filter(|text| text.len() <= 4096);
    let Some(git_dir) = plan::repository_git_dir(&folder, &kind, &read) else { return Vec::new() };
    let list = |path: &str| plan::Disk::names(&SystemDisk, path);
    // The submodule walk never follows a link (a link under modules could point anywhere).
    let own = |path: &str| std::fs::symlink_metadata(path).ok().and_then(|meta| {
        if meta.file_type().is_symlink() { None } else if meta.is_dir() { Some(plan::Kind::Folder) } else { Some(plan::Kind::Other) }
    });
    plan::repository_hook_places(&git_dir, &own, &list).into_iter().filter_map(|place| {
        let path = std::path::Path::new(&place);
        if !path.exists() && path.parent().is_some_and(std::path::Path::is_dir) {
            let _ = std::fs::create_dir(path);
        }
        path.is_dir().then(|| plan::Mount { action: policy::Action::ReadOnly, path: place, kind: plan::Kind::Folder })
    }).collect()
}

/// The session servers the agent's own environment names (`plan::session_socket_mounts`): hidden
/// only where the path IS a socket or a FIFO (links followed: a socket's own link).
fn session_sockets_closed() -> Vec<plan::Mount> {
    use std::os::unix::fs::FileTypeExt;
    let is_socket = |path: &str| std::fs::metadata(path).is_ok_and(|meta| meta.file_type().is_socket() || meta.file_type().is_fifo());
    plan::session_socket_mounts(&|name: &str| std::env::var(name).ok(), &is_socket)
}

/// Re-enters the folder the launcher was started in, by its path, after step 2's mounts.
///
/// WHY (security review 2026-12-04): a working directory is a position on a MOUNT, not a path.
/// The one inherited from before the binds still stands on the old mount of the home folder, and
/// every mask and read-only bind of step 2 hangs on the new one — so a relative path from it
/// (`../.ssh/id_ed25519`) walked the old mount and met none of them. Looking the path up again
/// lands on the new mounts. A folder that can no longer be entered (it is now hidden) falls back
/// to `/`: the agent never keeps a position outside the sandbox's own view.
fn stand_on_the_new_mounts(started_in: Option<&std::path::Path>) {
    let entered = started_in.is_some_and(|folder| folder.is_absolute() && std::env::set_current_dir(folder).is_ok());
    if !entered && std::env::set_current_dir("/").is_err() {
        eprintln!("blackbox: the sandbox could not re-enter its working folder; relative paths may miss its closed places");
    }
}

/// Step 2's mounts (see [`enter`]), and a cover on every link a place is named through: without one the link
/// itself could be swapped for a file. Err: a place no agent starts without could not be closed. Any other
/// one is said and recorded, and the agent starts with it open.
fn close_places(mounts: &[plan::Mount], unseen: &[(plan::Mount, String)], mut places: Vec<Option<covers::Place>>, policy: &Policy,
                events: &mut cover_events::Log) -> Result<covers::Closed, String> {
    let masks = Masks::create()?;
    let files = masks.files()?;
    let mut failed: Vec<(&plan::Mount, String)> = unseen.iter().map(|(mount, why)| (mount, why.clone())).collect();
    for (index, mount) in mounts.iter().enumerate() {
        // WHY more than once: a program saving the file right now replaces it between two of these calls.
        let mut done = close_place(mount, &masks);
        for _ in 1..CLOSE_TRIES {
            if done.is_ok() || !std::path::Path::new(&mount.path).exists() {
                break;
            }
            done = close_place(mount, &masks);
        }
        if let Err(why) = done {
            places[index] = None;
            // A place that vanished between the plan and its mount needs nothing.
            if std::path::Path::new(&mount.path).exists() {
                failed.push((mount, why));
            }
        }
    }
    for place in places.iter_mut().skip(mounts.len()) {
        let Some(link) = place.as_ref().map(|place| place.path.clone()) else { continue };
        let done = exact::Exact::open(&link).map_err(|why| why.to_string())
            .and_then(|there| system::bind_onto_itself(&there.proc_path()));
        if let Err(why) = done {
            eprintln!("blackbox: WARNING: the link {link} could not be held in place ({why})");
            *place = None;
        }
    }
    masks.finish();
    left_open(&failed, policy, events)?;
    Ok(covers::Closed { places, masks: files })
}

/// The places of *policy* the plan leaves out because the person can not look at them, where the folder that
/// keeps them from view is the person's own: an agent, as the person, could open that folder and reach them.
/// Each with why. A folder of another user's (root's 0700 service folders) keeps the agent out as well. Asked
/// BEFORE the namespaces: inside its own user namespace the launcher sees through the person's folders.
fn unseen(policy: &Policy) -> Vec<(plan::Mount, String)> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    policy.entries.iter().filter_map(|entry| {
        let policy::Target::Path(path) = &entry.target else { return None };
        let refused = std::fs::symlink_metadata(path).err()?.raw_os_error() == Some(libc::EACCES);
        let shut = refused.then(|| std::path::Path::new(path).ancestors().skip(1).collect::<Vec<_>>())?.into_iter().rev()
            .find(|folder| std::fs::metadata(folder).is_ok_and(|meta| meta.is_dir() && meta.uid() == uid && meta.mode() & 0o100 == 0))?;
        let why = format!("it can not be looked at: you closed the folder {} with its mode, and an agent could open it again", shut.display());
        Some((plan::Mount { action: entry.action, path: path.clone(), kind: plan::Kind::Other }, why))
    }).collect()
}

/// Splits *unseen* once inside the namespaces, where the launcher can look at them: the ones there to close
/// join *mounts* (each with its kind), one that is not there is recorded, the others stay unseen, with why.
fn look_again(unseen: Vec<(plan::Mount, String)>, mounts: &mut Vec<plan::Mount>, events: &mut cover_events::Log) -> Vec<(plan::Mount, String)> {
    unseen.into_iter().filter_map(|(mount, why)| match std::fs::metadata(&mount.path) {
        Ok(meta) => {
            mounts.push(plan::Mount { kind: if meta.is_dir() { plan::Kind::Folder } else { plan::Kind::Other }, ..mount });
            None
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // Nothing to close, but said: the plan could not see it.
            events.write(&cover_events::Event { outcome: cover_events::Outcome::Absent, ..cover_events::Event::of(&mount.path, mount.action) });
            None
        }
        Err(_) => Some((mount, why)),
    }).collect()
}

/// How often one place is tried at the start before the kernel's refusal is believed.
const CLOSE_TRIES: usize = 50;

fn close_place(mount: &plan::Mount, masks: &Masks) -> Result<(), String> {
    match mount.action {
        policy::Action::Hide => masks.cover(&mount.path, mount.kind),
        policy::Action::ReadOnly => system::bind_self(&mount.path).and_then(|()| system::remount_read_only(&mount.path)),
        policy::Action::Pin => system::bind_self(&mount.path),
        // Writable again under its read-only parent; when the remount fails it stays read-only, the safe
        // side (the agent loses writes there, never a closed place).
        policy::Action::PinWritable => system::bind_self(&mount.path).map(|()| {
            if let Err(why) = system::remount_writable(&mount.path) {
                eprintln!("blackbox: {} stays read-only in the sandbox ({why})", mount.path);
            }
        }),
    }
}

/// Where each mount of the plan really is, one entry per mount and no path twice (the strongest action
/// kept), then every link the policy names a place through.
fn places_of(mounts: &[plan::Mount]) -> Vec<Option<covers::Place>> {
    let mut places: Vec<Option<covers::Place>> = Vec::new();
    let mut links = std::collections::BTreeSet::new();
    for mount in mounts {
        let place = covers::place_of(mount);
        let twin = place.as_ref().and_then(|new| places.iter().position(|old| old.as_ref().is_some_and(|old| old.path == new.path)));
        match (twin, &place) {
            (Some(twin), Some(new)) => {
                if let Some(old) = places[twin].as_mut() {
                    old.action = old.action.max(new.action);
                }
                places.push(None);
            }
            _ => places.push(place),
        }
        links.extend(covers::links_on(&mount.path));
    }
    places.extend(links.into_iter().map(|path| Some(covers::Place { path, action: policy::Action::Pin, link: true })));
    places
}

/// What the places in *failed* (each with why it could not be closed) mean for the start; each is recorded.
fn left_open(failed: &[(&plan::Mount, String)], policy: &Policy, events: &mut cover_events::Log) -> Result<(), String> {
    use cover_events::Outcome;
    let mut refused = None;
    for (mount, why) in failed {
        let outcome = if policy.accept_open.contains(&mount.path) {
            Outcome::AcceptedOpen
        } else if plan::names(&policy.must_close, &mount.path) {
            Outcome::NotStarted
        } else {
            Outcome::LeftOpen
        };
        events.write(&cover_events::Event { outcome, ..cover_events::Event::of(&mount.path, mount.action) });
        match outcome {
            Outcome::NotStarted => { refused.get_or_insert_with(|| must_close_words(&mount.path, why)); }
            Outcome::AcceptedOpen => eprintln!("blackbox: {} stays open to this agent, as you accepted", mount.path),
            _ => eprintln!("blackbox: WARNING: {} could not be closed to this agent ({why}): it runs with that place open; the rest of \
                            the sandbox holds", mount.path),
        }
    }
    refused.map_or(Ok(()), Err)
}

/// Why no agent starts with *path* open, and the way out on a machine where it can not be closed.
fn must_close_words(path: &str, why: &str) -> String {
    format!("{path} could not be closed to it ({why}), and it is one of the places an agent must never reach: Blackbox's own files, \
             an agent's hooks and settings, or something you protect. If this computer can not close it, you can accept that for this \
             one place on File Shield's page in Blackbox's dashboard; Blackbox asks you to approve it")
}

/// Steps 3–5: the nested namespace that locks the mounts, no new privileges, Landlock's scopes
/// (ABI 6+), the seccomp filter, no capabilities.
fn lock_and_restrict(ids: Ids, abi: i64, nested: Switch) -> Result<(), String> {
    system::enter_namespaces(ids, libc::CLONE_NEWNS)?;
    system::no_new_privileges()?;
    if abi >= probe::SCOPE_ABI {
        system::landlock_scope(abi)?;
    }
    if system::seccomp_available() {
        // Design step 3 (the founder's decision after the census, 2026-12-13): calls off the
        // allow-list are refused (EPERM), clone3 answers ENOSYS, compat and unknown arches refused.
        system::install_filter(&filter::program_for(filter::OffList::Refuse, nested))?;
    }
    system::drop_capabilities()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(text: &[&str]) -> Vec<OsString> {
        text.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_run_command_line_reads_its_options_and_keeps_the_program_as_given() {
        let run = parse_run(&words(&["--in-scope", "--ready-fd", "5", "--unit", "u.scope", "--policy", "/p", "--", "claude", "--", "-x"])).unwrap();
        assert_eq!(run, Run { policy: "/p".into(), in_scope: true, ready_fd: Some(5), unit: "u.scope".into(),
                              program: words(&["claude", "--", "-x"]) });
    }

    #[test]
    fn a_refusal_names_the_program_the_reason_and_a_next_step() {
        let short = refusal("codex", "fork: Resource temporarily unavailable", true);
        assert!(short.starts_with("blackbox: codex was not started") && short.contains("Resource temporarily") && short.contains("Close programs"), "{short}");
        assert!(refusal("codex", "x", false).contains("File Shield"));
    }

    #[test]
    fn a_broken_command_line_is_refused() {
        for bad in [&["--policy", "/p"][..], &["--policy"], &["--", "claude"], &["--bogus", "--policy", "/p", "--", "x"],
                    &["--ready-fd", "x", "--policy", "/p", "--", "x"]] {
            assert_eq!(parse_run(&words(bad)), None, "{bad:?}");
        }
    }
}
