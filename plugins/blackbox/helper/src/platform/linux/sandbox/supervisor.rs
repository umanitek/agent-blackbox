//! The supervisor: a process that starts one child and stays until it ends, so the person's
//! terminal (or the agent host) sees the child's exit code and can stop it.
//!
//! Signals: the ones a terminal sends to its whole foreground process group (Ctrl-C's `SIGINT`,
//! `SIGQUIT`) already reach the child, so the supervisor only waits through them — forwarding them
//! would deliver each twice (two Ctrl-Cs make some agents quit). The ones sent to the supervisor
//! alone (`SIGTERM`, `SIGHUP`, `SIGUSR1`, `SIGUSR2`) are passed on. The child's exit code is the
//! supervisor's; a child killed by a signal answers `128 + signal`, as a shell does.
//!
//! Signals are blocked BEFORE the fork (none is lost between fork and wait) and unblocked in the
//! child before it execs.

use std::ffi::CString;

/// The signals the supervisor waits on.
const HANDLED: [libc::c_int; 7] = [libc::SIGCHLD, libc::SIGTERM, libc::SIGHUP, libc::SIGUSR1, libc::SIGUSR2, libc::SIGINT, libc::SIGQUIT];
/// The ones it passes on to the child.
const FORWARDED: [libc::c_int; 4] = [libc::SIGTERM, libc::SIGHUP, libc::SIGUSR1, libc::SIGUSR2];

/// The signal mask in force before [`block`].
pub struct Blocked(libc::sigset_t);

fn handled_set() -> libc::sigset_t {
    // SAFETY: sigemptyset / sigaddset fill the zeroed set.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for signal in HANDLED {
            libc::sigaddset(&mut set, signal);
        }
        set
    }
}

/// Blocks the handled signals; answers the mask to put back.
pub fn block() -> Blocked {
    let set = handled_set();
    // SAFETY: sigprocmask with valid sets.
    unsafe {
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigprocmask(libc::SIG_BLOCK, &set, &mut old);
        Blocked(old)
    }
}

/// Puts the mask back (in a child before exec, or when no child was started).
pub fn unblock(blocked: &Blocked) {
    // SAFETY: restores a mask sigprocmask answered.
    unsafe { libc::sigprocmask(libc::SIG_SETMASK, &blocked.0, std::ptr::null_mut()) };
}

/// A wait status as an exit code (`128 + signal` for a killed child).
pub fn exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}

/// Waits for *child* (signals blocked by [`block`]), passing on the forwarded signals; answers its
/// exit code. With *reap_all* (process 1 of a PID namespace) every other ended process is reaped too;
/// without it, a child that was stopped is made to go on at once: the launcher inside the scope must not
/// stand still while its agent runs.
pub fn supervise(child: libc::pid_t, reap_all: bool) -> i32 {
    let set = handled_set();
    loop {
        // SAFETY: sigwaitinfo fills the zeroed info for a signal in the blocked set.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let signal = unsafe { libc::sigwaitinfo(&set, &mut info) };
        if signal == libc::SIGCHLD || signal < 0 {
            loop {
                let mut status = 0;
                let (target, also) = if reap_all { (-1, 0) } else { (child, libc::WUNTRACED) };
                // SAFETY: waitpid with a valid status pointer.
                let ended = unsafe { libc::waitpid(target, &mut status, libc::WNOHANG | also) };
                if ended == child && libc::WIFSTOPPED(status) {
                    // SAFETY: kill with a pid this process started and has not reaped.
                    unsafe { libc::kill(child, libc::SIGCONT) };
                    continue;
                }
                if ended == child {
                    return exit_code(status);
                }
                if ended <= 0 {
                    break;
                }
            }
        } else if FORWARDED.contains(&signal) {
            // SAFETY: kill with a pid this process started.
            unsafe { libc::kill(child, signal) };
        }
    }
}

/// Forks; this process stays in front, the child goes on (None). Answers, in front, the child's exit code.
pub fn in_front() -> Result<Option<i32>, String> {
    let blocked = block();
    // SAFETY: getpid has no preconditions; single-threaded fork, the child only restores the mask and goes on.
    super::system::set_front(unsafe { libc::getpid() });
    let child = unsafe { libc::fork() };
    if child > 0 {
        return Ok(Some(supervise(child, false)));
    }
    let failed = (child < 0).then(|| super::system::fork_failed("fork"));
    unblock(&blocked);
    failed.map_or(Ok(None), Err)
}

/// Ends the PID namespace whose process 1 is *child*, and waits for it.
pub fn end(child: libc::pid_t) {
    let mut status = 0;
    // SAFETY: a child this process started and has not reaped; its end ends its whole PID namespace.
    unsafe {
        libc::kill(child, libc::SIGKILL);
        libc::waitpid(child, &mut status, 0);
    }
}

/// Ends the agent whose process 1 is *child*, saying *why*; answers the launcher's exit code.
pub fn stop(child: libc::pid_t, why: &str) -> i32 {
    end(child);
    eprintln!("\nblackbox: the agent was stopped: Blackbox could not close a protected place again ({why}). Start the agent \
               again to go on; Blackbox's File Shield page shows what happened.");
    126
}

/// [`supervise`] for the launcher's process outside the agent, which also keeps the covers on: the
/// signals come through a descriptor (`signalfd`), so one `poll` waits for them and for the kernel's
/// reports. The covers are looked at first, whatever woke it. A cover that can not be put back ends the
/// agent: it must not go on with a closed place open.
pub fn supervise_and_keep(child: libc::pid_t, mut keeper: super::covers::Keeper) -> i32 {
    let set = handled_set();
    // SAFETY: signalfd on a valid set; the descriptor lives as long as this process.
    let signals = unsafe { libc::signalfd(-1, &set, libc::SFD_CLOEXEC | libc::SFD_NONBLOCK) };
    if signals < 0 {
        return stop(child, "the launcher could not wait for the kernel's reports");
    }
    loop {
        if let Err(why) = keeper.check() {
            return stop(child, &why);
        }
        // SAFETY: waitpid with a valid status pointer; each poll entry is a descriptor kept open.
        let mut status = 0;
        if unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) } == child {
            return exit_code(status);
        }
        let (on, most) = keeper.waits();
        let mut waits: Vec<libc::pollfd> = std::iter::once((signals, libc::POLLIN)).chain(on)
            .map(|(fd, events)| libc::pollfd { fd, events, revents: 0 }).collect();
        let most = most.map_or(-1, |most| most.as_millis().min(60_000) as i32 + i32::from(most.subsec_micros() % 1000 != 0));
        unsafe { libc::poll(waits.as_mut_ptr(), waits.len() as libc::nfds_t, most) };
        loop {
            // SAFETY: reads whole structs into a zeroed one; nothing to read answers less.
            let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
            let size = std::mem::size_of::<libc::signalfd_siginfo>();
            if unsafe { libc::read(signals, (&raw mut info).cast(), size) } != size as isize {
                break;
            }
            let signal = info.ssi_signo as libc::c_int;
            if FORWARDED.contains(&signal) {
                // SAFETY: kill with a pid this process started and has not reaped.
                unsafe { libc::kill(child, signal) };
            }
        }
    }
}

/// A NUL-terminated argv, made BEFORE a fork (the child then only calls `execv`).
pub struct Argv {
    _owned: Vec<CString>,
    pointers: Vec<*const libc::c_char>,
}

impl Argv {
    pub fn new(words: &[CString]) -> Argv {
        let owned = words.to_vec();
        let mut pointers: Vec<*const libc::c_char> = owned.iter().map(|word| word.as_ptr()).collect();
        pointers.push(std::ptr::null());
        Argv { _owned: owned, pointers }
    }

    /// `execv` of argv[0] with this argv; only returns when it failed.
    pub fn exec(&self) {
        // SAFETY: pointers are NUL-terminated strings owned by self, the list ends with null.
        unsafe { libc::execv(self.pointers[0], self.pointers.as_ptr()) };
    }
}
