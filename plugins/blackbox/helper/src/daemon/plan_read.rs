//! The main loop's plan read, on a thread of its own, so a stop never waits on it (BB-LINUX-126).
//!
//! WHY: a plan read can wait up to `PLAN_TIMEOUT` (120 s) on a dashboard that is slow to build the
//! plan (measured on a Linux test droplet after an install, while the threat graph loads: 12 s to
//! over 130 s). The main loop checked for a stop only between passes, so a SIGTERM waited for the
//! read: an upgrade's install step gave up on its 10 s `systemctl` call and kept the old helper, and
//! past systemd's 90 s stop timeout the helper was SIGKILLed before its own stop could put DNS
//! back, leaving the machine's DNS on a resolver that was gone.
//!
//! [`read_or_stop`] runs the read on a named thread and waits for it while watching for the stop.
//! On a stop it answers None at once and the read is left to end with the process. A read that
//! comes back after the stop was asked is not handed on either, so nothing is applied once
//! stopping has begun.
//!
//! Usage:
//!
//! ```text
//! let reader = helper.clone();
//! if let Some(read) = read_or_stop(move || reader.read_plan(), || STOPPING.load(Ordering::SeqCst)) {
//!     helper.take_plan(read);
//! }
//! ```

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// How often the wait looks at the stop flag. A stop is acted on within this.
pub const STOP_POLL: Duration = Duration::from_millis(200);

/// How many plan reads in a row may die (a panic, no thread for it) before the helper exits for its
/// service to restart it. WHY exit: a read that panics while it holds the link's lock poisons it, and
/// every later read then dies at once; without this the helper would go on with no plan reads at all
/// and nothing said. A restart (systemd `Restart=always`, launchd `KeepAlive`) starts from the saved
/// plan with a fresh lock. WHY two, not one: one death may be a single bad answer.
pub const DEATHS_BEFORE_EXIT: u32 = 2;

/// What became of one plan read.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome<T> {
    /// The read's answer, to apply.
    Answered(T),
    /// A stop was asked before (or while) it came back: nothing is applied.
    Stopped,
    /// The read's thread died (a panic), or no thread could be started for it.
    Died,
}

/// Counts plan reads that died in a row: [`ReaderDeaths::note`] says when the helper must exit.
#[derive(Debug, Default)]
pub struct ReaderDeaths {
    in_a_row: u32,
}

impl ReaderDeaths {
    /// Notes how *read* ended: true when [`DEATHS_BEFORE_EXIT`] reads in a row have died.
    pub fn note<T>(&mut self, read: &Outcome<T>) -> bool {
        self.in_a_row = if matches!(read, Outcome::Died) { self.in_a_row + 1 } else { 0 };
        if self.in_a_row >= DEATHS_BEFORE_EXIT {
            eprintln!("blackbox-netd: the plan reader died {} times in a row; exiting so the service restarts the helper", self.in_a_row);
            return true;
        }
        false
    }
}

/// Runs *read* on its own thread and waits for it, looking at *stopping* every [`STOP_POLL`].
pub fn read_or_stop<T: Send + 'static>(read: impl FnOnce() -> T + Send + 'static, stopping: impl Fn() -> bool) -> Outcome<T> {
    let (answer, answered) = mpsc::channel();
    let started = thread::Builder::new().name("blackbox-netd-plan".into()).spawn(move || {
        let _ = answer.send(read());   // the waiter may be gone (a stop): nothing to hand it to
    });
    if started.is_err() {
        return Outcome::Died;   // no thread for the read: counted like a death, so a lasting failure is seen
    }
    loop {
        match answered.recv_timeout(STOP_POLL) {
            Ok(value) => return if stopping() { Outcome::Stopped } else { Outcome::Answered(value) },
            Err(mpsc::RecvTimeoutError::Timeout) if stopping() => return Outcome::Stopped,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Outcome::Died,   // the read's thread panicked
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    /// A real blocking read on a real socket: a server that accepts and never answers, as a
    /// dashboard busy building the plan does. The read would wait out its whole timeout.
    fn a_read_that_never_answers(timeout: Duration) -> impl FnOnce() -> usize + Send + 'static {
        let server = TcpListener::bind("127.0.0.1:0").expect("a local port");
        let address = server.local_addr().unwrap();
        move || {
            let _server = server;   // kept open, never answered
            let mut stream = TcpStream::connect(address).expect("connect");
            stream.set_read_timeout(Some(timeout)).unwrap();
            let mut buffer = [0u8; 16];
            stream.read(&mut buffer).unwrap_or(0)
        }
    }

    fn stop_after(after: Duration) -> Arc<AtomicBool> {
        let flag = Arc::new(AtomicBool::new(false));
        let set = flag.clone();
        thread::spawn(move || {
            thread::sleep(after);
            set.store(true, Ordering::SeqCst);
        });
        flag
    }

    #[test]
    fn a_stop_during_a_read_that_never_answers_is_acted_on_at_once() {
        let stopping = stop_after(Duration::from_millis(300));
        let started = Instant::now();
        let read = read_or_stop(a_read_that_never_answers(Duration::from_secs(8)), move || stopping.load(Ordering::SeqCst));
        assert_eq!(read, Outcome::Stopped);
        assert!(started.elapsed() < Duration::from_secs(3), "the stop waited {:?} for the read", started.elapsed());
    }

    #[test]
    fn a_read_that_answers_is_handed_on() {
        assert_eq!(read_or_stop(|| 7, || false), Outcome::Answered(7));
    }

    /// Nothing is applied once stopping has begun: a read that ends after the stop was asked is
    /// dropped, never handed on.
    #[test]
    fn a_read_that_ends_after_the_stop_was_asked_is_not_handed_on() {
        let stopping = Arc::new(AtomicBool::new(false));
        let set = stopping.clone();
        let read = read_or_stop(move || { set.store(true, Ordering::SeqCst); 7 }, move || stopping.load(Ordering::SeqCst));
        assert_eq!(read, Outcome::Stopped);
    }

    #[test]
    fn a_read_whose_thread_dies_is_told_apart_and_the_wait_ends() {
        let read: Outcome<u8> = read_or_stop(|| panic!("the read failed"), || false);
        assert_eq!(read, Outcome::Died);
    }

    /// The case review asked about: a read that panics while it holds the link's lock poisons it, so
    /// every later read dies at once. Two deaths in a row end the helper (its service restarts it).
    #[test]
    fn a_reader_that_poisons_its_lock_makes_the_helper_exit_after_two_deaths() {
        use std::sync::Mutex;
        let link = Arc::new(Mutex::new(0u8));
        let mut deaths = ReaderDeaths::default();
        let held = link.clone();
        let first: Outcome<u8> = read_or_stop(move || { let _guard = held.lock().unwrap(); panic!("a bad answer") }, || false);
        assert!(!deaths.note(&first), "one death: the next pass reads again");
        let poisoned = link.clone();
        let second: Outcome<u8> = read_or_stop(move || *poisoned.lock().unwrap(), || false);
        assert_eq!(second, Outcome::Died, "the lock stays poisoned");
        assert!(deaths.note(&second), "two in a row: exit so the service restarts the helper");
    }

    #[test]
    fn a_read_that_answers_or_stops_starts_the_count_again() {
        let mut deaths = ReaderDeaths::default();
        assert!(!deaths.note(&Outcome::<u8>::Died));
        assert!(!deaths.note(&Outcome::Answered(1u8)));
        assert!(!deaths.note(&Outcome::<u8>::Died), "not two in a row");
        assert!(!deaths.note(&Outcome::<u8>::Stopped));
        assert!(!deaths.note(&Outcome::<u8>::Died));
        assert!(deaths.note(&Outcome::<u8>::Died));
    }
}
