//! What the launcher says about a lost cover ([`super::covers`]): one small JSON file per event in the
//! Blackbox home's sandbox folder, which the plugin reads, records and removes
//! (`shields/files/sandbox/platform/linux/cover_events/` — the format's other half, held equal by
//! `fixtures/cover_events.json`). The folder is opened before the sandbox is entered and is read-only
//! to the agent. Each file is written under a hidden name and then renamed: a reader never sees half.
//!
//! ```text
//! {"version":1,"at":1797500000,"run":"blackbox-agent-….scope","place":"/home/me/.bashrc",
//!  "cover":"read-only","open_ms":1,"result":"closed","content":"as-left","held":[{"pid":7,"program":"node"}]}
//! ```
//!
//! `content` says what happened to the file while it was open ([`super::watches::Content`]): `as-left`,
//! `opened`, `changed` or `could-not-tell` (null: no cover was put back).
//! `open_ms` is the MOST it can have been open (null: not known); `result` is an [`Outcome`]; `held` names the agent's programs that still
//! had the place open afterwards in a way its cover forbids.

use std::ffi::CString;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use super::policy::Action;

/// The folder of the events, below the Blackbox home's sandbox folder.
pub const FOLDER: &str = "cover-events";
/// Ordinary events one launch writes at most; one that names a held place or a stop is always written.
const MAX_ORDINARY: usize = 200;

/// One program of the agent that had a place open.
#[derive(Debug, Clone, PartialEq)]
pub struct Holder {
    pub pid: u32,
    pub program: String,
}

/// One lost cover.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub place: String,
    pub action: Action,
    pub open_ms: Option<u64>,
    pub outcome: Outcome,
    /// What happened to the place while it was open (None: it was not covered again).
    pub content: Option<super::watches::Content>,
    pub held: Vec<Holder>,
}

impl Event {
    /// A cover lost and put back at *place*, the rest not known yet.
    pub fn of(place: &str, action: Action) -> Event {
        Event { place: place.to_string(), action, open_ms: None, outcome: Outcome::Closed, content: None, held: Vec::new() }
    }
}

/// What became of the place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Its cover was lost and put back.
    Closed,
    /// Its cover could not be put back: the agent was ended.
    Stopped,
    /// It could not be closed at the start and the agent may not start without it.
    NotStarted,
    /// It could not be closed at the start: the agent runs with it open.
    LeftOpen,
    /// It was not there when the agent started, although the person could not tell from outside.
    Absent,
    /// The same, and the person accepted it.
    AcceptedOpen,
}

impl Outcome {
    fn word(self) -> &'static str {
        match self {
            Outcome::Closed => "closed",
            Outcome::Stopped => "stopped",
            Outcome::NotStarted => "not-started",
            Outcome::LeftOpen => "left-open",
            Outcome::Absent => "absent",
            Outcome::AcceptedOpen => "accepted-open",
        }
    }
}

/// The JSON of *event*, as the plugin reads it.
pub fn json(event: &Event, at: u64, run: &str) -> String {
    let cover = match event.action {
        Action::Hide => "hidden",
        Action::ReadOnly => "read-only",
        Action::Pin | Action::PinWritable => "pinned",
    };
    let held: Vec<_> = event.held.iter().map(|one| serde_json::json!({"pid": one.pid, "program": one.program})).collect();
    serde_json::json!({"version": 1, "at": at, "run": run, "place": event.place, "cover": cover, "open_ms": event.open_ms,
                       "result": event.outcome.word(), "held": held,
                       "content": event.content.map(super::watches::Content::word)}).to_string()
}

/// Writes this launch's events.
pub struct Log {
    folder: OwnedFd,
    run: String,
    written: usize,
}

impl Log {
    /// Opens (making it when missing) the events' folder in *sandbox*, the Blackbox home's sandbox folder.
    pub fn open(sandbox: &str, run: &str) -> Result<Log, String> {
        Ok(Log { folder: super::system::own_folder(sandbox, FOLDER)?, run: run.to_string(), written: 0 })
    }

    pub fn write(&mut self, event: &Event) {
        let ordinary = event.outcome == Outcome::Closed && event.held.is_empty();
        self.written += 1;
        if ordinary && self.written > MAX_ORDINARY {
            return;
        }
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_secs());
        let name = format!("{at}-{}-{}", std::process::id(), self.written);
        if let Err(why) = self.put(&name, &json(event, at, &self.run)) {
            eprintln!("blackbox: a lost sandbox cover of {} could not be recorded ({why})", event.place);
        }
    }

    fn put(&self, name: &str, text: &str) -> Result<(), String> {
        let path = |name: String| CString::new(name).map_err(|_| "a NUL in its name".to_string());
        let (hidden, shown) = (path(format!(".{name}"))?, path(format!("{name}.json"))?);
        let failed = |_| std::io::Error::last_os_error().to_string();
        let at = self.folder.as_raw_fd();
        // SAFETY: *at() calls on a folder this owns and NUL-terminated names; the file is owned by `file`.
        let fd = unsafe { libc::openat(at, hidden.as_ptr(), libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600) };
        if fd < 0 {
            return Err(failed(()));
        }
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        file.write_all(text.as_bytes()).map_err(|error| error.to_string())?;
        if unsafe { libc::renameat(at, hidden.as_ptr(), at, shown.as_ptr()) } != 0 {
            return Err(failed(()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::watches::Content;

    #[test]
    fn an_event_is_written_as_the_plugin_reads_it() {
        // The same file the plugin's own test reads (LES-137).
        let wanted: serde_json::Value = serde_json::from_str(include_str!("../fixtures/cover_events.json")).unwrap();
        let held = vec![Holder { pid: 7, program: "node".into() }];
        let of = |place: &str, action| Event::of(&format!("/home/me/{place}"), action);
        let events = [
            Event { open_ms: Some(1), content: Some(Content::AsLeft), ..of(".bashrc", Action::ReadOnly) },
            Event { content: Some(Content::Changed), held, ..of(".hermes/.env", Action::Hide) },
            Event { open_ms: Some(3), outcome: Outcome::Stopped, ..of("Documents", Action::Pin) },
            Event { outcome: Outcome::NotStarted, ..of(".hermes/config.yaml", Action::ReadOnly) },
            Event { outcome: Outcome::LeftOpen, ..of(".bash_history", Action::Hide) },
            Event { outcome: Outcome::AcceptedOpen, ..of("odd", Action::Hide) },
        ];
        let written: Vec<serde_json::Value> = events.iter()
            .map(|event| serde_json::from_str(&json(event, 1_797_500_000, "blackbox-agent-x.scope")).unwrap()).collect();
        assert_eq!(serde_json::Value::from(written), wanted);
    }
}
