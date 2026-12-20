//! What the kernel reports about the covered places (inotify), for [`super::covers`]:
//!
//! * [`Watches`] sits on each place ITSELF and on the folders above it: moved, deleted, its link count
//!   changed. It wakes the launcher, and only a program outside the agent can make it speak.
//! * [`Names`] sits on the folder each place is in and tells what happened to its NAME, opening included.
//!   It is read after a cover is back, to say what happened to the place while it was open ([`Names::content`]):
//!   only the replacement, an open, a write or another change of the name, or that it can not be told. It is drained at most once a second, so a busy folder costs
//!   little, and a queue that ran over answers "can not tell".

use std::collections::{BTreeSet, HashMap};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::{Duration, Instant};

use super::system;

pub const ON_ITSELF: u32 = libc::IN_MOVE_SELF | libc::IN_DELETE_SELF | libc::IN_ATTRIB;
pub const ON_NEW_NAMES: u32 = libc::IN_CREATE | libc::IN_MOVED_TO;
const ON_NAMES: u32 = libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO | libc::IN_OPEN | libc::IN_MODIFY | libc::IN_CLOSE_WRITE;
/// How seldom [`Names`] is read while nothing is lost.
const DRAIN_EVERY: Duration = Duration::from_secs(1);

/// One event: the watch, what happened, and the name in a watched folder ("" for the watched thing itself).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub watch: i32,
    pub what: u32,
    pub name: Vec<u8>,
}

/// The events in what inotify wrote (`struct inotify_event`: wd, mask, cookie, len, then a padded name).
fn events_in(mut bytes: &[u8]) -> Vec<Event> {
    let number = |bytes: &[u8], at: usize| u32::from_ne_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    let mut found = Vec::new();
    while bytes.len() >= 16 {
        let size = 16 + number(bytes, 12) as usize;
        let Some(name) = bytes.get(16..size) else { break };
        let end = name.iter().position(|byte| *byte == 0).unwrap_or(name.len());
        found.push(Event { watch: number(bytes, 0) as i32, what: number(bytes, 4), name: name[..end].to_vec() });
        bytes = &bytes[size..];
    }
    found
}

/// One inotify instance.
struct Inotify(OwnedFd);

impl Inotify {
    /// None when the machine has none left (noted: [`system::ran_short`]).
    fn new() -> Option<Inotify> {
        // SAFETY: inotify_init1 takes flags and answers a descriptor this owns.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if fd < 0 {
            system::note_last_error();
            return None;
        }
        Some(Inotify(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Watches what is at *path*. IN_MASK_ADD: one file has one watch, and two reasons to watch it must not
    /// undo each other.
    fn add(&self, path: &str, events: u32) -> std::io::Result<i32> {
        let path = CString::new(path)?;
        // SAFETY: a descriptor this owns and a NUL-terminated path.
        let watch = unsafe { libc::inotify_add_watch(self.0.as_raw_fd(), path.as_ptr(), events | libc::IN_MASK_ADD) };
        if watch < 0 {
            let why = std::io::Error::last_os_error();
            system::note_short(&why);
            return Err(why);
        }
        Ok(watch)
    }

    /// What was reported since, at most one buffer.
    fn read(&self) -> Vec<Event> {
        let mut buffer = [0u8; 16 * 1024];
        // SAFETY: reads into a local buffer of the size given.
        let size = unsafe { libc::read(self.0.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        events_in(&buffer[..size.max(0) as usize])
    }
}

/// Every folder above *path*, below `/`, nearest first.
pub fn folders_above(path: &str) -> impl Iterator<Item = &str> {
    Path::new(path).ancestors().skip(1).filter_map(Path::to_str).filter(|folder| *folder != "/")
}

/// The watches on the places themselves (see the module doc).
pub struct Watches {
    inotify: Inotify,
    /// The places (by index) each watch stands for; a folder above one stands for none.
    of: HashMap<i32, Vec<usize>>,
    /// What was reported and no check has looked at yet.
    unread: Vec<Event>,
    /// False once a place, or the folder it is in, could not be watched: it is then looked at by the clock.
    pub complete: bool,
}

impl Watches {
    /// Watches every path of *places* (None: not kept) and every folder above one. Err: the machine has no
    /// watches left.
    pub fn new(places: &[Option<String>]) -> Result<Watches, String> {
        let none_left = || "this computer has no file watches left".to_string();
        let mut watches = Watches { inotify: Inotify::new().ok_or_else(none_left)?, of: HashMap::new(), unread: Vec::new(), complete: true };
        let mut above = BTreeSet::new();
        for (index, path) in places.iter().enumerate().filter_map(|(index, path)| Some((index, path.as_ref()?))) {
            watches.place(path, path, index);
            above.extend(folders_above(path));
        }
        for folder in above {
            watches.add(folder, ON_ITSELF);
        }
        if system::ran_short() { Err(none_left()) } else { Ok(watches) }
    }

    /// Watches place *index* through *at* (its path, or the stage that holds the same file).
    pub fn place(&mut self, at: &str, path: &str, index: usize) -> Option<i32> {
        let watch = match self.inotify.add(at, ON_ITSELF | libc::IN_DONT_FOLLOW) {
            Ok(watch) => watch,
            // WHY the folder then: a watch needs the right to read (a service of root's has its socket
            // here), and a new file at that name is a new name in its folder.
            Err(why) if why.raw_os_error() == Some(libc::EACCES) => self.add(folders_above(path).next()?, ON_ITSELF | ON_NEW_NAMES)?,
            Err(why) => {
                self.complete &= why.raw_os_error() == Some(libc::ENOENT);
                return None;
            }
        };
        let places = self.of.entry(watch).or_default();
        if !places.contains(&index) {
            places.push(index);
        }
        Some(watch)
    }

    pub fn add(&mut self, folder: &str, events: u32) -> Option<i32> {
        match self.inotify.add(folder, events) {
            Ok(watch) => Some(watch),
            Err(why) => {
                self.complete &= matches!(why.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR));
                None
            }
        }
    }

    pub fn fd(&self) -> RawFd {
        self.inotify.0.as_raw_fd()
    }

    pub fn read(&mut self) {
        self.unread.extend(self.inotify.read());
    }

    pub fn has_unread(&self) -> bool {
        !self.unread.is_empty()
    }

    /// The places reported since the last call, in the plan's order (outer folders first).
    pub fn take(&mut self) -> BTreeSet<usize> {
        std::mem::take(&mut self.unread).iter().filter_map(|event| self.of.get(&event.watch)).flatten().copied().collect()
    }

    /// Whether what *watch* sits on was moved, in what was read and not taken.
    pub fn moved(&self, watch: i32) -> bool {
        self.unread.iter().any(|event| event.watch == watch && event.what & libc::IN_MOVE_SELF != 0)
    }
}

/// What happened to the places' names (see the module doc).
pub struct Names {
    inotify: Inotify,
    /// Each folder's watch, and the places in it by name.
    of: HashMap<i32, HashMap<Vec<u8>, Vec<usize>>>,
    happened: HashMap<usize, Vec<u32>>,
    ran_over: bool,
    drained: Instant,
}

impl Names {
    /// None where the machine has no watches left (noted).
    pub fn new(places: &[Option<String>]) -> Option<Names> {
        let mut names = Names { inotify: Inotify::new()?, of: HashMap::new(), happened: HashMap::new(), ran_over: false, drained: Instant::now() };
        for (index, path) in places.iter().enumerate().filter_map(|(index, path)| Some((index, path.as_ref()?))) {
            names.place(path, index);
        }
        Some(names)
    }

    /// Watches the folder place *index* is in now (again after a repair: the folder may be a new one).
    pub fn place(&mut self, path: &str, index: usize) {
        let Some((folder, name)) = path.rsplit_once('/').filter(|(folder, _)| !folder.is_empty()) else { return };
        if let Ok(watch) = self.inotify.add(folder, ON_NAMES | libc::IN_ONLYDIR) {
            let places = self.of.entry(watch).or_default().entry(name.as_bytes().to_vec()).or_default();
            if !places.contains(&index) {
                places.push(index);
            }
        }
    }

    /// The descriptor to wait on, or how long until it is worth it.
    pub fn waits(&self) -> Result<RawFd, Duration> {
        match DRAIN_EVERY.checked_sub(self.drained.elapsed()).filter(|left| !left.is_zero()) {
            Some(left) => Err(left),
            None => Ok(self.inotify.0.as_raw_fd()),
        }
    }

    /// Reads all there is, bounded by the queue's own size.
    pub fn drain(&mut self) {
        loop {
            let events = self.inotify.read();
            if events.is_empty() {
                break;
            }
            for event in events {
                self.ran_over |= event.what & libc::IN_Q_OVERFLOW != 0;
                for index in self.of.get(&event.watch).and_then(|names| names.get(&event.name)).into_iter().flatten() {
                    let happened = self.happened.entry(*index).or_default();
                    // A read or a save in place, with the cover on, says nothing about a replacement.
                    if happened.len() < MAX_REMEMBERED && (!happened.is_empty() || event.what & OF_THE_NAME != 0) {
                        happened.push(event.what);
                    }
                }
            }
        }
        self.drained = Instant::now();
    }

    /// What happened to place *index* while it was open, as far as the kernel told. Call it once the cover is
    /// back; it forgets what it knew of the place.
    pub fn content(&mut self, index: usize) -> Content {
        self.drain();
        let happened = self.happened.remove(&index).unwrap_or_default();
        if self.ran_over { Content::CouldNotTell } else { content_of(&happened) }
    }

    /// Every cover is on: a queue that ran over before now hid nothing that matters later.
    pub fn settled(&mut self) {
        self.ran_over = false;
    }
}

/// Events kept for one place; one more than this is "can not tell".
const MAX_REMEMBERED: usize = 16;
const OF_THE_NAME: u32 = libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO;

/// What happened to a place's file between its replacement and its new cover. inotify says what happened,
/// never which program did it; so a pattern is called the person's save only when it is exactly what a save
/// does, and anything more is "could not tell", never "fine".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Content {
    /// A file was renamed to its name, perhaps more than once, and nothing else happened: a saving program's
    /// whole file (an atomic save).
    AsLeft,
    /// Made under its name and written by ONE open, nothing after its close: an editor writing the file anew
    /// (vim's save).
    WrittenAnew,
    /// Renamed to its name, then opened and not written: read once, by the program that saved it or another.
    Opened,
    /// Renamed to its name, then written: not what the saving program left.
    Changed,
    /// Anything else: a second open of a file written anew, something after its close, a rename after a
    /// write, nothing seen, or the report ran over.
    CouldNotTell,
}

impl Content {
    pub fn word(self) -> &'static str {
        match self {
            Content::AsLeft => "as-left",
            Content::WrittenAnew => "written-anew",
            Content::Opened => "opened",
            Content::Changed => "changed",
            Content::CouldNotTell => "could-not-tell",
        }
    }
}

/// What *happened* (from the first event of the name on) says (see [`Content`]).
fn content_of(happened: &[u32]) -> Content {
    use libc::{IN_CLOSE_WRITE, IN_CREATE, IN_DELETE, IN_MODIFY, IN_MOVED_FROM, IN_MOVED_TO, IN_OPEN};
    let is = |what: &u32, kind: u32| what & kind != 0;
    if happened.is_empty() || happened.len() >= MAX_REMEMBERED {
        return Content::CouldNotTell;
    }
    // An atomic save: one or more files renamed in, each whole. A write after one of them is a change.
    let renamed = happened.iter().take_while(|what| is(what, IN_MOVED_TO)).count();
    if renamed > 0 {
        let rest = &happened[renamed..];
        return if rest.iter().any(|what| is(what, IN_MODIFY | IN_CLOSE_WRITE)) {
            Content::Changed
        } else if rest.iter().any(|what| is(what, OF_THE_NAME)) {
            Content::CouldNotTell
        } else if rest.iter().any(|what| is(what, IN_OPEN)) {
            Content::Opened
        } else {
            Content::AsLeft
        };
    }
    // Written anew: the old file moved away or deleted, made again, ONE open, writes, at most one close, last.
    let made = happened.iter().position(|what| is(what, IN_CREATE));
    let before_ok = made.is_some_and(|at| happened[..at].iter().all(|what| is(what, IN_MOVED_FROM | IN_DELETE)));
    let after = made.map_or(&[][..], |at| &happened[at + 1..]);
    let opens = after.iter().filter(|what| is(what, IN_OPEN)).count();
    let closed_at = after.iter().position(|what| is(what, IN_CLOSE_WRITE));
    let only_writes = after.iter().all(|what| is(what, IN_OPEN | IN_MODIFY | IN_CLOSE_WRITE));
    if before_ok && only_writes && opens <= 1 && closed_at.is_none_or(|at| at + 1 == after.len()) {
        Content::WrittenAnew
    } else {
        Content::CouldNotTell
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(watch: i32, what: u32, name: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for number in [watch as u32, what, 0, name.len() as u32] {
            bytes.extend(number.to_ne_bytes());
        }
        bytes.extend(name);
        bytes
    }

    #[test]
    fn every_event_in_a_read_is_found_with_its_name() {
        let bytes = [event(7, libc::IN_ATTRIB, b""), event(3, libc::IN_OPEN, b"config.yaml\0\0\0\0\0"), event(-1, libc::IN_Q_OVERFLOW, b"")].concat();
        let found = events_in(&bytes);
        assert_eq!(found.iter().map(|event| event.watch).collect::<Vec<_>>(), [7, 3, -1]);
        assert_eq!((found[1].what, found[1].name.as_slice()), (libc::IN_OPEN, &b"config.yaml"[..]));
        assert_eq!(events_in(&bytes[..20]).len(), 1, "a cut event is not read past its end");
    }

    #[test]
    fn the_folders_above_a_place_end_below_the_root() {
        assert_eq!(folders_above("/home/me/.config/x").collect::<Vec<_>>(), ["/home/me/.config", "/home/me", "/home"]);
    }

    #[test]
    fn what_happened_after_a_replacement_is_told_apart() {
        use libc::{IN_CLOSE_WRITE as CW, IN_CREATE as CR, IN_DELETE as DE, IN_MODIFY as MO, IN_MOVED_FROM as MF, IN_MOVED_TO as MT, IN_OPEN as OP};
        for (happened, content) in [
            (&[MT][..], Content::AsLeft), (&[MT, MT], Content::AsLeft), (&[MT, OP], Content::Opened), (&[MT, MT, OP], Content::Opened),
            (&[MT, OP, MO, CW], Content::Changed), (&[MT, OP, CW], Content::Changed), (&[MT, DE], Content::CouldNotTell),
            (&[MF, CR, OP, MO, MO, CW], Content::WrittenAnew), (&[DE, CR, OP, MO, CW], Content::WrittenAnew), (&[MF, CR], Content::WrittenAnew),
            (&[MF, CR, OP, MO], Content::WrittenAnew),
            (&[MF, CR, OP, MO, OP, MO, CW], Content::CouldNotTell), (&[MF, CR, OP, MO, CW, OP], Content::CouldNotTell),
            (&[MF, CR, OP, CW, MO], Content::CouldNotTell), (&[MF, CR, OP, CW, MT], Content::CouldNotTell), (&[OP, CR], Content::CouldNotTell),
            (&[], Content::CouldNotTell), (&[MT; 16], Content::CouldNotTell),
        ] {
            assert_eq!(content_of(happened), content, "{happened:?}");
        }
    }

}
