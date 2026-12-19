//! Keeps the sandbox's covers on while the agent runs (the launcher's process OUTSIDE the agent does it).
//!
//! A place is closed by a mount over it ([`super::close_places`]), and a mount sits on one file, not on
//! a name. When the person's own program replaces the file, the place would stay open:
//!
//! * replaced by a rename (an atomic save) or deleted: the kernel drops the mount, in every namespace;
//! * moved away and written again (vim's save, a folder moved aside): the mount goes with the old file;
//! * deleted and made again later (a service's socket at its restart): first there is nothing to cover.
//!
//! [`Keeper`] watches each covered place and the folders above it and the kernel's mount list
//! ([`super::watches`]), and covers the place again at once, outer folders first. A place that is gone is
//! covered when it comes back; one with a placeholder gets that again after [`PLACEHOLDER_AFTER`].
//!
//! **Its limit.** Until the new cover is on, the place is open for a moment (the README says so to the
//! person). Every case is recorded ([`super::cover_events`]): for how long at most, which of the agent's
//! programs still hold the place open afterwards, and whether anything but the one replacement happened to
//! it meanwhile, or that this can not be told.
//!
//! **By descriptor, never by name.** What is at the path is opened once, with no link followed
//! ([`super::exact`]); the cover is made from and onto that very file, and read back: it must be this
//! process's own mount of the expected file. Another program's mount at the path is no cover.
//!
//! **Fail closed.** The agent is ended when a place can not be covered again, keeps changing faster than it
//! can be covered, or has become a link it was not at the start ([`Keeper::check`] answers why). It also
//! ends with this process ([`system::die_with_parent`]), which runs in a session of its own and ends with the
//! launcher's process in front ([`system::die_with_front`]).
//!
//! **How a cover reaches the agent.** The launcher's mounts are made shared before the fork
//! ([`share_mounts`]), so the agent's locked copy receives what is mounted here; being slaves of the
//! person's, nothing goes up to them. Only NEW mounts travel, never a change of one: a cover is made
//! read-only on a private stage first and then attached. The stage is a tmpfs of this process's own
//! mount namespace, reached as its working folder, so no mount made later can hide it.
//!
//! Single-threaded. Pattern: **Observer** — the kernel's events drive [`Keeper::check`];
//! [`super::supervisor`] waits.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::time::{Duration, Instant};

use super::cover_events::{Event, Holder, Log, Outcome};
use super::exact::Exact;
use super::plan::{Kind, Mount};
use super::policy::{Action, Placeholder};
use super::watches::{folders_above, Names, Watches, ON_ITSELF, ON_NEW_NAMES};
use super::{placeholders, system};

/// How long a deleted place may stay away before its placeholder is made again: an editor that deletes
/// and then writes the file is not disturbed.
pub const PLACEHOLDER_AFTER: Duration = Duration::from_secs(2);
/// Where a check can not rely on the kernel's events, it looks this often.
const WITHOUT_EVENTS: Duration = Duration::from_secs(1);
/// Covers here are never replaced by the person's programs, and the agent gets its own of each.
const NOT_KEPT: [&str; 3] = ["/dev/", "/proc/", "/sys/"];
/// Tries for one cover in one look.
const TRIES: usize = 5;
/// How long one place may keep changing, or not be looked at, before the agent is ended: a program saving
/// in a burst is done long before.
const KEEPS_CHANGING: Duration = Duration::from_secs(1);
/// How long after a repair the agent's programs are looked through: an open that began before it must
/// have ended by then.
const SEARCH_AFTER: Duration = Duration::from_millis(50);
/// Programs looked through for an open handle between two looks at the covers.
const PROGRAMS_AT_ONCE: usize = 8;
/// A replaced file older than this says nothing about how long the place was open.
const NOT_FROM_NOW: Duration = Duration::from_secs(60);
/// Turns one [`Keeper::check`] makes while the kernel keeps reporting: the end of the child must be seen.
const TURNS: usize = 8;
/// The folder every sandbox has its own tmpfs on ([`system::private_shm`]): the stage goes over it.
const STAGE_AT: &str = "/dev/shm";

/// A place to keep covered, by the one path that reaches it without a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub path: String,
    pub action: Action,
    /// It IS a link (the policy names a place through it), covered as itself so it can not be swapped.
    pub link: bool,
}

/// What [`super::close_places`] closed: for each place of the plan where it really is (None: not closed, or
/// never kept), and the masks' files.
pub struct Closed {
    pub places: Vec<Option<Place>>,
    pub masks: system::MaskFiles,
}

/// Where *mount* really is, before anything is mounted: None for a place that is never kept.
pub fn place_of(mount: &Mount) -> Option<Place> {
    let path = std::fs::canonicalize(&mount.path).ok()?.to_str()?.to_string();
    is_kept(&path).then_some(Place { path, action: mount.action, link: false })
}

fn is_kept(path: &str) -> bool {
    !NOT_KEPT.iter().any(|top| path.starts_with(top))
}

/// Every link on the way of *path*, its end included, each by the path that reaches it without another; none
/// of the kernel's own folders (`/proc/self` leads each program elsewhere).
pub fn links_on(path: &str) -> Vec<String> {
    let mut links: Vec<String> = Vec::new();
    let mut left: Vec<String> = path.split('/').rev().filter(|part| !part.is_empty()).map(String::from).collect();
    let mut at = String::new();
    while let Some(part) = left.pop() {
        if part == ".." {
            at.truncate(at.rfind('/').unwrap_or(0));
            continue;
        }
        let next = format!("{at}/{part}");
        let Ok(target) = std::fs::read_link(&next) else {
            at = next;
            continue;
        };
        if links.len() >= 40 || links.contains(&next) {
            break;   // a loop: nothing is reached through it
        }
        links.push(next);
        let Some(target) = target.to_str() else { break };
        if target.starts_with('/') {
            at.clear();
        }
        left.extend(target.split('/').rev().filter(|part| !part.is_empty() && *part != ".").map(String::from));
    }
    links.retain(|link| is_kept(link));
    links
}

/// One kept cover.
struct Cover {
    place: Place,
    /// This process's mount over it, and the file that mount shows; None: there is none now.
    own: Option<(u64, (u32, u32, u64))>,
    placeholder: bool,
    /// Where the link led at the start.
    target: Option<std::path::PathBuf>,
    /// Since when nothing is at its path (None: something is).
    gone: Option<Instant>,
    /// Since when it could not be covered although something is there.
    changing: Option<Instant>,
}

/// A place whose cover was put back, and the agent's programs still to look through for a handle to it. A
/// little at a time ([`PROGRAMS_AT_ONCE`]): the next lost cover must not wait for it.
struct Search {
    event: Event,
    covered: Instant,
    file: (u32, u32, u64),
    /// None until the search begins: listing them would keep the next cover waiting.
    programs: Option<Vec<u32>>,
}

/// Lets the covers made later reach the agent (see the module doc): called once, after the covers and
/// before the fork.
pub fn share_mounts() -> Result<(), String> {
    system::make_root_shared()
}

/// The watches of both kinds on *places*: made before the covers, which hide the files under them.
pub fn watch(places: &[Option<Place>]) -> Result<(Watches, Names), String> {
    let paths: Vec<Option<String>> = places.iter().map(|place| place.as_ref().map(|place| place.path.clone())).collect();
    let watches = Watches::new(&paths)?;
    let names = Names::new(&paths).ok_or("this computer has no file watches left")?;
    Ok((watches, names))
}

/// Why a place has no cover now.
enum Lost {
    /// Nothing is there.
    Gone,
    /// It changes between two calls, or can not be looked at: again, for [`KEEPS_CHANGING`].
    Busy(String),
    /// It will never be covered: the agent must end.
    Never(String),
}

/// Puts lost covers back for as long as the agent runs.
pub struct Keeper<'a> {
    covers: Vec<Option<Cover>>,
    watches: Watches,
    names: Names,
    /// The kernel's mount list of this namespace: it turns "readable" at every change.
    mount_list: Option<OwnedFd>,
    home: Option<String>,
    files: &'a [Placeholder],
    folders: &'a [String],
    log: Log,
    searches: Vec<Search>,
    /// This process's PID namespace: the agent's programs are the ones in another.
    own_pids: Option<std::path::PathBuf>,
}

impl<'a> Keeper<'a> {
    /// Takes over what was *closed* and covers at once what was replaced since. Moves this process into a
    /// mount namespace and a session of its own: the agent's side of the fork must wait until this returns.
    pub fn start(closed: Closed, watches: Watches, names: Names, home: Option<String>, files: &'a [Placeholder],
                 folders: &'a [String], log: Log) -> Result<Keeper<'a>, String> {
        system::own_session()?;
        if !system::die_with_front() {
            return Err("the launcher's process in front ended while the agent started".into());
        }
        let own_pids = std::fs::read_link("/proc/self/ns/pid").ok();
        system::own_mount_namespace()?;
        let mount_list = std::fs::File::open("/proc/self/mountinfo").ok().map(OwnedFd::from);
        let has_placeholder = |path: &str| files.iter().any(|file| file.path == path) || folders.iter().any(|folder| folder == path);
        let covers = closed.places.into_iter().map(|place| place.map(|place| Cover {
            own: own_cover(&place, &closed.masks), placeholder: has_placeholder(&place.path),
            target: if place.link { std::fs::read_link(&place.path).ok() } else { None }, gone: None, changing: None, place,
        })).collect();
        system::stage_over(STAGE_AT)?;
        let mut keeper = Keeper { covers, watches, names, mount_list, home, files, folders, log, searches: Vec::new(), own_pids };
        keeper.check()?;
        Ok(keeper)
    }

    /// The descriptors to wait on (with `POLLIN` / `POLLPRI`), and how long at most.
    pub fn waits(&self) -> (Vec<(RawFd, i16)>, Option<Duration>) {
        let mut on = vec![(self.watches.fd(), libc::POLLIN)];
        on.extend(self.mount_list.as_ref().map(|fd| (fd.as_raw_fd(), libc::POLLPRI)));
        let drain = match self.names.waits() {
            Ok(fd) => { on.push((fd, libc::POLLIN)); None }
            Err(left) => Some(left),
        };
        let covers = || self.covers.iter().flatten();
        let due = covers().filter(|cover| cover.placeholder).filter_map(|cover| cover.gone)
            .map(|since| PLACEHOLDER_AFTER.saturating_sub(since.elapsed())).min();
        let look = (!self.watches.complete).then_some(WITHOUT_EVENTS);
        let search = self.searches.iter().map(|search| SEARCH_AFTER.saturating_sub(search.covered.elapsed())).min();
        let again = (self.watches.has_unread() || covers().any(|cover| cover.changing.is_some())).then_some(Duration::ZERO);
        (on, [due, look, search, drain, again].into_iter().flatten().min())
    }

    /// Covers every place that lost its cover: the ones just reported first, then all the others. Err:
    /// why the agent must not go on.
    pub fn check(&mut self) -> Result<(), String> {
        for _ in 0..TURNS {
            self.watches.read();
            for index in self.watches.take().into_iter().chain(0..self.covers.len()) {   // each in the plan's order: outer folders first
                self.mend(index)?;
            }
            self.watches.read();
            if !self.watches.has_unread() {
                break;
            }
        }
        if self.covers.iter().flatten().any(|cover| cover.placeholder && cover.gone.is_some_and(|since| since.elapsed() >= PLACEHOLDER_AFTER)) {
            if let Some(home) = &self.home {
                placeholders::make(home, self.files, self.folders);
            }
            for index in 0..self.covers.len() {
                self.mend(index)?;
                // One that can not be made again is not tried at every turn.
                if let Some(since) = self.covers[index].as_mut().and_then(|cover| cover.gone.as_mut()) {
                    *since = Instant::now();
                }
            }
        }
        if self.names.waits().is_ok() {
            self.names.drain();
        }
        if self.covers.iter().flatten().all(|cover| cover.own.is_some()) {
            self.names.settled();
        }
        self.search();
        Ok(())
    }

    /// Looks at one place, and covers it when its cover is lost.
    fn mend(&mut self, index: usize) -> Result<(), String> {
        let Some(cover) = self.covers[index].as_mut() else { return Ok(()) };
        if cover.own.is_some() && Exact::look(&cover.place.path).is_ok_and(|seen| seen.mount_top && cover.own == Some((seen.mount, seen.file))) {
            return Ok(());
        }
        cover.own = None;
        let place = cover.place.clone();
        for attempt in 1..=TRIES {
            let why = match self.cover(index, &place) {
                Ok(()) => return Ok(()),
                Err(Lost::Gone) => return self.wait_for(index),
                Err(Lost::Never(why)) => why,
                Err(Lost::Busy(why)) => {
                    let since = self.covers[index].as_mut().and_then(|cover| { cover.gone = None; Some(*cover.changing.get_or_insert_with(Instant::now)) });
                    if attempt < TRIES {
                        continue;
                    }
                    if since.is_some_and(|since| since.elapsed() < KEEPS_CHANGING) {
                        return Ok(());   // the next look, at once
                    }
                    why
                }
            };
            self.log.write(&Event { open_ms: None, outcome: Outcome::Stopped, ..Event::of(&place.path, place.action) });
            return Err(format!("{}: {why}", place.path));
        }
        Ok(())
    }

    /// Nothing is at place *index*: it comes back as a new name in the nearest folder there is.
    fn wait_for(&mut self, index: usize) -> Result<(), String> {
        let Some(cover) = self.covers[index].as_mut() else { return Ok(()) };
        cover.changing = None;
        let first = cover.gone.is_none();
        cover.gone.get_or_insert_with(Instant::now);
        let path = cover.place.path.clone();
        if let Some(folder) = folders_above(&path).find(|folder| Path::new(folder).is_dir()) {
            self.watches.add(folder, ON_ITSELF | ON_NEW_NAMES);
        }
        // WHY look again after the watch: it may have come back in between.
        if first && Exact::look(&path).is_ok() { self.mend(index) } else { Ok(()) }
    }

    /// Covers what is at *place* now, by descriptor, and reads it back.
    fn cover(&mut self, index: usize, place: &Place) -> Result<(), Lost> {
        let there = Exact::open(&place.path).map_err(|why| lost(&why))?;
        let seen = there.seen;
        if seen.is_link() != place.link || (place.link && !self.leads_as_before(index, place)) {
            return Err(Lost::Never("a link was put there, or the one that was there now leads elsewhere, while the agent ran".into()));
        }
        let busy = |why: io::Error| lost(&why);
        let kind = if seen.is_folder() { Kind::Folder } else { Kind::Other };
        let onto = there.stage_path();
        // The stage holds this very file, whatever its name becomes: the watch must sit on it.
        let stage = system::stage(&onto, kind).map_err(busy)?;
        let hidden = if place.action == Action::Hide { system::attach(system::stage_mask(kind), &onto) } else { Ok(()) };   // at once: nothing to prepare
        let watch = self.watches.place(stage, &place.path, index);
        let attached = match place.action {
            Action::Hide => hidden,
            Action::ReadOnly => system::remount_read_only(stage).map_err(io::Error::other).and_then(|()| system::attach(stage, &onto)),
            Action::Pin => system::attach(stage, &onto),
            Action::PinWritable => {
                let _ = system::remount_writable(stage);   // else it stays read-only: the safe side
                system::attach(stage, &onto)
            }
        };
        system::clear_stage(stage);
        attached.map_err(busy)?;
        self.watches.read();
        // Read back by the path: this process's own new mount, showing the mask or this very file.
        let now = Exact::open(&place.path).map_err(|why| lost(&why))?;
        let shows = if place.action == Action::Hide { Exact::look(system::stage_mask(kind)).map_err(|why| lost(&why))?.file } else { seen.file };
        let closed = place.action != Action::ReadOnly || system::is_read_only(&now.stage_path());
        if !now.seen.mount_top || now.seen.file != shows || now.seen.mount == seen.mount || !closed || watch.is_some_and(|watch| self.watches.moved(watch)) {
            return Err(Lost::Busy("it was replaced again while it was being closed".into()));
        }
        // The rename that brought the file here set its change time, by a clock that runs up to a tick
        // (4 ms) behind: what has passed since is the most the place can have been open.
        let open = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH + seen.changed).ok().filter(|open| *open < NOT_FROM_NOW);
        let content = self.names.content(index);
        if let Some(cover) = self.covers[index].as_mut() {
            (cover.own, cover.gone, cover.changing) = (Some((now.seen.mount, now.seen.file)), None, None);
        }
        let event = Event { open_ms: open.map(|open| open.as_micros().div_ceil(1000) as u64), content: Some(content), ..Event::of(&place.path, place.action) };
        self.searches.push(Search { event, covered: Instant::now(), file: seen.file, programs: None });
        for folder in folders_above(&place.path) {   // a folder above may be a new one
            self.watches.add(folder, ON_ITSELF);
        }
        self.names.place(&place.path, index);
        Ok(())
    }

    fn leads_as_before(&self, index: usize, place: &Place) -> bool {
        self.covers[index].as_ref().is_some_and(|cover| cover.target.is_some() && std::fs::read_link(&place.path).ok() == cover.target)
    }

    /// Looks through a few more of the agent's programs for a handle to a place that was open; the event
    /// is written once all were looked through.
    fn search(&mut self) {
        let Some(due) = self.searches.iter().position(|search| search.covered.elapsed() >= SEARCH_AFTER) else { return };
        let mut search = self.searches.swap_remove(due);
        // A pin closes nothing: no handle to it is worth a search.
        let closes = matches!(search.event.action, Action::Hide | Action::ReadOnly);
        let mut programs = search.programs.take().unwrap_or_else(|| if closes { self.programs() } else { Vec::new() });
        for _ in 0..PROGRAMS_AT_ONCE {
            let Some(pid) = programs.pop() else { break };
            if system::holds_open(pid, search.file, search.event.action == Action::Hide) {
                search.event.held.push(Holder { pid, program: system::name_of(pid) });
            }
        }
        if programs.is_empty() {
            self.log.write(&search.event);
        } else {
            search.programs = Some(programs);
            self.searches.push(search);
        }
    }

    /// The agent's programs now.
    fn programs(&self) -> Vec<u32> {
        let Ok(entries) = std::fs::read_dir("/proc") else { return Vec::new() };
        entries.filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .filter(|pid| std::fs::read_link(format!("/proc/{pid}/ns/pid")).is_ok_and(|pids| Some(&pids) != self.own_pids.as_ref()))
            .collect()
    }
}

/// What a failed call on a place means.
fn lost(why: &io::Error) -> Lost {
    match why.raw_os_error() {
        Some(libc::ENOENT | libc::ENOTDIR) => Lost::Gone,
        // The person's own right to pass a folder is the agent's too: it can not reach the place either.
        Some(libc::EACCES) => Lost::Gone,
        Some(libc::ELOOP) => Lost::Never("a folder above it became a link while the agent ran".into()),
        Some(libc::ENOMEM | libc::ENOSPC | libc::EPERM | libc::EMFILE | libc::ENFILE) => Lost::Never(why.to_string()),
        _ => Lost::Busy(why.to_string()),
    }
}

/// The cover [`super::close_places`] made on *place*, as this process's namespace has it: None when what is
/// there now is not it (replaced since).
fn own_cover(place: &Place, masks: &system::MaskFiles) -> Option<(u64, (u32, u32, u64))> {
    let there = Exact::open(&place.path).ok()?;
    let seen = there.seen;
    let ours = match place.action {
        Action::Hide => masks.contains(&seen.file),
        Action::ReadOnly => system::is_read_only(&there.proc_path()),
        Action::Pin | Action::PinWritable => true,
    };
    (seen.mount_top && ours).then_some((seen.mount, seen.file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_link_on_the_way_is_named_by_the_path_that_reaches_it() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("bb-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("dot/git")).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        std::fs::write(root.join("dot/git/config"), "").unwrap();
        symlink("dot/git", root.join("git")).unwrap();
        symlink("../git/config", root.join("dot/link")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        let at = |name: &str| root.join(name).to_str().unwrap().to_string();
        assert_eq!(links_on(&at("git/config")), [at("git")]);
        assert_eq!(links_on(&at("dot/link")), [at("dot/link"), at("git")]);
        assert!(links_on(&at("dot/git/config")).is_empty() && links_on(&at("missing/x")).is_empty());
        assert_eq!(links_on(&at("loop")), [at("loop")]);
        assert!(links_on("/proc/self/ns/mnt").is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_failed_call_is_gone_busy_or_the_end() {
        let of = |code| lost(&io::Error::from_raw_os_error(code));
        assert!(matches!(of(libc::ENOENT), Lost::Gone) && matches!(of(libc::EACCES), Lost::Gone));
        assert!(matches!(of(libc::EIO), Lost::Busy(_)) && matches!(of(libc::ESTALE), Lost::Busy(_)));
        assert!(matches!(of(libc::ELOOP), Lost::Never(_)) && matches!(of(libc::ENOSPC), Lost::Never(_)));
    }
}
