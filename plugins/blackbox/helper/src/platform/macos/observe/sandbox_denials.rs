//! File Shield Layer 2's refusals as macOS logs them: one `log stream` child (the helper's own),
//! filtered to the kernel sandbox's `deny` messages that name one of the watched paths — so the
//! person sees "the sandbox stopped python3 reaching ~/Documents/Taxes/2025.pdf" within a second.
//!
//! A message reads `Sandbox: python3(4242) deny(1) file-read-data /Users/me/Taxes/2025.pdf`; only
//! the program's name, the path and that it was refused leave this module (as a [`Change`] of kind
//! `denied`). The plugin keeps only denials inside the person's CURRENT protected items. Observing
//! only — the kernel already refused; nothing here changes the system.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;

use serde_json::Value;

use super::file_watch::Change;

const LOG: &str = "/usr/bin/log";
/// The longest program name passed on (the plugin's own limit).
const MAX_PROGRAM_CHARS: usize = 64;
/// Who writes a real refusal: the sandbox kext, in the kernel (pid 0). WHY both and the whole path: a
/// program named `Sandbox` (any agent can build one) writing the same text through os_log matched the
/// old `senderImagePath ENDSWITH "/Sandbox"` and forged refusals into the person's report (LOOP-001
/// cycle 21 review). Measured on macOS 27.2.1: every real deny line has this sender and pid 0.
const SANDBOX_KEXT: &str = "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox";
/// What starts the tag a Blackbox rule adds under its deny line (`blackbox:<kind>:<launch>`, the plugin's
/// `sbpl.REFUSAL_TAG`; the launcher adds `:<launch>`, its per-start nonce).
const REFUSAL_TAG: &str = "blackbox:";
/// A launch nonce: 16 lowercase hex digits (the launcher reads 8 random bytes).
const NONCE_LEN: usize = 16;
/// Most paths one predicate names (the plan's own limit is larger; the rest are the plugin's to drop).
const MAX_PREDICATE_PATHS: usize = 64;
/// Longest path or host a refusal event carries.
const MAX_TARGET_CHARS: usize = 1024;

/// The predicate: the sandbox kext's deny messages naming one of *paths*.
pub fn predicate(paths: &[String]) -> Option<String> {
    let named: Vec<String> = paths.iter().take(MAX_PREDICATE_PATHS)
        .map(|p| format!("eventMessage CONTAINS \"{}\"", p.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect();
    if named.is_empty() {
        return None;
    }
    Some(format!("senderImagePath == \"{SANDBOX_KEXT}\" AND processID == 0 AND eventMessage BEGINSWITH \"Sandbox: \" \
AND eventMessage CONTAINS \" deny(\" AND eventMessage CONTAINS \"{REFUSAL_TAG}\" AND ({})", named.join(" OR ")))
}

/// The predicate for EVERY Blackbox-tagged refusal (no path named): the live refusal events the
/// plugin reads when it announces `sandbox_refusal` (G21.1). The tag check that it names a recorded
/// launch is [`from_blackbox_launch`], as for the protected paths.
pub fn every_refusal_predicate() -> String {
    format!("senderImagePath == \"{SANDBOX_KEXT}\" AND processID == 0 AND eventMessage BEGINSWITH \"Sandbox: \" \
AND eventMessage CONTAINS \" deny(\" AND eventMessage CONTAINS \"{REFUSAL_TAG}\"")
}

/// One Blackbox deny message as a `sandbox_refusal`: the program and pid, the kind label from its
/// tag (`refused`), and what it named when it named one — a `path` (a file, a unix socket) or a
/// `host` (`address:port`); a Mach service or an ioctl names neither. None when the line is not a
/// tagged deny.
pub fn parse_refusal(message: &str) -> Option<Change> {
    let (label, _) = tag(message)?;
    let rest = message.lines().next()?.strip_prefix("Sandbox: ")?;
    let deny_at = rest.find(") deny(")?;
    let (program, pid) = rest[..deny_at].rsplit_once('(')?;
    let after = &rest[deny_at + ") deny(".len()..];
    let after = &after[after.find(") ")? + 2..];
    let (operation, target) = after.split_once(' ').unwrap_or((after, ""));
    let target = target.trim();
    let named_path = (operation.starts_with("file-") || operation.starts_with("network-")) && target.starts_with('/');
    let named_host = operation.starts_with("network-") && !target.starts_with('/') && target.contains(':');
    Some(Change {
        path: if named_path { clean(target) } else { String::new() },
        kind: "sandbox_refusal",
        program: program.chars().filter(|c| !c.is_control()).take(MAX_PROGRAM_CHARS).collect(),
        pid: pid.parse().unwrap_or(0),
        refused: label.to_string(),
        host: if named_host { clean(target) } else { String::new() },
        count: 0,
        at: 0,
    })
}

/// Whether *path* is *place* or inside it.
pub fn under(path: &str, place: &str) -> bool {
    path == place || path.strip_prefix(place).is_some_and(|rest| rest.starts_with('/') || place.ends_with('/'))
}

/// *text* without control characters, at most [`MAX_TARGET_CHARS`] (as the program name is cleaned).
fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(MAX_TARGET_CHARS).collect()
}

/// One deny message as a change: `Sandbox: <program>(<pid>) deny(<n>) <operation> <path>` for a
/// file operation; None for anything else.
pub fn parse(message: &str) -> Option<Change> {
    let rest = message.lines().next()?.strip_prefix("Sandbox: ")?;   // the tag is on the next line
    let deny_at = rest.find(") deny(")?;
    let (program, pid) = rest[..deny_at].rsplit_once('(')?;
    let pid: u32 = pid.parse().unwrap_or(0);
    let after = &rest[deny_at + ") deny(".len()..];
    let after = &after[after.find(") ")? + 2..];
    let (operation, path) = after.split_once(' ')?;
    if !operation.starts_with("file-") || !path.starts_with('/') {
        return None;
    }
    let program: String = program.chars().filter(|c| !c.is_control()).take(MAX_PROGRAM_CHARS).collect();
    Some(Change { path: path.to_string(), kind: "denied", program, pid, ..Change::default() })
}

/// The tag under a deny line, as `(kind, launch nonce)`; None when the line has none or it is malformed.
/// The kind is a LABEL only: any program may build its own sandbox whose rules carry the same text.
pub fn tag(message: &str) -> Option<(&str, &str)> {
    let (kind, nonce) = message.lines().nth(1)?.strip_prefix(REFUSAL_TAG)?.rsplit_once(':')?;
    let kind_ok = !kind.is_empty() && kind.len() <= 32 && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'-');
    let nonce_ok = nonce.len() == NONCE_LEN && nonce.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (kind_ok && nonce_ok).then_some((kind, nonce))
}

/// True when the refused process was started by a Blackbox launcher: its tag names a launch the
/// launcher recorded in *started* (`<started>/<nonce>`, a regular file). WHY a nonce and not the
/// process's ancestry: the refused process (a `cat`) has usually exited before its line is read,
/// while every child of the agent inherits the launch's profile and so its nonce. WHAT it does not
/// stop: a program of the SAME person outside the sandbox can read the records and copy a live
/// nonce into its own sandbox (DEC-171: only a launch the root helper witnesses, or Endpoint
/// Security, closes that). Other users can not read the records, and a sandboxed agent can not
/// start a sandbox of its own.
pub fn from_blackbox_launch(message: &str, started: &Path) -> bool {
    if !started.is_absolute() {
        return false;
    }
    tag(message).is_some_and(|(_, nonce)| std::fs::symlink_metadata(started.join(nonce)).is_ok_and(|meta| meta.is_file()))
}

/// Refusal lines dropped because no Blackbox launch is named (counted; the first and every 100th logged).
static NOT_OURS: AtomicU64 = AtomicU64::new(0);
/// How many `sandbox_refusal` events of ONE kind label the live stream sends a minute. WHY a bound per
/// label (cycle 39 reviews): an agent retrying a refused action in a loop would otherwise stream every
/// refusal into the report, and one budget shared by every kind let a flood of a harmless kind
/// (internet, a session server) hide the keychain, protected and self-protection refusals for that
/// minute. Past it a label's refusals are held back and COUNTED per label ([`Held`]); the counts are
/// sent with the report as `sandbox_refusal_held` events, so a flood reads "312 internet refusals held
/// back", never silence.
pub const MAX_REFUSALS_PER_MINUTE: u32 = 60;
/// Most distinct labels budgeted (the profile's kinds are a dozen; a label past this shares "other").
const MAX_LABELS: usize = 32;

/// The held-back counts per kind label, shared by the stream (which adds) and the report loop
/// (which takes them, [`Held::take`]).
#[derive(Clone, Debug, Default)]
pub struct Held(std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, u64>>>);

impl Held {
    fn add(&self, label: &str) {
        if let Ok(mut counts) = self.0.lock() {
            let key = if counts.len() >= MAX_LABELS && !counts.contains_key(label) { "other" } else { label };
            *counts.entry(key.to_string()).or_insert(0) += 1;
        }
    }

    /// The counts held back since the last take, and zero again.
    pub fn take(&self) -> Vec<(String, u64)> {
        self.0.lock().map(|mut counts| std::mem::take(&mut *counts).into_iter().collect()).unwrap_or_default()
    }
}

/// A per-minute budget: [`Budget::allow`] says whether one more event fits the current minute.
#[derive(Debug)]
pub struct Budget {
    per_minute: u32,
    window: Option<std::time::Instant>,
    used: u32,
}

impl Budget {
    pub fn new(per_minute: u32) -> Budget {
        Budget { per_minute, window: None, used: 0 }
    }

    /// Whether an event at *now* fits: at most `per_minute` in each minute counted from the first.
    pub fn allow(&mut self, now: std::time::Instant) -> bool {
        if self.window.is_none_or(|start| now.duration_since(start) >= std::time::Duration::from_secs(60)) {
            self.window = Some(now);
            self.used = 0;
        }
        self.used += 1;
        self.used <= self.per_minute
    }
}

/// A running `log stream` over the sandbox's denials; ends (killed and waited for) when dropped.
pub struct Denials {
    /// What the live stream held back over its per-label budget (empty for the protected-paths stream).
    pub held: Held,
    child: Child,
}

impl Denials {
    /// Starts reading denials for *paths*, each sent as a [`Change`] when [`from_blackbox_launch`]
    /// under *started*; None when nothing to watch or `log` could not start (the FSEvents watch still runs).
    pub fn start(paths: &[String], started: PathBuf, sender: Sender<Change>) -> Option<Denials> {
        Self::stream(predicate(paths)?, parse, started, sender, None)
    }

    /// Starts reading EVERY Blackbox refusal of a recorded launch, each sent as a `sandbox_refusal`
    /// ([`parse_refusal`]); started only for a plugin that announced reading that kind (LES-226).
    /// *covered*: the paths the protected-paths stream ([`Denials::start`]) is reading right now; a
    /// refusal under one is left to it (reported once, as `denied`), every other one is sent here.
    pub fn start_every(started: PathBuf, covered: Vec<String>, sender: Sender<Change>) -> Option<Denials> {
        let covered: Vec<String> = covered.into_iter().take(MAX_PREDICATE_PATHS).collect();
        Self::stream(every_refusal_predicate(), parse_refusal, started, sender, Some((MAX_REFUSALS_PER_MINUTE, covered)))
    }

    /// Whether the log is still being read (its `log stream` runs).
    pub fn reading(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn stream(predicate: String, parse: fn(&str) -> Option<Change>, started: PathBuf, sender: Sender<Change>,
              every: Option<(u32, Vec<String>)>) -> Option<Denials> {
        let mut child = Command::new(LOG)
            .args(["stream", "--style", "ndjson", "--predicate", &predicate])
            .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        let stdout = child.stdout.take()?;
        let held = Held::default();
        let held_by_stream = held.clone();
        std::thread::Builder::new().name("blackbox-sandbox-denials".into()).spawn(move || {
            let mut budgets: std::collections::HashMap<String, Budget> = std::collections::HashMap::new();
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                let Ok(value) = serde_json::from_str::<Value>(&line) else { continue };
                let Some(message) = value.get("eventMessage").and_then(Value::as_str) else { continue };
                if !from_blackbox_launch(message, &started) {
                    let dropped = NOT_OURS.fetch_add(1, Ordering::Relaxed) + 1;
                    if dropped == 1 || dropped % 100 == 0 {
                        eprintln!("blackbox-netd: {dropped} sandbox refusal line(s) named no Blackbox launch: not reported");
                    }
                    continue;
                }
                if let Some(change) = parse(message).map(|change| Change { at: crate::state::now(), ..change }) {
                    if let Some((limit, covered)) = &every {
                        if !change.path.is_empty() && covered.iter().any(|place| under(&change.path, place)) {
                            continue;   // the protected-paths stream reports it, as denied
                        }
                        let limit = *limit;
                        let label = if budgets.len() >= MAX_LABELS && !budgets.contains_key(&change.refused) { "other".to_string() } else { change.refused.clone() };
                        if !budgets.entry(label).or_insert_with(|| Budget::new(limit)).allow(std::time::Instant::now()) {
                            held_by_stream.add(&change.refused);
                            continue;
                        }
                    }
                    if sender.send(change).is_err() {
                        break;
                    }
                }
            }
        }).ok()?;
        Some(Denials { held, child })
    }
}

impl Drop for Denials {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_denial_names_the_program_and_the_path() {
        let change = parse("Sandbox: python3.14(4242) deny(1) file-read-data /Users/me/Taxes/2025 return.pdf").unwrap();
        assert_eq!(change, Change { path: "/Users/me/Taxes/2025 return.pdf".into(), kind: "denied", program: "python3.14".into(), pid: 4242, ..Change::default() });
        let odd = parse("Sandbox: Code Helper (Plugin)(77) deny(1) file-write-unlink /Users/me/Taxes").unwrap();
        assert_eq!((odd.program.as_str(), odd.path.as_str()), ("Code Helper (Plugin)", "/Users/me/Taxes"));
    }

    #[test]
    fn the_tag_line_is_not_part_of_the_path_and_names_its_kind_and_launch() {
        let message = "Sandbox: cat(7) deny(1) file-read-data /Users/me/a b.txt\nblackbox:protected:0123456789abcdef";
        assert_eq!(parse(message).unwrap().path, "/Users/me/a b.txt");
        assert_eq!(tag(message), Some(("protected", "0123456789abcdef")));
        for bad in ["Sandbox: cat(7) deny(1) file-read-data /x", "Sandbox: cat(7) deny(1) file-read-data /x\nblackbox:protected",
                    "Sandbox: cat(7) deny(1) file-read-data /x\nblackbox:protected:../../etc/x00000",
                    "Sandbox: cat(7) deny(1) file-read-data /x\nblackbox:Protected:0123456789abcdef"] {
            assert_eq!(tag(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_a_recorded_launch_counts() {
        let started = std::env::temp_dir().join(format!("bb-started-{}", std::process::id()));
        std::fs::create_dir_all(&started).unwrap();
        std::fs::write(started.join("0123456789abcdef"), b"1\n").unwrap();
        let ours = "Sandbox: cat(7) deny(1) file-read-data /x\nblackbox:protected:0123456789abcdef";
        let copied = "Sandbox: cat(7) deny(1) file-read-data /x\nblackbox:protected:fedcba9876543210";
        assert!(from_blackbox_launch(ours, &started));
        assert!(!from_blackbox_launch(copied, &started), "a tag naming no recorded launch");
        assert!(!from_blackbox_launch(ours, Path::new("relative")), "no launch records: nothing counts");
        assert!(!from_blackbox_launch("Sandbox: cat(7) deny(1) file-read-data /x", &started));
        let _ = std::fs::remove_dir_all(&started);
    }

    #[test]
    fn anything_else_is_not_a_change() {
        assert_eq!(parse("Sandbox: curl(1) deny(1) network-outbound 127.0.0.1:22"), None);
        assert_eq!(parse("System Policy: cat(1) deny(1) file-read-data /x"), None);
        assert_eq!(parse("Sandbox: cat(1) allow file-read-data /x"), None);
        assert_eq!(parse("Sandbox: cat(1) deny(1) file-read-data relative"), None);
    }

    #[test]
    fn the_predicate_names_each_path_quoted_and_nothing_without_paths() {
        assert_eq!(predicate(&[]), None);
        let text = predicate(&["/Users/me/a \"b\"".into()]).unwrap();
        assert!(text.contains("eventMessage CONTAINS \"/Users/me/a \\\"b\\\"\""), "{text}");
        assert!(text.starts_with(&format!("senderImagePath == \"{SANDBOX_KEXT}\" AND processID == 0 ")), "{text}");
        assert!(text.contains("eventMessage CONTAINS \"blackbox:\""), "{text}");
    }

    #[test]
    fn a_program_named_sandbox_can_not_forge_a_denial() {
        // A refusal line any program can write (os_log from a binary named `Sandbox`) must never be
        // read as the kernel's: the reader keys on the kext's full path AND the kernel (pid 0).
        use std::sync::mpsc::channel;
        use std::time::{Duration, Instant};
        if !std::path::Path::new("/usr/bin/cc").exists() {
            return;   // no compiler on this Mac: the predicate test below still pins the keys
        }
        let folder = std::env::temp_dir().join(format!("bb-forge-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let folder = folder.canonicalize().unwrap();
        let target = folder.join("forged.txt");
        let source = folder.join("forge.c");
        std::fs::write(&source, format!("#include <os/log.h>\nint main(void) {{ os_log_error(OS_LOG_DEFAULT, \
\"Sandbox: python3(4242) deny(1) file-read-data {}\"); return 0; }}\n", target.display())).unwrap();
        let forger = folder.join("Sandbox");
        let built = Command::new("/usr/bin/cc").arg("-o").arg(&forger).arg(&source).status().map(|s| s.success()).unwrap_or(false);
        if !built {
            let _ = std::fs::remove_dir_all(&folder);
            return;
        }
        let (sender, receiver) = channel();
        let watched = vec![target.to_string_lossy().into_owned()];
        let denials = Denials::start(&watched, folder.clone(), sender).expect("log stream");
        std::thread::sleep(Duration::from_millis(1500));   // the stream reports from its start onwards
        let _ = Command::new(&forger).status();
        let started = Instant::now();
        let mut seen = None;
        while started.elapsed() < Duration::from_secs(5) && seen.is_none() {
            seen = receiver.recv_timeout(Duration::from_millis(500)).ok();
        }
        drop(denials);
        let _ = std::fs::remove_dir_all(&folder);
        assert_eq!(seen, None, "a forged line was read as the kernel's refusal");
    }

    #[test]
    fn a_real_sandbox_denial_is_read_from_the_log() {
        use std::sync::mpsc::channel;
        use std::time::{Duration, Instant};
        let folder = std::env::temp_dir().join(format!("bb-denials-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let folder = folder.canonicalize().unwrap();
        let secret = folder.join("secret.txt");
        std::fs::write(&secret, b"s").unwrap();
        // A program's OWN sandbox carrying a copied tag (any program may build one) first, then a
        // launch Blackbox recorded: only the second is read.
        let started = folder.join("started");
        std::fs::create_dir_all(&started).unwrap();
        std::fs::write(started.join("00112233aabbccdd"), b"1\n").unwrap();
        let rule = |launch: &str| format!("(version 1)\n(allow default)\n(deny file-read* (literal \"{}\") \
(with message \"blackbox:protected:{launch}\"))\n", secret.display());
        let (sender, receiver) = channel();
        let watched = vec![secret.to_string_lossy().into_owned()];
        let denials = Denials::start(&watched, started.clone(), sender).expect("log stream");
        std::thread::sleep(Duration::from_millis(1500));   // the stream reports from its start onwards
        for launch in ["ffeeddccbbaa9988", "00112233aabbccdd"] {
            let program = if launch.starts_with("ff") { "/bin/ls" } else { "/bin/cat" };
            let _ = Command::new("/usr/bin/sandbox-exec").arg("-p").arg(rule(launch)).arg(program).arg(&secret)
                .stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
        let started = Instant::now();
        let mut seen = None;
        while started.elapsed() < Duration::from_secs(15) && seen.is_none() {
            seen = receiver.recv_timeout(Duration::from_millis(500)).ok();
        }
        drop(denials);
        let _ = std::fs::remove_dir_all(&folder);
        let change = seen.expect("the denial was read from the log");
        assert_eq!((change.kind, change.program.as_str()), ("denied", "cat"));
        assert!(change.path.ends_with("secret.txt"), "{change:?}");
    }

    /// G21.1: every tagged refusal becomes a `sandbox_refusal` naming its kind label, and its path or
    /// host only when it named one.
    #[test]
    fn every_tagged_refusal_parses_with_its_kind_and_what_it_named() {
        let tagged = |line: &str, kind: &str| format!("{line}\nblackbox:{kind}:0123456789abcdef");
        let file = parse_refusal(&tagged("Sandbox: cat(41) deny(1) file-read-data /Users/me/Library/Keychains/login.keychain-db", "keychain")).unwrap();
        assert_eq!((file.kind, file.refused.as_str(), file.pid, file.path.as_str(), file.host.as_str()),
                   ("sandbox_refusal", "keychain", 41, "/Users/me/Library/Keychains/login.keychain-db", ""));
        let net = parse_refusal(&tagged("Sandbox: curl(7) deny(1) network-outbound 93.184.216.34:443", "internet")).unwrap();
        assert_eq!((net.refused.as_str(), net.host.as_str(), net.path.as_str()), ("internet", "93.184.216.34:443", ""));
        let unix = parse_refusal(&tagged("Sandbox: python3(9) deny(1) network-outbound /private/tmp/tmux-501/default", "session-server")).unwrap();
        assert_eq!((unix.path.as_str(), unix.host.as_str()), ("/private/tmp/tmux-501/default", ""));
        let mach = parse_refusal(&tagged("Sandbox: swift(3) deny(1) mach-lookup com.apple.dnssd.service", "internet")).unwrap();
        assert_eq!((mach.path.as_str(), mach.host.as_str(), mach.refused.as_str()), ("", "", "internet"), "a Mach service names neither");
        assert!(parse_refusal("Sandbox: cat(41) deny(1) file-read-data /x").is_none(), "untagged: not Blackbox's");
    }

    /// G21.1 end to end on the real kernel: a refused Mach lookup in a recorded launch arrives as a
    /// `sandbox_refusal` with its kind; a copied tag (a launch nobody recorded) does not.
    #[test]
    fn a_real_refusal_of_any_kind_is_read_from_the_log() {
        use std::sync::mpsc::channel;
        use std::time::{Duration, Instant};
        let folder = std::env::temp_dir().join(format!("bb-every-{}", std::process::id()));
        let started = folder.join("started");
        std::fs::create_dir_all(&started).unwrap();
        std::fs::write(started.join("0011223344556677"), b"1\n").unwrap();
        let rule = |launch: &str| format!("(version 1)\n(allow default)\n(deny mach-lookup (global-name \"com.apple.pasteboard.1\") \
(with message \"blackbox:clipboard:{launch}\"))\n");
        let (sender, receiver) = channel();
        let every = Denials::start_every(started.clone(), vec![], sender).expect("log stream");
        std::thread::sleep(Duration::from_millis(1500));   // the stream reports from its start onwards
        for launch in ["8899aabbccddeeff", "0011223344556677"] {
            let program = if launch.starts_with("88") { "/usr/bin/true" } else { "/usr/bin/pbpaste" };
            let _ = Command::new("/usr/bin/sandbox-exec").arg("-p").arg(rule(launch)).arg(program)
                .stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
        let begun = Instant::now();
        let mut seen = None;
        while begun.elapsed() < Duration::from_secs(15) && seen.is_none() {
            seen = receiver.recv_timeout(Duration::from_millis(500)).ok();
        }
        drop(every);
        let _ = std::fs::remove_dir_all(&folder);
        let change = seen.expect("the refusal was read from the log");
        assert_eq!((change.kind, change.refused.as_str(), change.program.as_str()), ("sandbox_refusal", "clipboard", "pbpaste"));
    }

    /// Cycle 39 review (Medium): the live stream is bounded; past the minute's budget events are
    /// held back (counted), and a new minute starts afresh.
    #[test]
    fn the_live_refusal_stream_keeps_to_its_budget_a_minute() {
        use std::time::{Duration, Instant};
        let mut budget = Budget::new(3);
        let start = Instant::now();
        let sent: Vec<bool> = (0..5).map(|n| budget.allow(start + Duration::from_millis(n))).collect();
        assert_eq!(sent, [true, true, true, false, false]);
        assert!(budget.allow(start + Duration::from_secs(61)), "the next minute starts afresh");
    }

    #[test]
    fn a_refusal_target_carries_no_control_characters() {
        let line = "Sandbox: cat(4) deny(1) file-read-data /tmp/a\u{1b}[31mb\nblackbox:protected:0123456789abcdef";   // no-tmp: ok — a parsed string
        assert_eq!(parse_refusal(line).unwrap().path, "/tmp/a[31mb");   // no-tmp: ok — a parsed string
    }

    /// The review: one kind's flood never hides another kind, and what was held back is counted
    /// per label (taken by the report loop, then zero).
    #[test]
    fn each_kind_has_its_own_budget_and_its_held_back_count() {
        let held = Held::default();
        held.add("internet");
        held.add("internet");
        held.add("keychain");
        assert_eq!(held.take(), vec![("internet".to_string(), 2), ("keychain".to_string(), 1)]);
        assert!(held.take().is_empty(), "taken: zero again");
        for n in 0..40 {
            held.add(&format!("kind-{n}"));
        }
        let labels = held.take();
        assert!(labels.len() <= MAX_LABELS + 1 && labels.iter().any(|(label, _)| label == "other"), "bounded labels");
    }

    /// Review of 6993d0b426 (Medium): only the helper knows which paths its protected-paths stream
    /// reads; a refusal under one is left to it, every other one is sent, so none is lost.
    #[test]
    fn a_refusal_is_left_to_the_protected_paths_stream_only_when_it_reads_that_path() {
        assert!(under("/Users/me/Taxes/2025.pdf", "/Users/me/Taxes") && under("/Users/me/Taxes", "/Users/me/Taxes"));
        assert!(!under("/Users/me/TaxesOld/x", "/Users/me/Taxes"), "a sibling with the same start is not inside");
    }
}
