//! sshd on Linux for SSH access: its own check (`sshd -t`), its effective configuration
//! (`sshd -T`), a RELOAD of the running service (never a restart: open sessions stay, and a reload
//! with a configuration that passed `sshd -t` cannot leave sshd down), the revoked list built by
//! `ssh-keygen -k`, and the accounts of `/etc/passwd`. The files themselves are written by the
//! shared `platform::sshd_files` (the same on every OS).
//!
//! Debian/Ubuntu name the unit `ssh`, Fedora/RHEL/Arch `sshd`; a socket-activated sshd (Ubuntu
//! 24.04's `ssh.socket`) has no running service to reload and reads the files on the next login.
//!
//! **In effect** ([`in_effect`]) is measured twice: `sshd -T` shows the files on disk hold the
//! control, AND every running sshd listener read them — it started after Blackbox's last write,
//! or it logged "Received SIGHUP" after it ([`reloaded_after`]). WHY: `sshd -T` reads the files,
//! not the running daemon; a reload that never reached it (a failed `systemctl reload`, an sshd
//! started by hand) left the old rules in force while the report said "in effect". A listener
//! started with its own `-f` file follows none of it and is never in effect.

use std::collections::HashSet;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use crate::command;
use crate::platform::linux::home_write;
use crate::platform::linux::inspect::account;
use crate::platform::linux::observe::ssh_sessions::{auth_log_tail, system_sshd};
use crate::platform::linux::procfs;
use crate::platform::sshd_files::{self, Root, Written};
use crate::platform::InEffect;
use crate::platform::ssh_keys::{self, passwd_accounts};
use crate::ssh_access::{Control, Inventory};

pub const SSHD: &[&str] = &["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"];
pub const SSH_KEYGEN: &[&str] = &["/usr/bin/ssh-keygen", "/usr/sbin/ssh-keygen"];
pub const SYSTEMCTL: &str = "systemctl";
pub const UNITS: &[&str] = &["ssh.service", "sshd.service"];
pub const PASSWD: &str = "/etc/passwd";
pub const NO_SSHD: &str = "sshd is not installed on this machine: there is nothing to control";
pub const JOURNALCTL: &str = "journalctl";
/// What sshd logs when a reload reaches it (OpenSSH re-executes itself on SIGHUP).
const RELOADED: &str = "Received SIGHUP";
/// How long a reload is waited for before the next cycle looks again.
const RELOAD_WAIT: Duration = Duration::from_millis(2000);
const RELOAD_POLL: Duration = Duration::from_millis(200);

fn first(paths: &[&'static str]) -> Option<&'static str> {
    paths.iter().copied().find(|path| Path::new(path).exists())
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = command::output(Command::new(program).args(args), command::TIMEOUT).map_err(|error| format!("{program}: {error}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    if out.status.success() { Ok(text) } else { Err(format!("{program} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())) }
}

/// Whether sshd is installed here.
pub fn present() -> bool {
    first(SSHD).is_some()
}

/// sshd's own check of the configuration now on disk.
pub fn test() -> Result<(), String> {
    run(first(SSHD).ok_or(NO_SSHD)?, &["-t"]).map(|_| ())
}

/// sshd's effective configuration (`sshd -T`), lower-case keywords.
pub fn effective() -> Option<String> {
    run(first(SSHD)?, &["-T"]).ok()
}

/// Reloads the running sshd (every active unit of [`UNITS`]); nothing to do when none runs. Waits
/// a moment for the listener to say it re-read the files (the next cycle looks again otherwise).
pub fn reload() -> Result<(), String> {
    for unit in UNITS {
        if run(SYSTEMCTL, &["is-active", "--quiet", unit]).is_ok() {
            run(SYSTEMCTL, &["reload", unit])?;
        }
    }
    let waited = std::time::Instant::now();
    while waited.elapsed() < RELOAD_WAIT && config_changed_at().is_some_and(|changed| reloaded_after(changed) != Some(true)) {
        std::thread::sleep(RELOAD_POLL);
    }
    Ok(())
}

/// When sshd's configuration last changed: the newer of `sshd_config` and Blackbox's drop-in
/// (unix seconds). The keys, principals, authorities and revoked files need no reload: sshd
/// reads them at each login.
fn config_changed_at() -> Option<f64> {
    let root = Root::system();
    [sshd_files::SSHD_CONFIG, sshd_files::DROPIN].iter()
        .filter_map(|relative| std::fs::metadata(root.0.join(relative)).ok()?.modified().ok())
        .filter_map(|time| time.duration_since(UNIX_EPOCH).ok().map(|since| since.as_secs_f64()))
        .reduce(f64::max)
}

/// A listener's process title (`sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups`), or an
/// older sshd's own command line run by init.
fn is_listener(title: &str, parent: u32) -> bool {
    title.contains("[listener]") || (parent == 1 && !title.contains('@') && !title.contains("[priv]"))
}

/// What one log says about a listener's reload since *since*, from its lines as
/// `(unix seconds, text)`: Some(true) when it logged "Received SIGHUP" at or after it, Some(false)
/// when it holds that listener's lines but no such reload, None when it holds none of its lines
/// (no evidence either way: a journal kept nowhere, a log that never saw this sshd).
pub fn reload_logged_after<'a>(lines: impl Iterator<Item = (f64, &'a str)>, since: f64) -> Option<bool> {
    let mut seen = false;
    for (at, text) in lines {
        seen = true;
        if at >= since && text.contains(RELOADED) {
            return Some(true);
        }
    }
    seen.then_some(false)
}

/// The journal's lines of *pid* (`-o short-unix`): `(seconds, text)`.
fn journal_lines(output: &str) -> Vec<(f64, &str)> {
    output.lines().filter_map(|line| Some((line.split_whitespace().next()?.parse::<f64>().ok()?, line))).collect()
}

/// The auth log's lines of the sshd process *pid*, stamped in RFC 3339 (rsyslog's default since
/// Ubuntu 22.04 and Debian 12); the old `Dec 10 15:24:03` stamp has no year or zone and is skipped.
fn auth_log_lines(text: &str, pid: u32) -> Vec<(f64, &str)> {
    let marker = format!(" sshd[{pid}]: ");
    text.lines().filter(|line| line.contains(&marker))
        .filter_map(|line| Some((rfc3339_seconds(line.split_whitespace().next()?)?, line))).collect()
}

/// `2026-12-10T15:24:03.903453+00:00` (or `…Z`) as unix seconds; None for anything else.
pub fn rfc3339_seconds(stamp: &str) -> Option<f64> {
    let (date, rest) = stamp.split_once('T')?;
    let mut parts = date.splitn(3, '-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (parts.next()??, parts.next()??, parts.next()??);
    let zone_at = rest.rfind(['+', '-', 'Z'])?;
    let (clock, zone) = rest.split_at(zone_at);
    let offset = match zone {
        "Z" => 0,
        _ => {
            let (hours, minutes) = zone[1..].split_once(':')?;
            let seconds = hours.parse::<i64>().ok()? * 3600 + minutes.parse::<i64>().ok()? * 60;
            if zone.starts_with('-') { -seconds } else { seconds }
        }
    };
    let mut clock = clock.splitn(3, ':');
    let (hour, minute) = (clock.next()?.parse::<i64>().ok()?, clock.next()?.parse::<i64>().ok()?);
    let second = clock.next()?.parse::<f64>().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Days from 1970-01-01 to the civil date (Howard Hinnant's days_from_civil).
    let shifted = if month <= 2 { year - 1 } else { year };
    let era = shifted.div_euclid(400);
    let year_of_era = shifted - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = era * 146_097 + day_of_era - 719_468;
    Some((days * 86_400 + hour * 3600 + minute * 60 - offset) as f64 + second)
}

/// Whether every running sshd listener read the configuration after *changed* (None: no listener's
/// log could be read). No listener running (socket-activated, not started yet): the next start reads it.
pub fn reloaded_after(changed: f64) -> Option<bool> {
    static CONFIRMED: Mutex<Option<HashSet<(u32, u64, u64)>>> = Mutex::new(None);
    let proc = Path::new(procfs::PROC);
    let mut confirmed = CONFIRMED.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let known = confirmed.get_or_insert_with(HashSet::new);
    let mut all = Some(true);
    for pid in procfs::pids(proc) {
        // The system's sshd only (its program and root, never its name: a person's program named
        // sshd with `-f` made every reload read as refused, security review).
        let Some(stat) = system_sshd(proc, pid).filter(|stat| stat.comm == "sshd") else { continue };
        let title = procfs::cmdline(proc, pid).join(" ");
        if !is_listener(&title, stat.ppid) {
            continue;
        }
        if title.split_whitespace().any(|word| word == "-f" || word.starts_with("-o")) {
            // Its own configuration file, or options on its command line (they win over every
            // file, review round 3 E2): Blackbox's rules are not, or not all, its rules.
            return Some(false);
        }
        let start = procfs::boot_time(proc) as f64 + stat.start_ticks as f64 / clock_ticks();
        let key = (pid, start as u64, changed as u64);
        if start >= changed || known.contains(&key) {
            continue;
        }
        // The journal and the auth log (journald keeping nothing, `Storage=none`, live round 1:
        // read as "not reloaded", sshd was reloaded every cycle). A log with none of this
        // listener's lines is no evidence; only one that has them can say "not reloaded".
        let journal = command::output(Command::new(JOURNALCTL).args(["-o", "short-unix", "--no-pager", "-n", "200", &format!("_PID={pid}")]),
                                      command::TIMEOUT).ok().filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned());
        // Either log showing the reload proves it: a journal kept nowhere any more still answers
        // from its old files ("not reloaded") while the auth log has the line (live round 1).
        let from_journal = journal.and_then(|text| reload_logged_after(journal_lines(&text).into_iter(), changed));
        let verdict = if from_journal == Some(true) { from_journal } else {
            match auth_log_tail().and_then(|text| reload_logged_after(auth_log_lines(&text, pid).into_iter(), changed)) {
                Some(true) => Some(true),
                from_auth_log => from_journal.or(from_auth_log),
            }
        };
        match verdict {
            Some(true) => { known.insert(key); }
            Some(false) => all = Some(false),
            None => all = all.and(None),
        }
    }
    all
}

fn clock_ticks() -> f64 {
    // SAFETY: sysconf reads a constant.
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 { ticks as f64 } else { 100.0 }
}

/// The revoked list for *control* as a KRL (None when nothing is revoked).
fn krl(control: &Control) -> Result<Option<Vec<u8>>, String> {
    if control.revoked.is_empty() {
        return Ok(None);
    }
    let keygen = first(SSH_KEYGEN).ok_or("ssh-keygen is not installed: the revoked list can not be built")?;
    let home = Path::new(crate::HOME);
    let (spec, out) = (home.join("ssh-revoked.spec"), home.join("ssh-revoked.krl"));
    crate::private_files::write(&spec, control.revoked_spec().as_bytes()).map_err(|error| error.to_string())?;
    let _ = std::fs::remove_file(&out);
    run(keygen, &["-k", "-f", &out.to_string_lossy(), &spec.to_string_lossy()])?;
    crate::safe_read::read_regular(&out, 1 << 20).map(Some).ok_or_else(|| "ssh-keygen wrote no revoked list".into())
}

/// Gives sshd *control* (None: takes it out), checked by `sshd -t`, then reloads it. While the
/// control enables inspections the `blackbox-inspect` account and collector are made first (the
/// `Match` block names them); when it no longer does they are taken out after the reload — each
/// only when *written* says Blackbox added it (`inspect::account`).
pub fn apply(control: Option<&Control>, written: &Written) -> Result<Written, String> {
    first(SSHD).ok_or(NO_SSHD)?;
    let root = Root::system();
    let owned = account::Placed { account_added: written.inspect_account_added, program_placed: written.inspect_program_placed, note: None };
    let inspect = control.is_some_and(|control| control.inspect);
    let placed = if inspect { account::ensure(&owned)? } else { account::Placed::default() };
    let result = match control {
        Some(control) => sshd_files::write(&root, control, krl(control)?, written, &test),
        None => sshd_files::remove(&root, written, &test).map(|_| Written::default()),
    };
    let mut result = match result {
        Ok(result) => result,
        Err(error) => {
            if inspect && !owned.account_added {
                let _ = account::remove(&account::Placed { program_placed: false, ..placed });   // only what this call made
            }
            return Err(error);
        }
    };
    reload()?;
    if !inspect && (owned.account_added || owned.program_placed) {
        account::remove(&owned)?;
    }
    if let Some(note) = &placed.note {
        eprintln!("blackbox-netd: {note}");
    }
    result.inspect_account_added = placed.account_added;
    result.inspect_program_placed = placed.program_placed;
    Ok(result)
}

pub fn intact(control: &Control, written: &Written) -> Option<bool> {
    present().then(|| sshd_files::intact(&Root::system(), control, !control.revoked.is_empty(), written))
}

/// An address no organisation keeps and no `Match Address` for a private network names: the
/// per-account answers are asked "from the internet".
const OUTSIDE_ADDRESS: &str = "192.0.2.1";
/// At most this many accounts are asked for one by one (each is one `sshd -T -C`).
const MAX_ACCOUNTS_ASKED: usize = 16;

/// The accounts the control is proven for: every account it gives keys or authorities, and root.
pub fn accounts_asked(control: &Control) -> Vec<String> {
    let mut accounts: Vec<String> = control.authorized.keys()
        .filter(|user| user.as_str() != crate::inspect::INSPECT_USER).cloned().collect();
    accounts.push("root".into());
    accounts.sort();
    accounts.dedup();
    accounts.truncate(MAX_ACCOUNTS_ASKED);
    accounts
}

/// Why control is not in force (the report's `control.error`; BB-019: each way names itself).
pub const OVERRIDDEN: &str = "sshd's effective configuration does not hold Blackbox's rules: a setting in sshd's own files comes first";
pub const NOT_RELOADED: &str = "the running sshd was not shown to have read Blackbox's rules: no reload in its logs since they were written, or it runs with its own configuration file or options";

/// Whether the control is in force: per `sshd -T`, globally AND for each account a connection from
/// outside would log in as (`-C`: `Match` blocks are evaluated only per connection, review round
/// 3 E2); no `Match` block in another file reopens a way in; and the running sshd read it all.
pub fn in_effect(control: &Control) -> InEffect {
    let root = Root::system();
    let (Some(effective), Some(sshd)) = (effective(), first(SSHD)) else { return InEffect::Unknown };
    if !sshd_files::in_effect(&root, &effective) {
        return InEffect::Not(OVERRIDDEN.into());
    }
    if let overrides @ [_, ..] = sshd_files::foreign_overrides_at(&root).as_slice() {
        return InEffect::Not(format!("a Match block in sshd's files reopens what Blackbox closes ({})", overrides.join(", ")));
    }
    for account in accounts_asked(control) {
        let spec = format!("user={account},host=blackbox.invalid,addr={OUTSIDE_ADDRESS}");
        let Ok(answer) = run(sshd, &["-T", "-C", &spec]) else { return InEffect::Unknown };
        if !sshd_files::in_effect(&root, &answer) {
            return InEffect::Not(format!("for the account {account}, a Match block in sshd's files sets other rules than Blackbox's"));
        }
    }
    match reloaded_after(config_changed_at().unwrap_or(0.0)) {
        Some(true) => InEffect::Yes,
        Some(false) => InEffect::Not(NOT_RELOADED.into()),
        None => InEffect::Unknown,
    }
}

/// The ports sshd listens on: what its processes really listen on (a second sshd started by hand
/// on another port included) and what its configuration names. None when neither can be read.
pub fn ports() -> Option<Vec<u16>> {
    let configured: Option<Vec<u16>> = effective().map(|text| text.lines().filter_map(|line| line.strip_prefix("port ")?.trim().parse().ok()).collect());
    let listening = crate::platform::linux::observe::ssh_sessions::listening_ports();
    if configured.is_none() && listening.is_none() {
        return None;
    }
    let mut ports: Vec<u16> = configured.into_iter().flatten().chain(listening.into_iter().flatten()).collect();
    ports.sort_unstable();
    ports.dedup();
    Some(ports)
}

fn accounts() -> Vec<ssh_keys::Account> {
    crate::safe_read::read_regular(Path::new(PASSWD), 4 << 20).map(|bytes| passwd_accounts(&String::from_utf8_lossy(&bytes))).unwrap_or_default()
}

/// Every key of every account's own keys files (sshd's patterns from its effective configuration,
/// ignoring Blackbox's own folder: the person's files are what is inventoried).
pub fn keys(now: u64) -> Inventory {
    let base = Root::system().base_text();
    let patterns: Vec<String> = effective().map(|text| ssh_keys::patterns_from(&text)).unwrap_or_default().into_iter()
        .filter(|pattern| !pattern.starts_with(&base)).collect();
    let patterns = if patterns.is_empty() { ssh_keys::DEFAULT_FILES.iter().map(|item| item.to_string()).collect() } else { patterns };
    let accounts = accounts();
    if accounts.is_empty() {
        return Inventory { complete: false, reason: "the accounts could not be read".into(), read_at: now, ..Default::default() };
    }
    ssh_keys::read(&accounts, &patterns, now)
}

/// Takes *fingerprint* out of *user*'s own keys files.
pub fn remove_key(user: &str, fingerprint: &str) -> Result<usize, String> {
    let account = accounts().into_iter().find(|account| account.name == user).ok_or_else(|| format!("no account named {user}"))?;
    let mut gone = 0;
    for pattern in ssh_keys::DEFAULT_FILES {
        if let Some(path) = ssh_keys::expand(pattern, &account) {
            gone += home_write::writable(&account.home, || ssh_keys::remove_key(&account, &path, fingerprint))?;
        }
    }
    Ok(gone)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live round 1 gap (d): `sshd -T` alone read the files on disk, not the running daemon.
    #[test]
    fn a_reload_counts_only_when_sshd_logged_it_after_the_write() {
        let log = "1796911990.100000 bb sshd[34060]: Server listening on 0.0.0.0 port 22.\n\
                   1796911992.809250 bb sshd[34060]: Received SIGHUP; restarting.\n";
        assert_eq!(reload_logged_after(journal_lines(log).into_iter(), 1796911992.5), Some(true), "reloaded after the write");
        assert_eq!(reload_logged_after(journal_lines(log).into_iter(), 1796911993.0), Some(false), "the reload came before the write");
        let quiet = "1796911995.0 bb sshd[1]: Server listening on :: port 22.\n";
        assert_eq!(reload_logged_after(journal_lines(quiet).into_iter(), 1.0), Some(false), "no reload at all");
    }

    /// Live round 1: with journald keeping nothing, an empty journal read as "not reloaded" and
    /// sshd was reloaded every cycle. These lines are the auth log exactly as Ubuntu 24.04's
    /// rsyslog wrote them.
    #[test]
    fn an_empty_journal_is_no_evidence_and_the_auth_log_answers() {
        assert_eq!(reload_logged_after(journal_lines("").into_iter(), 1.0), None, "nothing kept: could not tell");
        let auth = "2026-12-10T15:24:03.903453+00:00 bb-disp-target sshd[34060]: Received SIGHUP; restarting.\n\
                    2026-12-10T15:24:03.910000+00:00 bb-disp-target sshd[34060]: Server listening on 0.0.0.0 port 22.\n\
                    2026-12-10T15:24:05.000000+00:00 bb-disp-target sshd[99]: Received SIGHUP; restarting.\n";
        let at = rfc3339_seconds("2026-12-10T15:24:03.903453+00:00").unwrap();
        assert!((at - 1796916243.903453).abs() < 1e-3, "{at}");
        assert_eq!(rfc3339_seconds("2026-12-10T17:24:03+02:00"), rfc3339_seconds("2026-12-10T15:24:03Z"));
        assert_eq!(reload_logged_after(auth_log_lines(auth, 34060).into_iter(), at - 1.0), Some(true));
        assert_eq!(reload_logged_after(auth_log_lines(auth, 34060).into_iter(), at + 1.0), Some(false), "another sshd's reload never counts");
        assert_eq!(reload_logged_after(auth_log_lines(auth, 7).into_iter(), 1.0), None, "no line of this listener: could not tell");
        assert_eq!(rfc3339_seconds("Dec"), None);
    }

    #[test]
    fn only_the_listener_is_asked_whether_it_reloaded() {
        assert!(is_listener("sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups", 1));
        assert!(is_listener("/usr/sbin/sshd -D", 1), "an older sshd run by init");
        for session in ["sshd: ops [priv]", "sshd: ops@pts/0", "sshd: ops [preauth]"] {
            assert!(!is_listener(session, 4242), "{session}");
        }
    }
}
