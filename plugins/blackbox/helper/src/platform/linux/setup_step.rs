//! The one thing the helper does when started through the password dialog (pkexec, Blackbox's polkit action
//! `org.blackbox.setup`): the dashboard's Set up step, and nothing else (DEC-355, review A2).
//!
//! WHY a gate before everything: pkexec passes the CALLER's own arguments to the program the action names, so without
//! it any local program could show "Blackbox wants to set up or update its system protection helper" and run
//! `uninstall`, `organisation pin`, `install --allow-downgrade`, a second daemon, or an install of its own choosing.
//! So when this process came through pkexec (`PKEXEC_UID` set: pkexec sets it, and only for the process it started
//! as root), [`gate`] allows exactly one call — this program by its own name, with the single word `setup` — before
//! anything else is parsed, and refuses every other (exit [`REFUSED`]).
//!
//! `setup` takes no arguments, and nothing the caller writes is trusted for WHAT gets installed:
//! 1. A request the person's own Blackbox writes just before it asks ([`read_request`]): `setup-request.json` in the
//!    person's FIXED key folder (`~/.config/blackbox/helper`, a protected place no agent may write), read by root part
//!    by part without following links (`home_folder`), the person's alone, at most [`REQUEST_SECONDS`] old, and used up
//!    (removed) before it is judged. It names only the download: `{"from": "/home/me/…/blackbox-netd", "issued_at": N}`.
//! 2. The release statement beside the download (`<from>.release`: `{"version", "sha256", "signature"}`), whose ed25519
//!    signature over [`statement_message`] must verify against a key in [`RELEASE_KEYS`] — compiled into THIS program,
//!    the installed helper root already holds ([`verify_release`]).
//! 3. Root's own receipt: a release older than the installed helper is refused (never a downgrade).
//! 4. The download is copied into a root-only staging folder and that copy's SHA-256 checked against the statement;
//!    then the STAGED copy runs its own install ([`install_words`]: the owner forced to `PKEXEC_UID`, the key handed to
//!    that person's fixed folder), with an empty environment. WHY the new copy installs itself: an install writes its
//!    receipt and judges downgrades by its OWN version, so the old helper must never install another binary.

use std::path::{Path, PathBuf};


/// The one word allowed through the dialog.
pub const SETUP: &str = "setup";
/// The request's file, in the person's fixed key folder.
pub const REQUEST: &str = "setup-request.json";
/// The person's fixed key folder, below their home (`kernel/system_helper/platform/linux.py` `user_key_folder`).
pub const KEY_FOLDER: &str = ".config/blackbox/helper";
/// How old a request may be (its `issued_at`, seconds): the dashboard writes it just before it asks.
pub const REQUEST_SECONDS: u64 = 120;
/// How far in the future a request's time may be (a clock read a moment apart).
pub const CLOCK_SLACK_SECONDS: u64 = 5;
/// The largest request read.
pub const MAX_REQUEST_BYTES: u64 = 4096;
/// The exit code of a refused call (pkexec's own for "not run").
pub const REFUSED: i32 = 126;
/// The program's own name (the one polkit's action names).
pub const PROGRAM: &str = "blackbox-netd";

/// What a start of this program is, as far as the dialog goes.
#[derive(Debug, PartialEq, Eq)]
pub enum Gate {
    /// Not started through pkexec: everything as usual.
    NotElevated,
    /// Through pkexec, the one allowed call: Set up for the person with this uid.
    Setup(u32),
    /// Through pkexec, anything else: refused, with why.
    Refused(String),
}

/// What [`read_request`] found: the download Set up is asked to install.
#[derive(Debug, PartialEq, Eq)]
pub struct SetupRequest {
    pub from: PathBuf,
}

/// A release statement whose signature verified: the helper version and the SHA-256 of its binary.
#[derive(Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub sha256: String,
}

/// The public keys whose signature makes a release statement ([`statement_message`]) Blackbox's own.
///
/// WHY empty: the release key is made and kept by whoever signs releases, and a build carries its public half only once
/// releases are signed. Until then [`verify_release`] refuses every statement: Set up through Blackbox's dialog updates
/// nothing (fail-closed), and an update goes through the first-install path (`/bin/sh` under polkit's own message).
pub const RELEASE_KEYS: &[[u8; 32]] = &[];
/// The largest release statement read.
pub const MAX_STATEMENT_BYTES: u64 = 4096;
/// The release statement's file name: the download's, with this added.
pub const STATEMENT_SUFFIX: &str = ".release";

/// The bytes a release statement's signature covers.
pub fn statement_message(version: &str, sha256: &str) -> Vec<u8> {
    format!("blackbox-netd release\nversion {version}\nsha256 {sha256}\n").into_bytes()
}

/// The release a statement names, when its signature over [`statement_message`] verifies against one of *keys* (the
/// program's own [`RELEASE_KEYS`]). The version must be dotted numbers and the SHA-256 64 lower-case hex characters.
pub fn verify_release(statement: &[u8], keys: &[[u8; 32]]) -> Result<Release, String> {
    use base64::Engine;
    let value: serde_json::Value = serde_json::from_slice(statement).map_err(|_| "the release statement is not JSON")?;
    let field = |name: &str| value.get(name).and_then(|field| field.as_str()).map(str::to_string);
    let version = field("version")
        .filter(|version| !version.is_empty() && version.split('.').all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())))
        .ok_or("the release statement's version is not dotted numbers")?;
    let sha256 = field("sha256")
        .filter(|sha| sha.len() == 64 && sha.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or("the release statement's sha256 is not 64 lower-case hex characters")?;
    let signature = field("signature")
        .and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok())
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .map(|bytes| ed25519_dalek::Signature::from_bytes(&bytes))
        .ok_or("the release statement's signature is not 64 bytes of base64")?;
    let message = statement_message(&version, &sha256);
    let signed = keys.iter().any(|key| ed25519_dalek::VerifyingKey::from_bytes(key)
        .is_ok_and(|key| key.verify_strict(&message, &signature).is_ok()));
    if !signed {
        return Err("the release statement is not signed by a Blackbox release key this helper carries".into());
    }
    Ok(Release { version, sha256 })
}

/// Refuses a release older than the helper root's *receipt* says is installed (a missing receipt or one without a
/// version: nothing to go below). The same release (a repair) and a newer one pass.
pub fn check_receipt(release: &Release, receipt: &Path) -> Result<(), String> {
    let installed = std::fs::read_to_string(receipt).ok().and_then(|text| {
        text.lines().find_map(|line| line.strip_prefix("version ").map(|version| version.trim().to_string()))
    });
    match installed {
        Some(installed) if crate::install_steps::version_older(&release.version, &installed) => Err(format!(
            "the release ({}) is older than the helper installed here ({installed})", release.version)),
        _ => Ok(()),
    }
}

/// The words the staged copy's install runs with (after its own path): its own staged path and the statement's
/// SHA-256, the owner forced to *person* and the key folder to theirs below *home*; never `--allow-downgrade`.
pub fn install_words(staged: &Path, release: &Release, person: u32, home: &Path) -> Vec<String> {
    let staged = staged.to_string_lossy().into_owned();
    let key_folder = home.join(KEY_FOLDER).to_string_lossy().into_owned();
    ["install", "--from", &staged, "--sha256", &release.sha256, "--owner", &person.to_string(), "--key-for", &key_folder]
        .map(str::to_string).to_vec()
}

/// What this start may do. *called* is argv[0], *args* the words after it, *pkexec_uid* the `PKEXEC_UID` variable.
///
/// WHY keyed on `PKEXEC_UID`: pkexec clears the environment and then sets it itself to the uid that asked, so a caller
/// of pkexec can neither leave it out nor choose it. A process that sets it by hand without pkexec is not root and
/// only gets a refusal. A root script that starts this program from inside a pkexec'd shell (the first install's fixed
/// `/bin/sh` step) must start it without the variable (`env -u PKEXEC_UID`): that shell already holds root, under
/// polkit's own message, so dropping it opens nothing.
pub fn gate(called: &str, args: &[String], pkexec_uid: Option<&str>) -> Gate {
    let Some(uid) = pkexec_uid else {
        return if args.first().map(String::as_str) == Some(SETUP) {
            Gate::Refused("`setup` runs only through Blackbox's password dialog (pkexec)".into())
        } else {
            Gate::NotElevated
        };
    };
    let refused = |what: &str| Gate::Refused(format!("through the password dialog this program runs only Blackbox's Set up step: {what} is refused"));
    if Path::new(called).file_name().and_then(|name| name.to_str()) != Some(PROGRAM) {
        return refused("this program under another name");
    }
    if args.len() != 1 || args[0] != SETUP {
        return refused(&format!("`{}`", args.join(" ")));
    }
    match uid.parse::<u32>() {
        Ok(person) if person != 0 && uid.bytes().all(|byte| byte.is_ascii_digit()) => Gate::Setup(person),
        _ => refused("a PKEXEC_UID that is not a person's"),
    }
}

/// The person's Set up request, read once and removed before anything runs, from *home*'s fixed key folder; *person*
/// (pkexec's uid) must own the folder and the file, neither writable by anyone else; *now* is seconds since 1970.
pub fn read_request(home: &Path, person: u32, now: u64) -> Result<SetupRequest, String> {
    let folder = crate::home_folder::open_below(home, KEY_FOLDER, person)
        .map_err(|why| format!("the Set up request's folder could not be opened ({why:?})"))?;
    // SAFETY: fstat into a zeroed buffer owned here, on our open directory.
    let mut held: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(std::os::fd::AsRawFd::as_raw_fd(&folder), &mut held) } != 0 || !owned_alone(&held, person) {
        return Err("the Set up request's folder is not the person's alone".into());
    }
    let facts = folder.stat(REQUEST).ok_or("there is no Set up request")?;
    let bytes = folder.read_regular(REQUEST, MAX_REQUEST_BYTES);
    // Used up before it is judged, so a refused request is never tried again.
    folder.remove(REQUEST).map_err(|error| format!("the Set up request could not be used up: {error}"))?;
    if facts.st_mode & libc::S_IFMT != libc::S_IFREG || !owned_alone(&facts, person) {
        return Err("the Set up request is not a file of the person's alone".into());
    }
    parse(&bytes.ok_or("the Set up request could not be read")?, now)
}

fn owned_alone(facts: &libc::stat, person: u32) -> bool {
    facts.st_uid == person && facts.st_mode & 0o022 == 0
}

fn parse(bytes: &[u8], now: u64) -> Result<SetupRequest, String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "the Set up request is not JSON")?;
    let from = value.get("from").and_then(|from| from.as_str()).filter(|from| from.starts_with('/'))
        .ok_or("the Set up request names no absolute download")?;
    let issued = value.get("issued_at").and_then(|at| at.as_u64()).ok_or("the Set up request has no time")?;
    if issued > now + CLOCK_SLACK_SECONDS || now.saturating_sub(issued) > REQUEST_SECONDS {
        return Err(format!("the Set up request is not from the last {REQUEST_SECONDS} seconds"));
    }
    Ok(SetupRequest { from: PathBuf::from(from) })
}

/// The program's start, before anything else: `Some(exit code)` when it came through pkexec (Set up ran, or the call
/// was refused), None when it did not.
pub fn main(called: &str, args: &[String]) -> Option<i32> {
    match gate(called, args, std::env::var("PKEXEC_UID").ok().as_deref()) {
        Gate::NotElevated => None,
        Gate::Refused(why) => {
            eprintln!("blackbox-netd: {why}");
            Some(REFUSED)
        }
        Gate::Setup(person) => Some(run(person)),
    }
}

/// The system PATH the staged install runs with (its environment is otherwise empty).
const SYSTEM_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

fn run(person: u32) -> i32 {
    match set_up(person) {
        Ok(code) => code,
        Err(why) => {
            eprintln!("blackbox-netd: {why}: nothing was set up");
            REFUSED
        }
    }
}

/// Steps 1–4 of the module doc, then the staged copy's install; its exit code.
fn set_up(person: u32) -> Result<i32, String> {
    let home = PathBuf::from(super::sandbox::system::passwd_home(person).ok_or("the person pkexec names has no home folder")?);
    let request = read_request(&home, person, crate::state::now())?;
    let mut statement_path = request.from.clone().into_os_string();
    statement_path.push(STATEMENT_SUFFIX);
    let statement = crate::safe_read::read_regular(Path::new(&statement_path), MAX_STATEMENT_BYTES)
        .ok_or("the download has no release statement beside it")?;
    let release = verify_release(&statement, RELEASE_KEYS)?;
    check_receipt(&release, Path::new(super::install::RECEIPT_PATH))?;
    let staging = Path::new(super::install::LIB).join(format!(".netd-setup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    crate::private_files::ensure_dir(&staging).map_err(|error| format!("{}: {error}", staging.display()))?;
    let result = crate::install_steps::stage(&request.from, &release.sha256, &staging).and_then(|staged| {
        std::process::Command::new(&staged).args(install_words(&staged, &release, person, &home))
            .env_clear().env("PATH", SYSTEM_PATH).current_dir("/").status()
            .map(|status| status.code().unwrap_or(1)).map_err(|error| format!("the staged helper could not be started: {error}"))
    });
    let _ = std::fs::remove_dir_all(&staging);
    result
}

#[cfg(test)]
#[path = "setup_step_tests.rs"]
mod tests;
