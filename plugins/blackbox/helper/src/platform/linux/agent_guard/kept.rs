//! The rules each RUNNING agent started with, kept until its scope ends.
//!
//! WHY: the watch plan names the policies as they are NOW, by digest, while a running agent's scope
//! carries the digest it STARTED with, so the plan alone can not say a running agent's rules once its
//! policy was changed. The guard remembers them:
//!
//! * a scope's rules are kept from the first time the plan names them until the scope is gone; no
//!   later plan changes them (the person is told a change reaches a running agent at its restart);
//! * they are saved in a file only root reads and writes ([`FILE`]), so a restarted helper finds them
//!   before it has any plan (the dashboard may be down);
//! * each is tied to ONE scope of ONE boot: its path, its cgroup's inode number (the kernel never
//!   gives it twice in a boot) and the boot id. Anything else in the file is dropped, entry by entry.
//!
//! The one part that follows the plan is the store's ports: they are the machine's, not the agent's.
//!
//! ```text
//! let mut kept = Kept::load(Path::new(FILE), Path::new(CGROUP_ROOT), &boot_id());
//! let entries = kept.settle(&scopes, plan.as_ref());   // [(scope, Some(its rules) | None: unknown)]
//! ```
//! Pattern: **Memento** of the plan each agent started under.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use super::{store_ports, AgentRule, Scope, MAX_SCOPES, PLAN_EVERY};
use crate::platform::linux::sandbox::scope;

/// Where the rules are saved: the helper's own folder (0700, root's; it outlives a restart, which
/// `/run/blackbox-netd` does not).
pub const FILE: &str = "/var/lib/blackbox/netd/agent-rules.json";
/// The most bytes read back ([`MAX_SCOPES`] entries of full rules fit).
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// This boot's id; "" when it can not be read (nothing saved is then believed).
pub fn boot_id() -> String {
    fs::read_to_string(BOOT_ID).unwrap_or_default().trim().to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Entry {
    path: String,
    /// The scope's cgroup inode number.
    inode: u64,
    rule: AgentRule,
}

/// The file as written; read back with its entries still raw, so one bad entry drops only itself.
#[derive(Serialize)]
struct Saved<'a> {
    boot: &'a str,
    agents: Vec<&'a Entry>,
}

#[derive(Deserialize)]
struct Raw {
    boot: String,
    agents: Vec<serde_json::Value>,
}

/// The kept rules (see the module doc).
pub struct Kept {
    file: PathBuf,
    root: PathBuf,
    boot: String,
    by_path: BTreeMap<String, Entry>,
    /// What is in memory is not in the file yet.
    unsaved: bool,
    failed_at: Option<Instant>,
}

impl Kept {
    /// The rules saved in *file* for the scopes still running under *root* (the cgroup tree) in *boot*.
    pub fn load(file: &Path, root: &Path, boot: &str) -> Self {
        let mut kept = Kept { file: file.into(), root: root.into(), boot: boot.into(), by_path: BTreeMap::new(),
                              unsaved: false, failed_at: None };
        for entry in read(file, boot) {
            if kept.believed(&entry) {
                kept.by_path.insert(entry.path.clone(), entry);
            }
        }
        kept
    }

    /// Whether *entry* is for a scope still running, and holds that scope's own policy's rules.
    fn believed(&self, entry: &Entry) -> bool {
        let unit = entry.path.rsplit('/').next().unwrap_or_default();
        let digest: String = entry.rule.digest.chars().take(scope::DIGEST_CHARS).collect();
        entry.path.split('/').all(|name| super::safe_name(name) && name != "..")
            && scope::digest_of_unit(unit) == Some(digest.to_ascii_lowercase().as_str())
            && self.inode(&entry.path) == Some(entry.inode)
    }

    fn inode(&self, path: &str) -> Option<u64> {
        fs::metadata(self.root.join(path)).ok().map(|meta| meta.ino())
    }

    /// Each of *scopes* with the rules in force for it: the ones kept, else the ones *plan* names now
    /// (kept from here on), else None (unknown: the caller closes it). Rules whose scope is gone are
    /// forgotten; the file follows every change.
    pub fn settle(&mut self, scopes: &[Scope], plan: Option<&BTreeMap<String, AgentRule>>) -> Vec<(Scope, Option<AgentRule>)> {
        // By the scope's own folder, never by its absence from one look (a look is bounded).
        let gone: Vec<String> = self.by_path.values().filter(|entry| self.inode(&entry.path) != Some(entry.inode))
            .map(|entry| entry.path.clone()).collect();
        for path in gone {
            self.by_path.remove(&path);
            self.unsaved = true;
        }
        for scope in scopes.iter().filter(|scope| !self.by_path.contains_key(&scope.path)).collect::<Vec<_>>() {
            let named = scope::digest_of_unit(&scope.unit).and_then(|digest| plan?.get(digest));
            if let (Some(rule), Some(inode), true) = (named, self.inode(&scope.path), self.by_path.len() < MAX_SCOPES) {
                self.by_path.insert(scope.path.clone(), Entry { path: scope.path.clone(), inode, rule: rule.clone() });
                self.unsaved = true;
            }
        }
        if let Some(plan) = plan.filter(|plan| !plan.is_empty()) {
            let ports = store_ports(plan.values());
            for entry in self.by_path.values_mut().filter(|entry| entry.rule.store_ports != ports) {
                entry.rule.store_ports = ports.clone();
                self.unsaved = true;
            }
        }
        self.save();
        scopes.iter().map(|scope| (scope.clone(), self.by_path.get(&scope.path).map(|entry| entry.rule.clone()))).collect()
    }

    /// Writes the file when it is behind. A failure is said once and tried again every
    /// [`PLAN_EVERY`]; the rules in memory are in force meanwhile.
    fn save(&mut self) {
        if !self.unsaved || self.failed_at.is_some_and(|at| at.elapsed() < PLAN_EVERY) {
            return;
        }
        let saved = Saved { boot: &self.boot, agents: self.by_path.values().collect() };
        let written = serde_json::to_vec(&saved).map_err(std::io::Error::other).and_then(|bytes| {
            self.file.parent().map_or(Ok(()), crate::private_files::ensure_dir)?;
            crate::private_files::write(&self.file, &bytes)
        });
        match written {
            Ok(()) => (self.unsaved, self.failed_at) = (false, None),
            Err(error) => {
                if self.failed_at.is_none() {
                    eprintln!("blackbox-netd: {}: {error}: running agents' network rules are not saved for a helper restart",
                              self.file.display());
                }
                self.failed_at = Some(Instant::now());
            }
        }
    }
}

/// The entries of *file* written in *boot*; none when it is missing, not a plain file, another
/// user's, writable by others, too big or of another boot.
fn read(file: &Path, boot: &str) -> Vec<Entry> {
    let Ok(meta) = fs::symlink_metadata(file) else { return vec![] };
    // SAFETY: geteuid has no preconditions and can not fail.
    let own = meta.uid() == unsafe { libc::geteuid() };
    if boot.is_empty() || !meta.file_type().is_file() || !own || meta.mode() & 0o022 != 0 || meta.len() > MAX_FILE_BYTES {
        return vec![];
    }
    let raw: Option<Raw> = fs::read(file).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok());
    raw.filter(|raw| raw.boot == boot).map(|raw| raw.agents).unwrap_or_default().into_iter().take(MAX_SCOPES)
        .filter_map(|entry| serde_json::from_value(entry).ok()).collect()
}
