//! The last plan the helper applied, kept so a restart re-applies it at once.
//!
//! WHY (E2E 2026-11-21): after a restart or an upgrade the helper started empty and waited for
//! the plugin's next plan — about a minute in which DNS Shield refused nothing and the firewall's
//! table was empty. The plan's exact bytes are saved in the helper's root-only folder each time a
//! new one is applied (verified first when the helper is paired, [`crate::link`]) and read back
//! at start ([`at_start`]).
//!
//! While the verified graph is still downloading (or its node is down) the plugin's plans say `keep_verified`: their
//! graph lists are not whole. Such a plan is kept beside the last whole one ([`NEWEST`]), never over it. WHY kept at
//! all (BB-LINUX-168): during a first download no whole plan exists, so a restarted helper knew none of the person's
//! own blocks, and a site they had blocked answered until the dashboard next sent a plan.
//!
//! Usage: `last_plan::save(home, &body, whole)` after applying; `last_plan::at_start(home)` at start.

use std::path::Path;

use crate::plan::{Kept, Plan};
use crate::{private_files, safe_read};

/// The file, in the helper's root-only folder.
pub const FILE: &str = "last-plan.json";
/// The plan applied after [`FILE`]'s, when its graph lists were not whole; gone once a whole one is saved.
pub const NEWEST: &str = "last-plan-newest.json";
/// The largest saved plan read back (the verified graph's lists are a few megabytes).
pub const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Saves *body* (a plan's exact bytes) owner-only, *whole* when the graph's lists in it are complete; a failure is
/// not fatal — the next plan comes anyway.
pub fn save(home: &Path, body: &[u8], whole: bool) {
    let newest = home.join(NEWEST);
    if !whole {
        let _ = private_files::write(&newest, body);
    } else if private_files::write(&home.join(FILE), body).is_ok() {
        let _ = std::fs::remove_file(newest);   // older than the plan just saved
    }
}

/// The plan to apply at start, and the graph's lists it keeps: the newest plan applied, with the lists of the last
/// whole one when its own were not. None when nothing usable was saved.
pub fn at_start(home: &Path) -> Option<(Plan, Kept)> {
    match (load(&home.join(NEWEST)), load(&home.join(FILE))) {
        (Some(newest), Some(mut whole)) => {
            let lists = whole.take_blocklists();
            Some((newest, whole.kept(&lists)))
        }
        (newest, whole) => newest.or(whole).map(|plan| (plan, Kept::default())),
    }
}

/// The plan saved at *path*, when it reads as one (a damaged or oversized file is ignored).
fn load(path: &Path) -> Option<Plan> {
    let bytes = safe_read::read_regular(path, MAX_BYTES)?;
    let plan: Plan = serde_json::from_slice(&bytes).ok()?;
    (!plan.unchanged && !plan.version.is_empty()).then_some(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn home(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bb-last-plan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_saved_plan_comes_back_at_start_owner_only() {
        let dir = home("saved");
        let body = br#"{"version":"v7","dns":{"enabled":true,"verified":["bad.example"]},"firewall":{"enabled":true,"ips":["1.0.164.165"]}}"#;
        save(&dir, body, true);
        let (plan, _) = at_start(&dir).expect("the saved plan");
        assert_eq!(plan.version, "v7");
        assert!(plan.dns.enabled && plan.firewall.enabled && plan.dns.verified == ["bad.example"]);
        let mode = std::fs::metadata(dir.join(FILE)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0, "only the helper (root) may read it");
    }

    #[test]
    fn nothing_usable_means_nothing_applied() {
        let dir = home("none");
        assert!(at_start(&dir).is_none());                                // none saved yet
        save(&dir, b"not json", true);
        assert!(at_start(&dir).is_none());                                // damaged
        save(&dir, br#"{"unchanged":true,"version":"v1"}"#, true);
        assert!(at_start(&dir).is_none());                                // "unchanged" is not a plan
    }

    const WHOLE: &[u8] = br#"{"version":"v1","dns":{"enabled":true,"verified":["listed.example"],"block":["old.example"]},"firewall":{"enabled":true,"ips":["1.0.164.165"]}}"#;
    const DOWNLOADING: &[u8] = br#"{"version":"v2","keep_verified":true,"dns":{"enabled":true,"block":["mine.example"]},"firewall":{"enabled":true}}"#;

    /// BB-LINUX-168: during a first download a restarted helper refused none of the person's own blocks.
    #[test]
    fn a_block_made_while_the_graph_downloads_is_there_after_a_restart() {
        let dir = home("downloading");
        save(&dir, DOWNLOADING, false);
        let (mut plan, kept) = at_start(&dir).expect("the plan applied during the download");
        plan.keep_from(&kept);
        assert!(plan.take_blocklists().verdict("mine.example").is_some());
    }

    #[test]
    fn a_plan_whose_graph_lists_are_not_whole_never_costs_the_whole_ones() {
        let dir = home("beside");
        save(&dir, WHOLE, true);
        save(&dir, DOWNLOADING, false);
        let (mut plan, kept) = at_start(&dir).unwrap();
        assert_eq!(plan.version, "v2", "the newest is what is applied");
        plan.keep_from(&kept);
        assert_eq!(plan.firewall.ips, ["1.0.164.165"]);
        let lists = plan.take_blocklists();
        assert!(lists.verdict("mine.example").is_some() && lists.verdict("listed.example").is_some());
        assert!(lists.verdict("old.example").is_none(), "a block the person took back since stays taken back");
        save(&dir, WHOLE, true);
        assert_eq!(at_start(&dir).unwrap().0.version, "v1", "a whole plan is newer than what was beside it");
        assert!(!dir.join(NEWEST).exists());
    }
}
