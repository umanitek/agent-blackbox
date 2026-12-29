//! The real program, started as pkexec would start it (`PKEXEC_UID` set), refuses every call but `setup` BEFORE
//! anything else, even before its "must run as root" check: review A2 on f6aac91a7a.
#![cfg(target_os = "linux")]

use std::process::Command;

fn through_pkexec(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_blackbox-netd")).args(args).env("PKEXEC_UID", "1000").output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn every_call_but_setup_is_refused_through_pkexec() {
    for args in [&["uninstall"][..], &["organisation", "pin", "k", "m"], &["install", "--from", "/tmp/x", "--sha256", "00"], &[]] {
        let (code, said) = through_pkexec(args);
        assert_eq!(code, 126, "{args:?}: {said}");
        assert!(said.contains("only Blackbox's Set up step"), "{args:?}: {said}");
    }
}

/// Live round 2026-12-24 (the pairing dialog said "/bin/true"): the copy the install places as `blackbox-confirm`, the
/// program Blackbox's own polkit action org.blackbox.confirm runs, reads nothing and answers 0 under pkexec, whatever
/// its arguments, and does nothing else; under the helper's own name the same call is still refused.
#[test]
fn the_confirm_copy_answers_0_through_pkexec_and_does_nothing() {
    let folder = std::env::temp_dir().join(format!("bb-confirm-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let confirm = folder.join("blackbox-confirm");
    std::fs::copy(env!("CARGO_BIN_EXE_blackbox-netd"), &confirm).unwrap();
    for args in [&[][..], &["setup"], &["uninstall"], &["install", "--from", "/tmp/x", "--sha256", "00"]] {
        let out = Command::new(&confirm).args(args).env("PKEXEC_UID", "1000").output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{args:?}: it said something");
        let plain = Command::new(&confirm).args(args).output().unwrap();
        assert_eq!(plain.status.code(), Some(0), "{args:?} without pkexec");
    }
    let _ = std::fs::remove_dir_all(&folder);
    assert_eq!(through_pkexec(&[]).0, 126, "under its own name nothing changed");
}
