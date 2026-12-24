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
