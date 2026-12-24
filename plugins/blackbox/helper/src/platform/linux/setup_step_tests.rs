//! The helper through the password dialog does Set up and nothing else (review A2 on f6aac91a7a).

use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(|word| word.to_string()).collect()
}

#[test]
fn not_through_pkexec_everything_is_as_usual() {
    for args in [vec![], words(&["install", "--from", "x"]), words(&["uninstall"])] {
        assert_eq!(gate(PROGRAM, &args, None), Gate::NotElevated, "{args:?}");
    }
}

#[test]
fn setup_outside_the_dialog_is_refused() {
    assert!(matches!(gate(PROGRAM, &words(&["setup"]), None), Gate::Refused(_)));
}

#[test]
fn through_pkexec_only_setup_by_its_own_name_is_allowed() {
    assert_eq!(gate(PROGRAM, &words(&["setup"]), Some("1000")), Gate::Setup(1000));
    assert_eq!(gate("/usr/local/libexec/blackbox/blackbox-netd", &words(&["setup"]), Some("1000")), Gate::Setup(1000));
}

#[test]
fn through_pkexec_every_other_call_is_refused_before_it_is_read() {
    let refused = [
        vec![],                                                        // the daemon itself
        words(&["uninstall"]),
        words(&["uninstall", "--undo-hardening"]),
        words(&["organisation", "pin", "key", "machine"]),
        words(&["install", "--from", "/tmp/x", "--sha256", "00"]),
        words(&["install", "--key-for", "/root", "--allow-downgrade"]),
        words(&["setup", "--allow-downgrade"]),
        words(&["setup", "extra"]),
        words(&["SETUP"]),
    ];
    for args in refused {
        assert!(matches!(gate(PROGRAM, &args, Some("1000")), Gate::Refused(_)), "{args:?}");
    }
}

#[test]
fn through_pkexec_another_name_of_this_program_is_refused() {
    for called in ["blackbox-sandbox", "/usr/local/libexec/blackbox/blackbox-sandbox", "blackbox-inspect"] {
        assert!(matches!(gate(called, &words(&["setup"]), Some("1000")), Gate::Refused(_)), "{called}");
    }
}

#[test]
fn a_pkexec_uid_that_is_not_a_person_is_refused() {
    for uid in ["", "abc", "-1", "0", "1000x"] {
        assert!(matches!(gate(PROGRAM, &words(&["setup"]), Some(uid)), Gate::Refused(_)), "{uid:?}");
    }
}

/// A home with the fixed key folder, owned by the uid running the tests (the person here).
fn home(name: &str) -> (PathBuf, u32) {
    let dir = std::env::temp_dir().join(format!("bb-setup-step-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join(KEY_FOLDER)).unwrap();
    // The installer makes it 0700 (install_steps::hand_key_to, umask 077); a test machine's umask may be 002.
    fs::set_permissions(dir.join(KEY_FOLDER), fs::Permissions::from_mode(0o700)).unwrap();
    // SAFETY: getuid has no preconditions.
    (dir, unsafe { libc::getuid() })
}

fn request(home: &Path, body: &str, mode: u32) {
    let path = home.join(KEY_FOLDER).join(REQUEST);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
}

const SHA: &str = "aa00000000000000000000000000000000000000000000000000000000000000";
const NOW: u64 = 1_766_512_800;

fn body(from: &str, at: u64) -> String {
    format!(r#"{{"from": "{from}", "issued_at": {at}}}"#)
}

#[test]
fn a_fresh_request_is_read_once_and_used_up() {
    let (dir, person) = home("fresh");
    request(&dir, &body("/home/me/.cache/blackbox/blackbox-netd", NOW - 10), 0o600);
    let read = read_request(&dir, person, NOW).expect("read");
    assert_eq!(read, SetupRequest { from: "/home/me/.cache/blackbox/blackbox-netd".into() });
    assert!(!dir.join(KEY_FOLDER).join(REQUEST).exists(), "used up before anything runs");
    assert!(read_request(&dir, person, NOW).is_err(), "never twice");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_request_that_is_old_early_malformed_or_writable_by_others_is_refused_and_used_up() {
    let cases = [
        (body("/x/blackbox-netd", NOW - REQUEST_SECONDS - 1), 0o600, "old"),
        (body("/x/blackbox-netd", NOW + CLOCK_SLACK_SECONDS + 1), 0o600, "from the future"),
        (body("relative/blackbox-netd", NOW), 0o600, "a relative download"),
        (r#"{"from": "/x"}"#.to_string(), 0o600, "no time"),
        ("not json".to_string(), 0o600, "not JSON"),
        (body("/x/blackbox-netd", NOW), 0o622, "writable by others"),
    ];
    for (text, mode, what) in cases {
        let (dir, person) = home(&what.replace(' ', "-"));
        request(&dir, &text, mode);
        assert!(read_request(&dir, person, NOW).is_err(), "{what}");
        assert!(!dir.join(KEY_FOLDER).join(REQUEST).exists(), "{what}: used up even when refused");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_request_through_a_link_or_owned_by_someone_else_is_refused() {
    let (dir, person) = home("link");
    let elsewhere = dir.join("elsewhere.json");
    fs::write(&elsewhere, body("/x/blackbox-netd", NOW)).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dir.join(KEY_FOLDER).join(REQUEST)).unwrap();
    assert!(read_request(&dir, person, NOW).is_err(), "a link is never followed");
    let (other, _) = home("other-owner");
    request(&other, &body("/x/blackbox-netd", NOW), 0o600);
    assert!(read_request(&other, person + 1, NOW).is_err(), "owned by someone other than the person pkexec names");
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&other);
}

/// A test release key (never a real one): the signing half from fixed bytes.
fn test_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
}

fn statement(key: &ed25519_dalek::SigningKey, version: &str, sha: &str) -> Vec<u8> {
    use base64::Engine;
    use ed25519_dalek::Signer;
    let signature = key.sign(&statement_message(version, sha));
    let signature = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
    format!(r#"{{"version": "{version}", "sha256": "{sha}", "signature": "{signature}"}}"#).into_bytes()
}

#[test]
fn a_statement_signed_by_a_release_key_is_blackboxs() {
    let key = test_key();
    let keys = [key.verifying_key().to_bytes()];
    assert_eq!(verify_release(&statement(&key, "1.10.0", SHA), &keys),
               Ok(Release { version: "1.10.0".into(), sha256: SHA.into() }));
}

#[test]
fn a_statement_not_signed_by_a_release_key_is_refused() {
    let key = test_key();
    let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let keys = [key.verifying_key().to_bytes()];
    let good = String::from_utf8(statement(&key, "1.10.0", SHA)).unwrap();
    let cases = [
        statement(&other, "1.10.0", SHA),                                       // another key
        good.replace("1.10.0", "9.10.0").into_bytes(),                          // the version changed after signing
        good.replace(SHA, &SHA.replace("aa", "bb")).into_bytes(),               // the binary changed after signing
        statement(&key, "1.10.0; rm", SHA),                                     // not a version
        statement(&key, "1.10.0", &SHA.to_uppercase()),                         // not lower-case hex
        b"not json".to_vec(),
    ];
    for (index, case) in cases.iter().enumerate() {
        assert!(verify_release(case, &keys).is_err(), "case {index}");
    }
}

#[test]
fn with_no_release_key_compiled_in_every_statement_is_refused() {
    assert!(RELEASE_KEYS.is_empty(), "a build with a release key must replace this test with one that names it");
    assert!(verify_release(&statement(&test_key(), "1.10.0", SHA), RELEASE_KEYS).is_err());
}

#[test]
fn a_release_older_than_roots_receipt_is_refused_and_a_newer_or_same_one_passes() {
    let (dir, _) = home("receipt");
    let receipt = dir.join("netd-installed");
    fs::write(&receipt, format!("sha256 {SHA}\nversion 1.10.0\n")).unwrap();
    let release = |version: &str| Release { version: version.into(), sha256: SHA.into() };
    assert!(check_receipt(&release("1.9.9"), &receipt).is_err());
    assert!(check_receipt(&release("1.10.0"), &receipt).is_ok() && check_receipt(&release("1.10.1"), &receipt).is_ok());
    assert!(check_receipt(&release("1.0.0"), &dir.join("none")).is_ok(), "no receipt: nothing installed to go below");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_staged_copy_installs_itself_for_the_person_into_their_key_folder_never_as_a_downgrade() {
    let release = Release { version: "1.10.0".into(), sha256: SHA.into() };
    let words = install_words(Path::new("/var/lib/blackbox/.netd-setup-1/blackbox-netd"), &release, 1000, Path::new("/home/me"));
    assert_eq!(words, ["install", "--from", "/var/lib/blackbox/.netd-setup-1/blackbox-netd", "--sha256", SHA,
                       "--owner", "1000", "--key-for", "/home/me/.config/blackbox/helper"]);
}

#[test]
fn a_request_in_a_folder_others_may_write_is_refused() {
    let (dir, person) = home("open-folder");
    fs::set_permissions(dir.join(KEY_FOLDER), fs::Permissions::from_mode(0o770)).unwrap();
    request(&dir, &body("/x/blackbox-netd", NOW), 0o600);
    assert!(read_request(&dir, person, NOW).is_err());
    let _ = fs::remove_dir_all(&dir);
}
