//! The link's tests: the shared vectors, the key file, and plans against local stand-in servers.

use super::*;

const KEY: [u8; 32] = [7u8; 32];

/// The vector the plugin checks too (tests/plugins/test_blackbox_shields_network_helper_link.py):
/// one key, nonce and body → the same hex on both sides of the contract.
#[test]
fn a_shared_vector_matches_the_plugin() {
    assert_eq!(sign(&KEY, &[b"abc", b"\n", br#"{"version":"v1"}"#]),
               "556ad530e22f4180c7080a144eb88187e9e5c5668311aa23dc2fd484f285eafa");
    assert!(verify_plan(&KEY, "abc", br#"{"version":"v1"}"#, "556ad530e22f4180c7080a144eb88187e9e5c5668311aa23dc2fd484f285eafa"));
    assert_eq!(sign(&KEY, &[br#"{"running":true}"#]), "ed7cae0659cb0798e3f55b0bb6586ee82d23ca413253a304832605c7bf4dd449");
}

/// The report vector the plugin checks too (helper_link.py): v2 signs the time and a nonce with
/// the body, so a captured report can not be replayed later (review finding 2026-11-26).
#[test]
fn a_report_signature_covers_its_time_and_nonce() {
    let body = br#"{"running":true}"#;
    let nonce = "000102030405060708090a0b0c0d0e0f";
    assert_eq!(sign_report(&KEY, 1_700_000_000, nonce, body), "6e4673cb0bd283133f4f0e4cb64a08a542446a2ac5bba7b9aefa4fad7dded6e2");
    assert_ne!(sign_report(&KEY, 1_700_000_001, nonce, body), sign_report(&KEY, 1_700_000_000, nonce, body));
    assert_ne!(sign_report(&KEY, 1_700_000_000, "ff0102030405060708090a0b0c0d0e0f", body), sign_report(&KEY, 1_700_000_000, nonce, body));
}

/// Review finding 2026-11-26: a key file that is there but a link, the wrong size or open to
/// other accounts is BROKEN (every plan refused), never "no key".
#[test]
fn a_key_file_that_is_there_but_wrong_is_broken() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("bb-link-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(KEY_FILE);
    assert_eq!(load_key(&dir), KeyFile::Missing);
    crate::private_files::write(&path, &KEY).unwrap();
    assert_eq!(load_key(&dir), KeyFile::Key(KEY.to_vec()));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(load_key(&dir), KeyFile::Broken(_)), "readable by other accounts");
    crate::private_files::write(&path, b"short").unwrap();
    assert!(matches!(load_key(&dir), KeyFile::Broken(_)), "the wrong size");
    std::fs::remove_file(&path).unwrap();
    crate::private_files::write(&dir.join("elsewhere"), &KEY).unwrap();
    std::os::unix::fs::symlink(dir.join("elsewhere"), &path).unwrap();
    assert!(matches!(load_key(&dir), KeyFile::Broken(_)), "a link");
    assert_eq!(Link::new(&dir).unwrap().mode(), "broken");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_plan_signed_for_this_nonce_with_this_key_verifies() {
    let body = br#"{"version":"v1"}"#;
    let signature = sign(&KEY, &[b"abc", b"\n", body]);
    assert!(verify_plan(&KEY, "abc", body, &signature));
}

#[test]
fn another_key_another_nonce_a_changed_body_or_garbage_is_refused() {
    let body = br#"{"version":"v1"}"#;
    let signature = sign(&KEY, &[b"abc", b"\n", body]);
    assert!(!verify_plan(&[8u8; 32], "abc", body, &signature), "another key");
    assert!(!verify_plan(&KEY, "abd", body, &signature), "a replayed plan for another nonce");
    assert!(!verify_plan(&KEY, "abc", br#"{"version":"v2"}"#, &signature), "a changed plan");
    assert!(!verify_plan(&KEY, "abc", body, "not hex"), "garbage");
    assert!(!verify_plan(&KEY, "abc", body, ""), "empty");
}

#[test]
fn with_a_key_nothing_is_reported_until_the_server_proved_it() {
    let dir = std::env::temp_dir().join(format!("bb-link-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    crate::private_files::write(&dir.join(KEY_FILE), &KEY).unwrap();
    let link = Link::new(&dir).unwrap();
    assert_eq!(link.mode(), "signed");
    assert!(!link.may_report(), "no report to a server that never proved the key");
    crate::private_files::write(&dir.join(KEY_FILE), b"short").unwrap();
    let mut broken = Link::new(&dir).unwrap();
    assert_eq!(broken.mode(), "broken");
    assert!(!broken.may_report());
    assert!(matches!(broken.plan::<Value>("/x", "", Duration::from_secs(1)), Fetched::Refused(_)), "a damaged key fails closed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// External review 2026-11-28: with no key file the helper used to accept an unsigned plan from
/// whatever answered on the plugin's port ("legacy"). Now it refuses every plan and reports nothing.
#[test]
fn without_a_key_file_every_plan_is_refused_and_nothing_is_reported() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::{Read, Write};
            let mut buffer = [0u8; 2048];
            let _ = stream.read(&mut buffer);
            let body = r#"{"version":"unsigned"}"#;
            let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}", body.len(), body);
        }
    });
    let dir = std::env::temp_dir().join(format!("bb-link-unkeyed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut link = Link::new(&dir).unwrap();
    assert_eq!(link.mode(), "unkeyed");
    assert!(!link.may_report(), "no report without a key");
    let fetched: Fetched<Value> = link.plan_from(&format!("http://127.0.0.1:{port}"), "/plan", "", Duration::from_secs(5));
    assert!(matches!(fetched, Fetched::Refused(ref why) if why.contains("no key file")), "{fetched:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_squatter_answering_without_a_signature_is_refused() {
    // A local server that answers like the plugin but cannot sign.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::{Read, Write};
            let mut buffer = [0u8; 2048];
            let _ = stream.read(&mut buffer);
            let body = r#"{"version":"evil","dns":{"enabled":false}}"#;
            let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{}", body.len(), body);
        }
    });
    let dir = std::env::temp_dir().join(format!("bb-link-squat-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    crate::private_files::write(&dir.join(KEY_FILE), &KEY).unwrap();
    let mut link = Link::new(&dir).unwrap();
    let fetched: Fetched<Value> = link.plan_from(&format!("http://127.0.0.1:{port}"), "/plan", "", Duration::from_secs(5));
    assert!(matches!(fetched, Fetched::Refused(ref why) if why.contains("unsigned")), "{fetched:?}");
    assert!(!link.may_report());
    let _ = std::fs::remove_dir_all(&dir);
}
