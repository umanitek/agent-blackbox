//! The machine's SSH host public keys (`/etc/ssh/ssh_host_*_key.pub`) for the `ssh` section's
//! `host_keys`: an organisation's runner pins them (`StrictHostKeyChecking yes`) instead of
//! trusting the first key it is shown.
//!
//! Only `.pub` files are opened — a private host key never is — each without following a link and
//! capped in size. A file that is there but is not a readable public key makes the answer
//! incomplete with its name (could-not-tell is never "none"); no host keys at all is complete.
//!
//! ```json
//! "host_keys": [{"key_type": "ssh-ed25519", "fingerprint": "SHA256:…", "public_key": "ssh-ed25519 AAAA…"}]
//! ```

use std::io::Read;
use std::path::Path;

use serde_json::{json, Value};

use crate::ssh_access::keys::{decode_key, fingerprint_of_blob, KEY_TYPES};

/// Where OpenSSH keeps the host keys.
pub const HOST_KEY_DIR: &str = "/etc/ssh";
/// At most this many keys (a server has one per type).
pub const MAX_HOST_KEYS: usize = 8;
/// A public key file is one line; an RSA 16384 key is under 3 KB.
const MAX_KEY_FILE: u64 = 16 * 1024;

/// Whether *name* is a host PUBLIC key file name (`ssh_host_<type>_key.pub`).
fn is_public_key_name(name: &str) -> bool {
    name.strip_prefix("ssh_host_").and_then(|rest| rest.strip_suffix("_key.pub")).is_some_and(|middle| !middle.is_empty())
}

/// `(key_type, fingerprint, "<type> <base64>")` of one public key line; None when it is not one.
pub fn host_key(text: &str) -> Option<Value> {
    let mut words = text.split_whitespace();
    let (key_type, base64) = (words.next()?, words.next()?);
    KEY_TYPES.contains(&key_type).then_some(())?;
    let blob = decode_key(key_type, base64)?;
    Some(json!({"key_type": key_type, "fingerprint": fingerprint_of_blob(&blob), "public_key": format!("{key_type} {base64}")}))
}

fn read_key_file(path: &Path) -> Option<String> {
    let (file, size) = crate::safe_read::open_regular(path)?;
    if size > MAX_KEY_FILE {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_KEY_FILE).read_to_string(&mut text).ok()?;
    Some(text)
}

/// The host public keys in *dir* and, when some could not be read, why ("" otherwise).
pub fn read(dir: &Path) -> (Vec<Value>, String) {
    let mut names: Vec<String> = std::fs::read_dir(dir).into_iter().flatten().flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_public_key_name(name))
        .collect();
    names.sort();
    let mut keys = Vec::new();
    let mut unread = Vec::new();
    for name in names.iter().take(MAX_HOST_KEYS) {
        match read_key_file(&dir.join(name)).as_deref().and_then(host_key) {
            Some(key) => keys.push(key),
            None => unread.push(name.as_str()),
        }
    }
    let mut reasons = Vec::new();
    if !unread.is_empty() {
        reasons.push(format!("host keys that could not be read as public keys: {}", unread.join(", ")));
    }
    if names.len() > MAX_HOST_KEYS {
        reasons.push(format!("more than {MAX_HOST_KEYS} host keys: only the first are listed"));
    }
    (keys, reasons.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("bb-host-keys-{name}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr";
    const ED25519_FP: &str = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE";

    #[test]
    fn public_host_keys_are_read_with_their_fingerprints_and_never_a_private_key() {
        let dir = temp("public");
        std::fs::write(dir.join("ssh_host_ed25519_key.pub"), format!("{ED25519} root@target\n")).unwrap();
        std::fs::write(dir.join("ssh_host_ed25519_key"), "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET\n").unwrap();
        std::fs::write(dir.join("sshd_config"), "Port 22\n").unwrap();
        let (keys, reason) = read(&dir);
        assert_eq!(reason, "");
        assert_eq!(keys, vec![json!({"key_type": "ssh-ed25519", "fingerprint": ED25519_FP, "public_key": ED25519})]);
        assert!(!serde_json::to_string(&keys).unwrap().contains("SECRET"));
    }

    #[test]
    fn a_host_key_file_that_is_not_a_public_key_or_is_a_link_is_said_not_skipped() {
        let dir = temp("odd");
        std::fs::write(dir.join("ssh_host_rsa_key.pub"), "not a key\n").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", dir.join("ssh_host_ecdsa_key.pub")).unwrap();
        let (keys, reason) = read(&dir);
        assert!(keys.is_empty());
        assert!(reason.contains("ssh_host_rsa_key.pub") && reason.contains("ssh_host_ecdsa_key.pub"), "{reason}");
    }

    #[test]
    fn no_host_keys_is_complete_and_empty() {
        let dir = temp("none");
        assert_eq!(read(&dir), (Vec::new(), String::new()));
        assert_eq!(read(&dir.join("missing")), (Vec::new(), String::new()));
    }
}
