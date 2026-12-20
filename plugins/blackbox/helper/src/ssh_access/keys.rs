//! `authorized_keys` lines, read as root and never trusted: the options (quoted strings honoured),
//! the key type, the key's OpenSSH SHA256 fingerprint (worked out from its bytes) and the comment.
//! What leaves the helper is the fingerprint, type, capped comment, account and file — never a key
//! or a whole file.

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The key types a line may hold (OpenSSH's user keys still in use).
pub const KEY_TYPES: &[&str] = &[
    "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
];
/// The longest comment reported.
pub const MAX_COMMENT: usize = 120;
/// The longest line read (an RSA-16384 key with options stays well under it).
pub const MAX_LINE: usize = 16_384;

/// One key line of one account's file.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthorizedKey {
    pub user: String,
    pub file: String,
    /// The options as written ("" for none), e.g. `from="10.0.0.0/8",no-pty`.
    pub options: String,
    pub key_type: String,
    /// The key's base64, as written.
    pub key: String,
    pub fingerprint: String,
    pub comment: String,
    pub cert_authority: bool,
}

impl AuthorizedKey {
    /// `<type> <base64>`: the key without options or comment.
    pub fn public_key(&self) -> String {
        format!("{} {}", self.key_type, self.key)
    }

    /// The report's shape (never the key itself).
    pub fn report(&self) -> Value {
        json!({"user": self.user, "file": self.file, "fingerprint": self.fingerprint, "key_type": self.key_type,
               "comment": self.comment, "cert_authority": self.cert_authority})
    }
}

/// Every key that can log in, as read. *complete* false: some file could not be read (never
/// read that as "no keys"), *reason* says which.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Inventory {
    pub keys: Vec<AuthorizedKey>,
    pub complete: bool,
    pub reason: String,
    pub read_at: u64,
}

impl Inventory {
    pub fn report(&self) -> Value {
        json!({"keys": self.keys.iter().map(AuthorizedKey::report).collect::<Vec<_>>(), "complete": self.complete,
               "reason": self.reason, "read_at": self.read_at})
    }
}

/// OpenSSH's SHA256 fingerprint of a key's wire bytes.
pub fn fingerprint_of_blob(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

/// The wire bytes of `<base64>` for *key_type*, when they decode and name that type inside.
pub fn decode_key(key_type: &str, base64: &str) -> Option<Vec<u8>> {
    let blob = STANDARD.decode(base64).ok()?;
    let size = u32::from_be_bytes(blob.get(..4)?.try_into().ok()?) as usize;
    (blob.get(4..4 + size)? == key_type.as_bytes()).then_some(blob)
}

/// The fingerprint of a `<type> <base64> [comment]` line; None when it is not a public key.
pub fn fingerprint_of(public_key: &str) -> Option<String> {
    let mut words = public_key.split_whitespace();
    let (key_type, base64) = (words.next()?, words.next()?);
    KEY_TYPES.contains(&key_type).then_some(())?;
    decode_key(key_type, base64).map(|blob| fingerprint_of_blob(&blob))
}

/// Splits the options off the front of *line*: (options, rest). Quoted strings may hold spaces.
fn split_options(line: &str) -> (&str, &str) {
    let mut quoted = false;
    for (index, char) in line.char_indices() {
        match char {
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => return (&line[..index], line[index..].trim_start()),
            _ => {}
        }
    }
    (line, "")
}

/// The options one by one, split at the commas outside any quoted value (`from="a,b"` is one).
pub fn option_list(options: &str) -> Vec<&str> {
    let mut quoted = false;
    let mut start = 0;
    let mut list = vec![];
    for (index, char) in options.char_indices().chain(std::iter::once((options.len(), ','))) {
        match char {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                let option = options[start..index].trim();
                if !option.is_empty() {
                    list.push(option);
                }
                start = index + 1;
            }
            _ => {}
        }
    }
    list
}

/// Whether the options name `cert-authority` (outside any quoted value).
fn has_option(options: &str, name: &str) -> bool {
    option_list(options).iter().any(|option| option.eq_ignore_ascii_case(name))
}

/// One line of *user*'s *file*; None for a blank line, a comment or anything that is not a key.
pub fn parse_line(user: &str, file: &str, line: &str) -> Option<AuthorizedKey> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.len() > MAX_LINE {
        return None;
    }
    let first = line.split_whitespace().next()?;
    let (options, rest) = if KEY_TYPES.contains(&first) { ("", line) } else { split_options(line) };
    let mut words = rest.splitn(3, char::is_whitespace);
    let (key_type, key) = (words.next()?, words.next()?);
    KEY_TYPES.contains(&key_type).then_some(())?;
    let blob = decode_key(key_type, key)?;
    let comment: String = words.next().unwrap_or("").trim().chars().filter(|c| (' '..='~').contains(c)).take(MAX_COMMENT).collect();
    Some(AuthorizedKey { user: user.into(), file: file.into(), options: options.into(), key_type: key_type.into(), key: key.into(),
                         fingerprint: fingerprint_of_blob(&blob), comment, cert_authority: has_option(options, "cert-authority") })
}

/// Every key line of one file's *text*.
pub fn parse_file(user: &str, file: &str, text: &str) -> Vec<AuthorizedKey> {
    text.lines().filter_map(|line| parse_line(user, file, line)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made with ssh-keygen; the fingerprints are what `ssh-keygen -lf` printed.
    const LAPTOP: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA laptop";
    pub const LAPTOP_FP: &str = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ";
    const CA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr ca";
    const CA_FP: &str = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE";

    #[test]
    fn a_fingerprint_is_the_one_ssh_keygen_prints() {
        assert_eq!(fingerprint_of(LAPTOP).as_deref(), Some(LAPTOP_FP));
        assert_eq!(fingerprint_of(CA).as_deref(), Some(CA_FP));
        assert_eq!(fingerprint_of("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA"), None, "type must match the bytes");
    }

    #[test]
    fn options_quoted_spaces_and_cert_authority_are_read() {
        let line = format!("from=\"10.0.0.0/8,192.168.1.1\",command=\"echo a, b\",no-pty {LAPTOP} extra words");
        let key = parse_line("ops", "/home/ops/.ssh/authorized_keys", &line).unwrap();
        assert_eq!(key.options, "from=\"10.0.0.0/8,192.168.1.1\",command=\"echo a, b\",no-pty");
        assert_eq!((key.fingerprint.as_str(), key.comment.as_str(), key.cert_authority), (LAPTOP_FP, "laptop extra words", false));
        let ca = parse_line("ops", "f", &format!("cert-authority,principals=\"ops\" {CA}")).unwrap();
        assert!(ca.cert_authority && ca.fingerprint == CA_FP);
        assert!(!parse_line("ops", "f", &format!("command=\"cert-authority\" {LAPTOP}")).unwrap().cert_authority);
    }

    #[test]
    fn comments_blank_lines_and_garbage_are_skipped() {
        let text = format!("# a comment\n\n{LAPTOP}\nnot a key at all\nssh-ed25519 !!!notbase64\n");
        let keys = parse_file("ops", "f", &text);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].public_key(), LAPTOP.rsplit_once(' ').unwrap().0);
    }
}
