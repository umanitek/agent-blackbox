//! `blackbox-inspect`: the read-only collector an organisation's investigators reach over SSH
//! while a machine is frozen, and the same collectors the root helper runs for the engine's own
//! incident report.
//!
//! **How it is reached.** Only by a short-lived SSH certificate from the organisation's authority
//! whose principal is `blackbox-inspect`. sshd's control (`ssh_access::control`) gives that
//! account a `Match User blackbox-inspect` block: `ForceCommand` this program, no TTY, no
//! forwarding of any kind, no key files (certificates only). The account's login shell IS this
//! program, so even `sh -c` is never reached: sshd runs `blackbox-inspect -c <forced command>` and
//! this program reads the investigator's words from `SSH_ORIGINAL_COMMAND`.
//!
//! **What it does.** Parses one inspection strictly ([`grammar`]), reads the system directly —
//! `/proc`, the files, the login records, the journal — NOT Blackbox's own state (it is an
//! independent second look at a machine that may lie), and prints one JSON answer ([`answer`]) on
//! stdout. It never writes, never runs a shell, never follows a link out of what it was asked,
//! and never reports a file's contents, a command line (only its length), a prompt or a secret.
//!
//! * [`grammar`] — the allowlist and its bounded arguments;
//! * [`answer`] — the envelope, sections, the size cap and redaction;
//! * [`utmp`] — login records; [`files`] — hashes, recently changed files, findings logs;
//! * [`host_keys`] — the machine's SSH host public keys, for pinning.
//!
//! The readers themselves are each OS's (`platform/linux/inspect`; elsewhere: not supported, said
//! plainly). Entry: [`crate::platform::inspect_main`].

pub mod answer;
pub mod files;
pub mod grammar;
pub mod held;
pub mod host_keys;
pub mod utmp;

pub use answer::{envelope, refusal, Section};
pub use grammar::{parse, Inspection, Refusal};

/// The account investigators log in as (and the certificate principal its authority must name).
pub const INSPECT_USER: &str = "blackbox-inspect";
/// The program's own name (the copy the helper places, and argv[0] when sshd runs it).
pub const PROGRAM_NAME: &str = "blackbox-inspect";

/// What the program answers on a system without readers (macOS and others, for now).
pub const NOT_SUPPORTED: &str = "inspections are not supported on this system yet";

/// The words the investigator asked, from how the program was started: as sshd's forced command
/// (*args* `-c <anything>`: the words are `SSH_ORIGINAL_COMMAND`, *original*), or by hand (*args*
/// are the words). None when there is nothing to read.
pub fn asked(args: &[String], original: Option<&str>) -> Option<String> {
    match args {
        [flag, _] if flag == "-c" => original.map(str::to_string),
        [] => original.map(str::to_string),
        words => Some(words.join(" ")),
    }
}

/// The exit status for an answer: 0 answered, 2 refused.
pub fn status(answer: &serde_json::Value) -> i32 {
    if answer["ok"] == serde_json::json!(true) { 0 } else { 2 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_forced_command_reads_ssh_original_command_and_never_the_c_string() {
        let forced = vec!["-c".to_string(), "/usr/local/libexec/blackbox/blackbox-inspect".to_string()];
        assert_eq!(asked(&forced, Some("processes")).as_deref(), Some("processes"));
        assert_eq!(asked(&forced, None), None, "a login with no command asks nothing");
        assert_eq!(asked(&["file-hash".into(), "/etc/hosts".into()], None).as_deref(), Some("file-hash /etc/hosts"));
        assert_eq!(asked(&[], Some("ssh")).as_deref(), Some("ssh"));
    }
}
