//! What sshd must be given while SSH access is strict or maximum, or the machine is frozen — built
//! from the plan's approved entries and the keys the accounts' own files hold. Pure: the platform
//! writes it (`platform::sshd_files`).
//!
//! sshd reads ONLY Blackbox's files then (`AuthorizedKeysFile <base>/authorized/%u`), so a key
//! someone adds to an account's own `authorized_keys` can not log in until it is approved. Each
//! account's file holds the approved keys found in its own file and the organisation's keys named
//! for that account. Only RESTRICTING options are copied from the account's own line
//! ([`RESTRICTING`]: `command=`, `restrict`, `no-*`…); `from=`, `environment=`, `permitopen=` and
//! the like never are, and the entry's sources are the line's only `from=` (review round 3, E6: an
//! account's own `from="*"` beat the organisation's sources).
//!
//! **Certificate authorities** (E4): an authority that names accounts is written into EACH of those
//! accounts' files as `cert-authority,principals="<account>" <key>`, so it reaches only its own
//! accounts — never `TrustedUserCAKeys`, where any trusted authority could sign for any account
//! another authority lists. With the machine's id known ([`build`]'s *machine*), the principal is
//! `<account>@<machine id>`: a certificate made for another machine is refused here. Only the
//! person's own authority naming no accounts goes to `ca.pub` (their choice: any account, the
//! certificate's principal naming it); an organisation authority naming none is not valid.
//! Passwords, keyboard-interactive, key and principal commands, GSSAPI and host-based logins are
//! off: each is a way in that never reads Blackbox's files (review round 3, E2).
//!
//! **Inspections** (an organisation's investigators): an authority from the organisation whose
//! users include `blackbox-inspect` turns them on ([`inspections_enabled`]). The drop-in then ends
//! with a `Match User blackbox-inspect` block — the read-only collector forced, no TTY, no
//! forwarding of any kind, certificates only (`AuthorizedKeysFile none`) — and the platform keeps
//! the account and the collector only while this holds. A person's own entry never turns it on.
//!
//! **Lockout guard:** judged on what is BUILT, not on the entries (E5): when the files would let
//! nobody but the inspection account in, nothing is written ([`LOCKOUT`]) and sshd stays as it is —
//! an entry can write nothing (a fingerprint-only key on no account, a key approved for an account
//! whose file lacks it, a public key that does not decode). The plugin refuses the same at write time. The guard only stops sshd being CLOSED
//! with nothing approved; it never re-opens sshd once Blackbox holds it ([`Closing::Held`]) or
//! while the machine is frozen: then the files are written with what is still approved, even
//! nothing ([`CLOSED_EMPTY`]) — an expired or revoked key must stop working, not stay in sshd's files.
//!
//! **A held sshd** ([`held`], BB-024): when the last way in goes because entries EXPIRED or were
//! REVOKED, that is applied (a revocation is never held back). When it goes because a new plan
//! simply names nobody a person could use (live round 5: an organisation's Strict approving only
//! the inspection authority), that tightening is refused like a fresh one — the same sentence —
//! and sshd keeps what it was given, minus the plan's revocations. To cut someone off, revoke.
//! What is kept still EXPIRES: each written line carries its approval's expiry ([`Control::expires`]),
//! and a kept line whose approval has run out is dropped like a revoked one (review finding against
//! FIX-0703: a key the refused plan no longer named kept logging in past its expiry).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::keys::{fingerprint_of, Inventory};
use crate::inspect::INSPECT_USER;
use super::plan::{AccessPlan, Approved};

pub const LOCKOUT: &str = "SSH access was not tightened: no approved key or certificate authority, so nobody could log in";
/// Said when sshd is held (or frozen) and nothing approved is left: every SSH login is refused.
pub const CLOSED_EMPTY: &str = "no approved key or certificate authority is valid now: sshd refuses every SSH login";

/// Whether sshd may be closed with nothing approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closing {
    /// sshd is not held yet: the lockout guard applies (nothing approved, nothing written).
    Fresh,
    /// sshd is held already, or the machine is frozen: what is approved now is written, even nothing.
    Held,
}
/// The marker every line Blackbox writes carries (its comment), so a person reading the file knows.
pub const MARK: &str = "blackbox-approved";

/// One account's keys file: its lines, in order.
pub type KeysFile = String;

/// The options copied from an account's own line: each only ever takes something away. Anything
/// else (`from=`, `environment=`, `permitopen=`, `permitlisten=`, `tunnel=`, `principals=`,
/// `cert-authority`, `no-touch-required`) is dropped (see the module doc).
pub const RESTRICTING: &[&str] = &["command", "restrict", "no-agent-forwarding", "no-port-forwarding", "no-pty", "no-user-rc",
                                   "no-x11-forwarding", "expiry-time", "verify-required", "agent-forwarding", "port-forwarding",
                                   "pty", "user-rc", "x11-forwarding"];

/// What sshd is given (kept in root's state as what sshd holds: [`held`] keeps it when it refuses).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Control {
    /// Account name -> the keys file sshd reads for it (keys and `cert-authority` lines).
    pub authorized: BTreeMap<String, KeysFile>,
    /// The person's own authorities naming no account (`TrustedUserCAKeys`), one per line ("" for none).
    pub authorities: String,
    /// Revoked fingerprints (sshd refuses those keys and certificates).
    pub revoked: Vec<String>,
    /// The organisation enables inspections: the `blackbox-inspect` rule is given to sshd.
    pub inspect: bool,
    /// When each written line's approval runs out (unix seconds), keyed [`expiry_key`]: account (or
    /// [`ANY_ACCOUNT`] for `authorities`) and fingerprint. Lines approved for good have no entry.
    /// Kept with the control in root's state, so a control [`held`] keeps still expires ([`Control::expiring`]).
    pub expires: BTreeMap<String, u64>,
}

/// The account part of an [`expiry_key`] for the lines in `authorities` (they name no account).
pub const ANY_ACCOUNT: &str = "*";

/// The [`Control::expires`] key of the line for *fingerprint* in *account*'s file.
pub fn expiry_key(account: &str, fingerprint: &str) -> String {
    format!("{account} {fingerprint}")
}

/// The fingerprint of a written line (`… <type> <base64> MARK`: options, even a quoted command, come first).
fn line_fingerprint(line: &str) -> Option<String> {
    let words: Vec<&str> = line.split_whitespace().rev().take(3).collect();
    if words.len() == 3 { fingerprint_of(&format!("{} {}", words[2], words[1])) } else { None }
}

/// Notes that the line for *fingerprint* in *account* is approved until *expires_at* (0 = for good).
/// WHY the latest wins: the same key may be approved twice; it is in sshd while any approval lives.
fn note_expiry(expires: &mut BTreeMap<String, u64>, account: &str, fingerprint: &str, expires_at: u64) {
    let until = expires.entry(expiry_key(account, fingerprint)).or_insert(expires_at);
    *until = if *until == 0 || expires_at == 0 { 0 } else { (*until).max(expires_at) };
}

/// True when an organisation authority alive at *now*, not revoked and valid, names the
/// `blackbox-inspect` account (a person's own entry never does: the plugin refuses it too).
pub fn inspections_enabled(plan: &AccessPlan, now: u64) -> bool {
    usable(plan, now).iter().any(|entry| entry.is_authority() && entry.origin == "organisation"
        && entry.users.iter().any(|user| user == INSPECT_USER) && fingerprint_of(&entry.public_key).as_deref() == Some(entry.fingerprint.as_str()))
}

/// An account name sshd's `%u` can be, and safe as a file name.
pub fn valid_user(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('a'..='z' | '_')) && name.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
}

fn valid_fingerprint(text: &str) -> bool {
    text.len() == 50 && text.starts_with("SHA256:") && text[7..].chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
}

fn usable<'a>(plan: &'a AccessPlan, now: u64) -> Vec<&'a Approved> {
    let revoked: BTreeSet<&str> = plan.revoked.iter().map(String::as_str).collect();
    plan.approved.iter().filter(|entry| entry.alive(now) && !revoked.contains(entry.fingerprint.as_str()) && entry.scoped()).collect()
}

/// The restricting options of *options* ([`RESTRICTING`]), in order.
fn restricting(options: &str) -> Vec<&str> {
    super::keys::option_list(options).into_iter()
        .filter(|option| RESTRICTING.contains(&option.split('=').next().unwrap_or("").trim().to_ascii_lowercase().as_str())).collect()
}

/// The options of a written line: *extra* first (e.g. `cert-authority,principals=…`), then the
/// entry's sources as the only `from=`, then what *own* (the account's own options) restricts.
fn options_for(extra: &[String], own: &str, sources: &[String]) -> String {
    let valid: Vec<&str> = sources.iter().map(String::as_str).filter(|s| crate::platform::source(s).is_some()).collect();
    let mut list: Vec<String> = extra.to_vec();
    if !valid.is_empty() {
        list.push(format!("from=\"{}\"", valid.join(",")));
    }
    list.extend(restricting(own).into_iter().map(str::to_string));
    list.join(",")
}

fn line(options: &str, public_key: &str) -> String {
    if options.is_empty() { format!("{public_key} {MARK}\n") } else { format!("{options} {public_key} {MARK}\n") }
}

/// The control for *plan* and the keys found (*inventory*) at *now*, certificates bound to
/// *machine* when this machine's id is known; Err with why when nothing may be applied (the
/// lockout guard, or the plugin's own refusal — both only while *closing* is [`Closing::Fresh`]; a
/// held or frozen sshd gets what is approved now, even nothing).
pub fn build(plan: &AccessPlan, inventory: &Inventory, now: u64, closing: Closing, machine: Option<&str>) -> Result<Control, String> {
    if closing == Closing::Fresh {
        if let Some(refused) = plan.refused.as_ref().filter(|text| !text.is_empty()) {
            return Err(refused.clone());
        }
    }
    let entries = usable(plan, now);
    let mut control = Control::default();
    let add = |control: &mut Control, user: &str, options: String, public_key: &str| {
        let file = control.authorized.entry(user.to_string()).or_default();
        let written = line(&options, public_key);
        if !file.contains(&written) {
            file.push_str(&written);
        }
    };
    for key in inventory.keys.iter().filter(|key| valid_user(&key.user) && !key.cert_authority && key.user != INSPECT_USER) {
        let approving = |e: &&&Approved| e.fingerprint == key.fingerprint && !e.is_authority() && e.lets_in(&key.user);
        if let Some(entry) = entries.iter().find(approving) {
            add(&mut control, &key.user, options_for(&[], &key.options, &entry.sources), &key.public_key());
            for entry in entries.iter().filter(approving) {   // the line lives while any approval of it does
                note_expiry(&mut control.expires, &key.user, &key.fingerprint, entry.expires_at);
            }
        }
    }
    let decodes = |e: &&&Approved| fingerprint_of(&e.public_key).as_deref() == Some(e.fingerprint.as_str());
    for entry in entries.iter().filter(|e| !e.is_authority() && !e.public_key.is_empty()).filter(decodes) {
        for user in entry.users.iter().filter(|user| valid_user(user) && user.as_str() != INSPECT_USER) {
            add(&mut control, user, options_for(&[], "", &entry.sources), &entry.public_key);
            note_expiry(&mut control.expires, user, &entry.fingerprint, entry.expires_at);
        }
    }
    for entry in entries.iter().filter(|e| e.is_authority()).filter(decodes) {
        if entry.users.is_empty() {
            control.authorities.push_str(&format!("{} {MARK}\n", entry.public_key));   // the person's own, any account
            note_expiry(&mut control.expires, ANY_ACCOUNT, &entry.fingerprint, entry.expires_at);
            continue;
        }
        for user in entry.users.iter().filter(|user| valid_user(user)) {
            let principal = machine.map_or_else(|| user.clone(), |machine| format!("{user}@{machine}"));
            let extra = ["cert-authority".to_string(), format!("principals=\"{principal}\"")];
            add(&mut control, user, options_for(&extra, "", &entry.sources), &entry.public_key);
            note_expiry(&mut control.expires, user, &entry.fingerprint, entry.expires_at);
        }
    }
    control.expires.retain(|_, until| *until != 0);   // approved for good: no entry
    control.inspect = inspections_enabled(plan, now);
    if !control.inspect {
        control.authorized.remove(INSPECT_USER);
    }
    if closing == Closing::Fresh && !control.lets_someone_in() {
        return Err(LOCKOUT.into());
    }
    control.revoked = plan.revoked.iter().filter(|fp| valid_fingerprint(fp)).cloned().collect::<BTreeSet<_>>().into_iter().collect();
    Ok(control)
}

/// What a HELD sshd (not frozen) is given for *plan*, with *given* what it holds now (see the
/// module doc, BB-024): `(control, None)` to write, or `(kept, Some(why))` when the plan is a
/// tightening nobody could log in under — *kept* is *given* with the plan's revocations taken
/// out, and *why* the fresh refusal's sentence (the plugin's, else [`LOCKOUT`]).
pub fn held(plan: &AccessPlan, inventory: &Inventory, now: u64, machine: Option<&str>, given: Option<&Control>) -> (Control, Option<String>) {
    let control = build(plan, inventory, now, Closing::Held, machine).unwrap_or_default();
    if control.lets_someone_in() {
        return (control, None);
    }
    // "Only time took the last way in" holds only for a way in sshd HELD (review finding): an entry
    // that had already expired when its plan came was never given to sshd, and lifting its expiry
    // must not let a tightening nobody could log in under pass as an expiry.
    let timeless = AccessPlan { approved: plan.approved.iter().map(|entry| Approved { expires_at: 0, ..entry.clone() }).collect(), ..plan.clone() };
    let time_took_a_held_way_in = build(&timeless, inventory, now, Closing::Held, machine)
        .is_ok_and(|timeless| given.is_some_and(|given| timeless.shares_a_way_in_with(given)));
    if time_took_a_held_way_in {
        return (control, None);
    }
    match given.map(|given| given.revoking(&control.revoked).expiring(now)).filter(Control::lets_someone_in) {
        Some(kept) => (kept, Some(plan.refused.clone().filter(|why| !why.is_empty()).unwrap_or_else(|| LOCKOUT.into()))),
        None => (control, None),   // the revocations took the last way in (or nothing is known to keep)
    }
}
impl Control {
    /// True when it lets nobody in (no key, no authority).
    pub fn is_empty(&self) -> bool {
        self.authorized.values().all(|text| text.is_empty()) && self.authorities.is_empty()
    }

    /// True when a person could log in with it: a line for an account other than the read-only
    /// inspection account, or an authority for any account (the lockout guard's question, E5).
    pub fn lets_someone_in(&self) -> bool {
        !self.authorities.is_empty() || self.authorized.iter().any(|(user, text)| user != INSPECT_USER && !text.is_empty())
    }

    /// The ways in it gives a person: (account, fingerprint) of each line, the inspection account's
    /// left out; `authorities` under the account `*`. Lines compared by key, never by text, so a way
    /// in whose options changed (new sources) is still the same way in.
    fn ways_in(&self) -> BTreeSet<(String, String)> {
        let accounts = self.authorized.iter().filter(|(user, _)| user.as_str() != INSPECT_USER)
            .map(|(user, text)| (user.as_str(), text.as_str())).chain(std::iter::once(("*", self.authorities.as_str())));
        accounts.flat_map(|(account, text)| text.lines().filter_map(move |line| {
            let words: Vec<&str> = line.split_whitespace().rev().take(3).collect();
            (words.len() == 3).then(|| fingerprint_of(&format!("{} {}", words[2], words[1]))).flatten().map(|fp| (account.to_string(), fp))
        })).collect()
    }

    /// True when it and *other* give a person at least one same way in ([`Control::ways_in`]).
    pub fn shares_a_way_in_with(&self, other: &Control) -> bool {
        !self.ways_in().is_disjoint(&other.ways_in())
    }

    /// This control with *revoked* (fingerprints) taken out: every line whose key or authority is
    /// revoked dropped, and the fingerprints added to the revoked list sshd refuses.
    pub fn revoking(&self, revoked: &[String]) -> Control {
        let control = self.keeping(|_, fingerprint| !revoked.iter().any(|fp| fp == fingerprint));
        Control { revoked: self.revoked.iter().chain(revoked).cloned().collect::<BTreeSet<_>>().into_iter().collect(), ..control }
    }

    /// This control at *now*: every line whose approval has run out ([`Control::expires`]) dropped,
    /// as build drops an expired entry. What [`held`] keeps goes through it every cycle.
    pub fn expiring(&self, now: u64) -> Control {
        let control = self.keeping(|account, fingerprint| {
            self.expires.get(&expiry_key(account, fingerprint)).is_none_or(|until| *until > now)
        });
        Control { expires: control.expires.into_iter().filter(|(_, until)| *until > now).collect(), ..control }
    }

    /// This control with only the lines *keep* (account or [`ANY_ACCOUNT`], fingerprint) says yes to;
    /// a line whose fingerprint can not be read is kept as it is.
    fn keeping(&self, keep: impl Fn(&str, &str) -> bool) -> Control {
        let filter = |account: &str, text: &str| text.lines()
            .filter(|line| line_fingerprint(line).is_none_or(|fp| keep(account, &fp)))
            .map(|line| format!("{line}\n")).collect::<String>();
        Control { authorized: self.authorized.iter().map(|(user, text)| (user.clone(), filter(user, text))).collect(),
                  authorities: filter(ANY_ACCOUNT, &self.authorities),
                  ..self.clone() }
    }

    /// The sshd drop-in for files under *base* (e.g. `/etc/blackbox/ssh`), the collector at this
    /// OS's place ([`crate::platform::INSPECT_PROGRAM`]).
    pub fn dropin(&self, base: &str) -> String {
        self.dropin_for(base, crate::platform::INSPECT_PROGRAM)
    }

    /// The drop-in with the collector at *inspect_program* ("" on a system without inspections: no
    /// inspection rule is written). The `Match` block comes LAST: it holds to the end of the file.
    pub fn dropin_for(&self, base: &str, inspect_program: &str) -> String {
        let mut text = format!("# Written by Blackbox (SSH access): sshd lets in only the keys and certificate authorities\n\
                                # approved in Blackbox. Removed when SSH access goes back to flag. Do not edit.\n\
                                AuthorizedKeysFile {base}/authorized/%u\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                                AuthorizedKeysCommand none\nAuthorizedPrincipalsCommand none\nGSSAPIAuthentication no\nHostbasedAuthentication no\n");
        if !self.authorities.is_empty() {
            text.push_str(&format!("TrustedUserCAKeys {base}/ca.pub\n"));
        }
        if !self.revoked.is_empty() {
            text.push_str(&format!("RevokedKeys {base}/revoked\n"));
        }
        if self.inspect && !inspect_program.is_empty() {
            text.push_str(&format!("# An organisation's read-only inspections: certificates only, the collector forced, nothing else.\n\
                                    Match User {INSPECT_USER}\n\
                                    \tAuthorizedKeysFile {base}/authorized/%u\n\tTrustedUserCAKeys none\n\tAuthorizedPrincipalsFile none\n\
                                    \tForceCommand {inspect_program}\n\tPermitTTY no\n\
                                    \tAllowTcpForwarding no\n\tAllowStreamLocalForwarding no\n\tX11Forwarding no\n\
                                    \tAllowAgentForwarding no\n\tPermitTunnel no\n"));
        }
        text
    }

    /// The `ssh-keygen -k` spec of the revoked list (one `hash:` line per fingerprint).
    pub fn revoked_spec(&self) -> String {
        self.revoked.iter().map(|fingerprint| format!("hash: {fingerprint}\n")).collect()
    }

    /// One digest of everything sshd is given (what is written is compared by it).
    pub fn digest(&self, base: &str) -> String {
        let mut hash = Sha256::new();
        hash.update(self.dropin(base));
        for (user, text) in &self.authorized {
            hash.update(format!("{user}\0{text}\0"));
        }
        hash.update(&self.authorities);
        hash.update(self.revoked_spec());
        hex::encode(hash.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_access::keys::parse_file;

    const LAPTOP: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA";
    const LAPTOP_FP: &str = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ";
    const CA: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr";
    const CA_FP: &str = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE";

    fn inventory(text: &str) -> Inventory {
        let mut keys = parse_file("ops", "/home/ops/.ssh/authorized_keys", text);
        keys.extend(parse_file("root", "/root/.ssh/authorized_keys", text));
        Inventory { keys, complete: true, ..Default::default() }
    }

    fn key(fingerprint: &str, users: &[&str], sources: &[&str]) -> Approved {
        Approved { fingerprint: fingerprint.into(), kind: "key".into(), users: users.iter().map(|u| u.to_string()).collect(),
                   sources: sources.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn nothing_approved_or_all_expired_is_a_lockout_and_nothing_is_built() {
        let plan = AccessPlan { level: "strict".into(), ..Default::default() };
        assert_eq!(build(&plan, &Inventory::default(), 100, Closing::Fresh, None), Err(LOCKOUT.to_string()));
        let expired = AccessPlan { level: "strict".into(), approved: vec![Approved { expires_at: 50, ..key(LAPTOP_FP, &[], &[]) }], ..Default::default() };
        assert!(build(&expired, &Inventory::default(), 100, Closing::Fresh, None).is_err());
        let revoked = AccessPlan { revoked: vec![LAPTOP_FP.into()], ..AccessPlan { approved: vec![key(LAPTOP_FP, &[], &[])], ..Default::default() } };
        assert!(build(&revoked, &Inventory::default(), 100, Closing::Fresh, None).is_err(), "a revoked entry is not approved");
        let refused = AccessPlan { refused: Some("nobody".into()), approved: vec![key(LAPTOP_FP, &[], &[])], ..Default::default() };
        assert_eq!(build(&refused, &Inventory::default(), 100, Closing::Fresh, None), Err("nobody".to_string()));
    }

    /// Live round 1 gap (c): the last approved key expiring (or an organisation removing it) left
    /// it in sshd's files, because the lockout guard kept sshd "as it is".
    #[test]
    fn a_held_sshd_drops_an_expired_key_even_when_nothing_is_left() {
        let expired = AccessPlan { level: "strict".into(), approved: vec![Approved { expires_at: 50, ..key(LAPTOP_FP, &[], &[]) }],
                                   refused: Some(LOCKOUT.into()), ..Default::default() };
        let control = build(&expired, &inventory(&format!("{LAPTOP} laptop\n")), 100, Closing::Held, None).unwrap();
        assert!(control.authorized.is_empty() && control.authorities.is_empty(), "the expired key is gone from sshd's files");
        assert!(control.dropin("/b").contains("PasswordAuthentication no"), "and passwords stay off: nobody gets in");
        let alive = AccessPlan { approved: vec![key(LAPTOP_FP, &[], &[]), Approved { expires_at: 50, ..key(CA_FP, &[], &[]) }], ..expired };
        assert_eq!(build(&alive, &inventory(&format!("{LAPTOP} laptop\n{CA} other\n")), 100, Closing::Held, None).unwrap().authorized["ops"],
                   format!("{LAPTOP} {MARK}\n"), "only the expired one goes");
    }

    /// Review finding (against FIX-0703): a control kept for a held sshd still expires line by line;
    /// a key approved twice stays while either approval lives (the later one wins).
    #[test]
    fn a_kept_control_expires_line_by_line_and_the_latest_approval_wins() {
        let plan = AccessPlan { level: "strict".into(), approved: vec![Approved { expires_at: 500, ..key(LAPTOP_FP, &["ops"], &[]) },
                                Approved { expires_at: 900, ..key(LAPTOP_FP, &["ops"], &[]) },
                                Approved { expires_at: 500, ..key(CA_FP, &["ops"], &[]) }], ..Default::default() };
        let control = build(&plan, &inventory(&format!("{LAPTOP} laptop\n{CA} other\n")), 100, Closing::Fresh, None).unwrap();
        assert_eq!(control.expires[&expiry_key("ops", LAPTOP_FP)], 900, "the later approval wins");
        let at_600 = control.expiring(600);
        assert_eq!(at_600.authorized["ops"], format!("{LAPTOP} {MARK}\n"), "the key whose only approval ran out is gone");
        assert!(!at_600.expires.contains_key(&expiry_key("ops", CA_FP)));
        assert!(!control.expiring(900).lets_someone_in(), "and at 900 nobody is left");
        let for_good = AccessPlan { approved: vec![key(LAPTOP_FP, &["ops"], &[]), Approved { expires_at: 500, ..key(LAPTOP_FP, &["ops"], &[]) }], ..plan };
        let kept = build(&for_good, &inventory(&format!("{LAPTOP} laptop\n")), 100, Closing::Fresh, None).unwrap();
        assert!(kept.expires.is_empty() && kept.expiring(u64::MAX).lets_someone_in(), "approved for good never expires");
    }

    #[test]
    fn only_approved_keys_reach_each_account_with_their_options_kept() {
        let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr";
        let text = format!("command=\"backup\" {LAPTOP} laptop\n{other} someone\n");
        let plan = AccessPlan { approved: vec![key(LAPTOP_FP, &["ops"], &["10.0.0.0/8"])], ..Default::default() };
        let control = build(&plan, &inventory(&text), 100, Closing::Fresh, None).unwrap();
        assert_eq!(control.authorized.keys().collect::<Vec<_>>(), ["ops"], "root is not in the entry's users");
        assert_eq!(control.authorized["ops"], format!("from=\"10.0.0.0/8\",command=\"backup\" {LAPTOP} {MARK}\n"));
        let dropin = control.dropin("/etc/blackbox/ssh");
        assert!(dropin.contains("AuthorizedKeysFile /etc/blackbox/ssh/authorized/%u\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"));
        assert!(!dropin.contains("TrustedUserCAKeys") && !dropin.contains("RevokedKeys"));
    }

    fn authority(users: &[&str], origin: &str) -> Approved {
        Approved { kind: "authority".into(), public_key: CA.into(), origin: origin.into(), ..key(CA_FP, users, &[]) }
    }

    #[test]
    fn authorities_and_revoked_keys_are_given_to_sshd() {
        let wrong = Approved { kind: "authority".into(), public_key: LAPTOP.into(), ..key(CA_FP, &[], &[]) };
        let plan = AccessPlan { approved: vec![authority(&[], "local"), wrong], revoked: vec![LAPTOP_FP.into(), "junk".into()], ..Default::default() };
        let control = build(&plan, &Inventory::default(), 100, Closing::Fresh, None).unwrap();
        assert_eq!(control.authorities, format!("{CA} {MARK}\n"), "the person's own any-account authority; a wrong key is dropped");
        assert_eq!(control.revoked_spec(), format!("hash: {LAPTOP_FP}\n"));
        let dropin = control.dropin("/b");
        assert!(dropin.contains("TrustedUserCAKeys /b/ca.pub") && dropin.contains("RevokedKeys /b/revoked") && !dropin.contains("AuthorizedPrincipalsFile"));
    }

    /// Review round 3 (E4): an authority naming accounts is written into those accounts' files
    /// only, bound to its own principal, so it can never sign for an account another authority
    /// names; with the machine known, a certificate for another machine is refused; an
    /// organisation authority naming no account reaches none.
    #[test]
    fn an_authority_reaches_only_the_accounts_it_names_and_only_on_this_machine() {
        let deploy = authority(&["deploy"], "organisation");
        let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA";
        let admin = Approved { kind: "authority".into(), public_key: other.into(), origin: "organisation".into(), ..key(LAPTOP_FP, &["admin"], &["10.0.0.0/8"]) };
        let plan = AccessPlan { approved: vec![deploy, admin], ..Default::default() };
        let control = build(&plan, &Inventory::default(), 100, Closing::Fresh, None).unwrap();
        assert!(control.authorities.is_empty(), "nothing in TrustedUserCAKeys: no authority reaches every account");
        assert_eq!(control.authorized["deploy"], format!("cert-authority,principals=\"deploy\" {CA} {MARK}\n"));
        assert_eq!(control.authorized["admin"], format!("cert-authority,principals=\"admin\",from=\"10.0.0.0/8\" {other} {MARK}\n"));
        assert!(!control.dropin("/b").contains("TrustedUserCAKeys"));
        let bound = build(&plan, &Inventory::default(), 100, Closing::Fresh, Some("m-42")).unwrap();
        assert!(bound.authorized["deploy"].starts_with("cert-authority,principals=\"deploy@m-42\" "), "a certificate for another machine is refused");
        let unscoped = AccessPlan { approved: vec![authority(&[], "organisation"), key(LAPTOP_FP, &[], &[])], ..Default::default() };
        let built = build(&unscoped, &inventory(&format!("{LAPTOP} laptop\n")), 100, Closing::Fresh, None).unwrap();
        assert!(built.authorities.is_empty() && !built.authorized.values().any(|text| text.contains(CA)), "an organisation authority must name accounts");
    }

    /// Review round 3 (E6): the account's own `from=` (and every other widening option) is never
    /// copied; the entry's sources are the only `from=`, restrictions stay.
    #[test]
    fn the_account_s_own_from_and_widening_options_never_reach_sshd() {
        let text = format!("from=\"*\",environment=\"LD_PRELOAD=x\",permitopen=\"*:*\",no-pty,command=\"backup, now\" {LAPTOP} laptop\n");
        let plan = AccessPlan { approved: vec![key(LAPTOP_FP, &["ops"], &["10.0.0.0/8"])], ..Default::default() };
        let control = build(&plan, &inventory(&text), 100, Closing::Fresh, None).unwrap();
        assert_eq!(control.authorized["ops"], format!("from=\"10.0.0.0/8\",no-pty,command=\"backup, now\" {LAPTOP} {MARK}\n"));
        let anywhere = AccessPlan { approved: vec![key(LAPTOP_FP, &["ops"], &[])], ..Default::default() };
        assert_eq!(build(&anywhere, &inventory(&text), 100, Closing::Fresh, None).unwrap().authorized["ops"],
                   format!("no-pty,command=\"backup, now\" {LAPTOP} {MARK}\n"), "no sources: no from= at all, not the account's");
    }

    /// Review round 3 (E5): the lockout guard judges what would be WRITTEN. Entries that write
    /// nothing (a fingerprint-only key on no account, a key approved for an account whose file
    /// lacks it, an inspection-only authority) never close sshd.
    #[test]
    fn entries_that_write_nothing_for_a_person_are_a_lockout() {
        let keys = inventory(&format!("{LAPTOP} laptop\n"));
        let absent = AccessPlan { approved: vec![key(CA_FP, &[], &[])], ..Default::default() };
        assert_eq!(build(&absent, &keys, 100, Closing::Fresh, None), Err(LOCKOUT.to_string()), "a fingerprint on no account");
        let elsewhere = AccessPlan { approved: vec![key(LAPTOP_FP, &["deploy"], &[])], ..Default::default() };
        assert_eq!(build(&elsewhere, &keys, 100, Closing::Fresh, None), Err(LOCKOUT.to_string()), "approved for an account whose file lacks it");
        let inspect_only = AccessPlan { approved: vec![authority(&[INSPECT_USER], "organisation")], ..Default::default() };
        assert_eq!(build(&inspect_only, &keys, 100, Closing::Fresh, None), Err(LOCKOUT.to_string()), "only the read-only collector");
        assert!(build(&inspect_only, &keys, 100, Closing::Held, None).is_ok(), "a held sshd is still given what is approved");
    }

    fn inspect_authority(origin: &str) -> Approved {
        Approved { kind: "authority".into(), public_key: CA.into(), origin: origin.into(), ..key(CA_FP, &[INSPECT_USER], &[]) }
    }

    #[test]
    fn an_organisation_authority_for_blackbox_inspect_writes_the_forced_read_only_rule_last() {
        let plan = AccessPlan { approved: vec![inspect_authority("organisation"), key(LAPTOP_FP, &["ops"], &[])], ..Default::default() };
        let inventory = inventory(&format!("{LAPTOP} laptop\n"));
        let control = build(&plan, &inventory, 100, Closing::Fresh, None).unwrap();
        assert!(control.inspect);
        assert_eq!(control.authorized[INSPECT_USER], format!("cert-authority,principals=\"blackbox-inspect\" {CA} {MARK}\n"), "the certificate's principal");
        let dropin = control.dropin_for("/etc/blackbox/ssh", "/usr/local/libexec/blackbox/blackbox-inspect");
        let block = dropin.split("Match User blackbox-inspect\n").nth(1).expect("the Match block");
        for line in ["AuthorizedKeysFile /etc/blackbox/ssh/authorized/%u", "TrustedUserCAKeys none", "AuthorizedPrincipalsFile none", "ForceCommand /usr/local/libexec/blackbox/blackbox-inspect", "PermitTTY no", "AllowTcpForwarding no",
                     "X11Forwarding no", "AllowAgentForwarding no", "PermitTunnel no", "AllowStreamLocalForwarding no"] {
            assert!(block.contains(&format!("\t{line}\n")), "{line} in the Match block");
        }
        let global = dropin.split("Match User").next().unwrap();
        assert!(global.contains("PasswordAuthentication no"), "the global part comes before the Match");
        assert!(!block.contains("PasswordAuthentication"), "nothing global after the Match");
        assert!(!control.dropin_for("/b", "").contains("Match"), "no inspection rule where the system has no collector");
    }

    #[test]
    fn a_person_s_own_or_an_expired_or_revoked_authority_never_enables_inspections() {
        let local = AccessPlan { approved: vec![inspect_authority("local")], ..Default::default() };
        let built = build(&local, &Inventory::default(), 100, Closing::Held, None).unwrap();
        assert!(!built.inspect && !built.authorized.contains_key(INSPECT_USER), "a local entry never enables inspections");
        let expired = AccessPlan { approved: vec![Approved { expires_at: 50, ..inspect_authority("organisation") }, key(LAPTOP_FP, &[], &[])], ..Default::default() };
        assert!(!inspections_enabled(&expired, 100));
        let revoked = AccessPlan { approved: vec![inspect_authority("organisation")], revoked: vec![CA_FP.into()], ..Default::default() };
        assert!(!inspections_enabled(&revoked, 100));
        let key_not_authority = AccessPlan { approved: vec![Approved { origin: "organisation".into(), ..key(LAPTOP_FP, &[INSPECT_USER], &[]) }], ..Default::default() };
        assert!(!inspections_enabled(&key_not_authority, 100), "only a certificate authority");
        let plain = build(&AccessPlan { approved: vec![key(LAPTOP_FP, &[], &[])], ..Default::default() }, &inventory(&format!("{LAPTOP} laptop\n")), 100, Closing::Fresh, None).unwrap();
        assert!(!plain.inspect && !plain.dropin_for("/b", "/x").contains("Match"));
    }

    #[test]
    fn an_organisation_key_with_its_public_key_reaches_the_accounts_it_names() {
        let org = Approved { public_key: LAPTOP.into(), ..key(LAPTOP_FP, &["deploy", "../etc"], &[]) };
        let control = build(&AccessPlan { approved: vec![org], ..Default::default() }, &Inventory::default(), 100, Closing::Fresh, None).unwrap();
        assert_eq!(control.authorized.keys().collect::<Vec<_>>(), ["deploy"], "an unsafe account name is never a file name");
    }
}
