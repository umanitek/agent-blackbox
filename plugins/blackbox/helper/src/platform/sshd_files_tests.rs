//! sshd's files: written aside and put back on a failed check, undo, the other ways in, and
//! changes someone else makes.

use super::*;

fn root(name: &str) -> Root {
    let dir = std::env::temp_dir().join(format!("bb-sshd-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("etc/ssh")).unwrap();
    fs::write(dir.join(SSHD_CONFIG), "Port 22\nPasswordAuthentication yes\n").unwrap();
    Root(dir)
}

fn control() -> Control {
    Control { authorized: [("ops".to_string(), "ssh-ed25519 AAAA blackbox-approved\n".to_string())].into(), ..Default::default() }
}

#[test]
fn a_failed_sshd_check_puts_every_file_back() {
    let root = root("refused");
    let refused = write(&root, &control(), None, &Written::default(), &|| Err("line 3: Bad configuration option".into()));
    assert!(refused.unwrap_err().contains("left as it was"));
    assert_eq!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap(), "Port 22\nPasswordAuthentication yes\n");
    assert!(!root.at(DROPIN).exists() && !root.at(BASE).join("authorized/ops").exists());
}

#[test]
fn written_then_removed_leaves_sshd_config_exactly_as_it_was() {
    let root = root("undo");
    let written = write(&root, &control(), None, &Written::default(), &|| Ok(())).unwrap();
    assert!(written.include_added && intact(&root, &control(), false, &written));
    for level in ["etc/blackbox", "etc/blackbox/ssh", "etc/blackbox/ssh/authorized"] {
        assert_eq!(fs::metadata(root.at(level)).unwrap().permissions().mode() & 0o777, 0o755, "{level} reachable by the account");
    }
    assert_eq!(fs::metadata(root.at(BASE).join("authorized/ops")).unwrap().permissions().mode() & 0o777, 0o644);
    assert!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap().starts_with(INCLUDE_LINE));
    assert!(fs::read_to_string(root.at(DROPIN)).unwrap().contains(&format!("AuthorizedKeysFile {}/authorized/%u", root.base_text())));
    fs::write(root.at(DROPIN), "PasswordAuthentication yes\n").unwrap();
    assert!(!intact(&root, &control(), false, &written), "someone else's change is seen");
    remove(&root, &written, &|| Ok(())).unwrap();
    assert_eq!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap(), "Port 22\nPasswordAuthentication yes\n");
    assert!(!root.at(DROPIN).exists() && !root.at(BASE).join("authorized/ops").exists());
    assert!(!root.at(BASE_PARENT).exists(), "the folders it made went too (live round 1)");
}

/// Live round 1 (reported by the incident-report build): a second write forgot the line the
/// first had added, and going back to flag left Blackbox's `Include` in sshd_config.
#[test]
fn a_second_write_still_takes_out_the_include_the_first_one_added() {
    let root = root("rewrite");
    let first = write(&root, &control(), None, &Written::default(), &|| Ok(())).unwrap();
    let mut changed = control();
    changed.authorized.insert("deploy".into(), "ssh-ed25519 BBBB blackbox-approved\n".into());
    let second = write(&root, &changed, None, &first, &|| Ok(())).unwrap();
    assert!(second.include_added, "the line is still Blackbox's");
    remove(&root, &second, &|| Ok(())).unwrap();
    assert_eq!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap(), "Port 22\nPasswordAuthentication yes\n");
}

#[test]
fn an_existing_include_is_kept_and_never_removed() {
    let root = root("include");
    fs::write(root.at(SSHD_CONFIG), "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n").unwrap();
    let written = write(&root, &control(), None, &Written::default(), &|| Ok(())).unwrap();
    assert!(!written.include_added);
    remove(&root, &written, &|| Ok(())).unwrap();
    assert_eq!(fs::read_to_string(root.at(SSHD_CONFIG)).unwrap(), "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n");
}

/// Review round 3 (E2): every way in that does not read Blackbox's files is closed in the
/// drop-in, and an answer that still has one open is not in effect.
#[test]
fn the_drop_in_closes_every_other_way_in_and_an_answer_with_one_open_is_not_in_effect() {
    let dropin = control().dropin("/etc/blackbox/ssh");
    for line in ["AuthorizedKeysCommand none\n", "AuthorizedPrincipalsCommand none\n", "GSSAPIAuthentication no\n", "HostbasedAuthentication no\n"] {
        assert!(dropin.contains(line), "{line}");
    }
    let root = Root::system();
    let good = "authorizedkeysfile /etc/blackbox/ssh/authorized/%u\npasswordauthentication no\nkbdinteractiveauthentication no\n\
                authorizedkeyscommand none\nauthorizedkeyscommanduser none\nauthorizedprincipalscommand none\ngssapiauthentication no\nhostbasedauthentication no\n";
    assert!(in_effect(&root, good));
    assert!(in_effect(&root, &good.replace("gssapiauthentication no\n", "")), "an sshd built without GSSAPI has none to open");
    for open in [("authorizedkeyscommand none", "authorizedkeyscommand /usr/bin/cloud-keys %u"), ("gssapiauthentication no", "gssapiauthentication yes"),
                 ("hostbasedauthentication no", "hostbasedauthentication yes"), ("kbdinteractiveauthentication no", "kbdinteractiveauthentication yes"),
                 ("authorizedprincipalscommand none", "authorizedprincipalscommand /bin/x")] {
        assert!(!in_effect(&root, &good.replace(open.0, open.1)), "{} reads not in effect", open.1);
    }
    assert!(!in_effect(&root, &good.replace("kbdinteractiveauthentication no\n", "")), "a missing password line is never assumed off");
}

/// E2: a `Match` block in any other file that sets a guarded keyword is named; a global line
/// (Blackbox's drop-in comes first and wins those) and an unguarded keyword are not.
#[test]
fn a_match_block_elsewhere_that_reopens_a_way_in_is_named() {
    let texts = vec![("sshd_config".to_string(), "PasswordAuthentication yes\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n  X11Forwarding yes\n".to_string()),
                     ("50-cloud.conf".to_string(), "Match all\n\tAuthorizedKeysFile=.ssh/authorized_keys\n# Match User x\n".to_string()),
                     ("60-ok.conf".to_string(), "Match User backup\n  ForceCommand /bin/true\n".to_string())];
    assert_eq!(foreign_overrides(&texts), ["sshd_config: passwordauthentication", "50-cloud.conf: authorizedkeysfile"]);
}

/// E2 / trigger (c): a change someone else makes to sshd_config or another drop-in is seen.
#[test]
fn a_change_to_sshd_config_or_another_drop_in_is_not_intact() {
    let root = root("others");
    let written = write(&root, &control(), None, &Written::default(), &|| Ok(())).unwrap();
    assert!(intact(&root, &control(), false, &written));
    fs::write(root.at(DROPIN_DIR).join("50-cloud.conf"), "Match all\n  PasswordAuthentication yes\n").unwrap();
    assert!(!intact(&root, &control(), false, &written), "a new drop-in");
    fs::remove_file(root.at(DROPIN_DIR).join("50-cloud.conf")).unwrap();
    assert!(intact(&root, &control(), false, &written));
    let config = fs::read_to_string(root.at(SSHD_CONFIG)).unwrap();
    fs::write(root.at(SSHD_CONFIG), format!("{config}Match Address 10.0.0.0/8\n  PasswordAuthentication yes\n")).unwrap();
    assert!(!intact(&root, &control(), false, &written), "sshd_config edited");
    assert!(intact(&root, &control(), false, &Written { others: String::new(), ..written }), "an older record has nothing to compare");
}

#[test]
fn sshd_s_effective_configuration_proves_it_in_force() {
    let root = Root::system();
    assert!(in_effect(&root, "port 22\nauthorizedkeysfile /etc/blackbox/ssh/authorized/%u\npasswordauthentication no\nkbdinteractiveauthentication no\n"));
    assert!(!in_effect(&root, "authorizedkeysfile .ssh/authorized_keys\npasswordauthentication no\n"));
}


/// G19.3: under the helper unit's UMask=0077, every file sshd reads as the logging-in account (its
/// keys file under the base) is still 0644, and its folders 0755: a 0600 file locked every account out.
#[test]
fn files_sshd_reads_as_the_account_stay_readable_under_a_private_umask() {
    crate::platform::under_private_umask("platform::sshd_files::tests::files_sshd_reads_as_the_account_stay_readable_under_a_private_umask", || {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("bb-sshd-umask-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let keys = dir.join("authorized/ops");
        put(&keys, Some(b"ssh-ed25519 AAAA ops\n")).unwrap();
        assert_eq!(fs::metadata(&keys).unwrap().permissions().mode() & 0o777, FILE_MODE);
        assert_eq!(fs::metadata(dir.join("authorized")).unwrap().permissions().mode() & 0o777, DIR_MODE);
        let _ = fs::remove_dir_all(&dir);
    });
}
