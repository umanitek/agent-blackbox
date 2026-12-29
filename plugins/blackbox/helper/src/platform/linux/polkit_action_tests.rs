//! Blackbox's own polkit action (DEC-355): its policy, and that the helper's install writes it and its uninstall
//! removes it.

use super::*;
use crate::platform::linux::install::{install_into, uninstall_from};
use crate::platform::linux::install::tests::{args_for, layout};
use crate::platform::linux::systemd::fake::FakeSystemd;
use std::fs;

#[test]
fn the_policy_names_the_one_program_asks_the_password_every_time_and_says_blackboxs_message() {
    let text = policy_text(Path::new("/usr/local/libexec/blackbox/blackbox-netd"), Path::new("/usr/local/libexec/blackbox/blackbox-confirm"));
    assert!(text.contains(&format!("<action id=\"{ACTION_ID}\">")), "{text}");
    assert!(text.contains(&format!("<message>{MESSAGE}</message>")), "{text}");
    assert!(text.contains("<annotate key=\"org.freedesktop.policykit.exec.path\">/usr/local/libexec/blackbox/blackbox-netd</annotate>"), "{text}");
    for when in ["allow_any", "allow_inactive", "allow_active"] {
        assert!(text.contains(&format!("<{when}>auth_admin</{when}>")), "{when}: {text}");
    }
    assert!(!text.contains("auth_admin_keep") && !text.contains(">yes<"), "never kept, never without the password");
}

#[test]
fn a_path_is_written_escaped() {
    let text = policy_text(Path::new("/opt/a&b<c>/blackbox-netd"), Path::new("/opt/a&b<c>/blackbox-confirm"));
    assert!(text.contains("/opt/a&amp;b&lt;c&gt;/blackbox-netd"), "{text}");
}

#[test]
fn the_first_install_writes_the_action_for_the_installed_helper_and_the_uninstall_removes_it() {
    let (dir, layout) = layout("polkit");
    fs::create_dir_all(layout.polkit_action.parent().unwrap()).unwrap();
    let systemd = FakeSystemd::default();
    install_into(&args_for(&dir, b"helper"), &layout, &systemd, &Vec::new).unwrap();
    let written = fs::read_to_string(&layout.polkit_action).expect("the action is written");
    assert!(systemd.state.borrow().relabelled.contains(&layout.polkit_action.display().to_string()), "labelled for SELinux too");
    assert!(written.contains(&format!(">{}</annotate>", layout.binary.display())), "{written}");
    assert_eq!(fs::metadata(&layout.polkit_action).unwrap().permissions().mode() & 0o777, 0o644);
    uninstall_from(&layout, &FakeSystemd::default(), &Vec::new).unwrap();
    assert!(!layout.polkit_action.exists(), "the uninstall takes the action away");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_machine_without_polkit_gets_no_action_and_the_install_still_succeeds() {
    let (dir, layout) = layout("no-polkit");
    install_into(&args_for(&dir, b"helper"), &layout, &FakeSystemd::default(), &Vec::new).unwrap();
    assert!(!layout.polkit_action.exists() && !layout.polkit_action.parent().unwrap().exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_first_install_that_fails_leaves_no_action_behind() {
    let (dir, layout) = layout("polkit-failed");
    fs::create_dir_all(layout.polkit_action.parent().unwrap()).unwrap();
    let systemd = FakeSystemd { refuse: Some((layout.binary.clone(), b"helper".to_vec())), ..Default::default() };
    assert!(install_into(&args_for(&dir, b"helper"), &layout, &systemd, &Vec::new).is_err());
    assert!(!layout.polkit_action.exists(), "nothing of a failed first install stays");
    let _ = fs::remove_dir_all(&dir);
}

/// Live round 2026-12-24: the pairing dialog said polkit's "run /bin/true". The policy's second action names the no-op
/// beside the helper and says Blackbox's own message, asking the password every time.
#[test]
fn the_confirming_action_names_the_no_op_and_says_blackboxs_message() {
    let text = policy_text(Path::new("/usr/local/libexec/blackbox/blackbox-netd"), Path::new("/usr/local/libexec/blackbox/blackbox-confirm"));
    let confirm = &text[text.find(&format!("<action id=\"{CONFIRM_ACTION_ID}\">")).expect("the confirming action")..];
    assert!(confirm.contains(&format!("<message>{CONFIRM_MESSAGE}</message>")), "{confirm}");
    assert!(confirm.contains("<annotate key=\"org.freedesktop.policykit.exec.path\">/usr/local/libexec/blackbox/blackbox-confirm</annotate>"), "{confirm}");
    for when in ["allow_any", "allow_inactive", "allow_active"] {
        assert!(confirm.contains(&format!("<{when}>auth_admin</{when}>")), "{when}: {confirm}");
    }
    assert!(!CONFIRM_MESSAGE.contains("/bin/true"));
}
