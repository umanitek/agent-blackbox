//! Blackbox's own polkit action, `org.blackbox.setup` (DEC-355): the password dialog the dashboard's Set up shows for
//! the helper's root step says Blackbox's own message, not polkit's generic "run a program as another user".
//!
//! The first install writes [`POLICY_PATH`] (root's, 0644) naming the installed helper itself as the one program the
//! action runs (`org.freedesktop.policykit.exec.path`): a root-only fixed program in the helper's root-only folder,
//! whose `install` is the root step itself. pkexec picks this action for exactly that program, so its message is
//! shown; every other program keeps polkit's own action. The uninstall removes the file again.
//!
//! WHY `auth_admin` in every case, never `auth_admin_keep`: the person types the administrator password for each
//! Set up, and nothing is remembered for the next ask (as `org.freedesktop.policykit.exec` does).
//!
//! A machine with no polkit (no actions folder) gets no file: there is no pkexec to ask through either, and the
//! install says so, never fails for it.
//!
//! Usage:
//! ```text
//! polkit_action::write(Path::new(POLICY_PATH), Path::new(BINARY))?;   // Ok(false): no polkit here
//! polkit_action::remove(Path::new(POLICY_PATH));
//! ```

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// The action's id, the policy file's name.
pub const ACTION_ID: &str = "org.blackbox.setup";
/// Where polkit reads actions from (Debian/Ubuntu, Fedora, Arch alike).
pub const POLICY_PATH: &str = "/usr/share/polkit-1/actions/org.blackbox.setup.policy";
/// What the dialog says.
pub const MESSAGE: &str = "Blackbox wants to set up or update its system protection helper";
/// The short description polkit lists the action by.
pub const DESCRIPTION: &str = "Set up Blackbox's system protection helper";

/// The policy for an action that runs *program* (the installed helper), XML-escaped.
pub fn policy_text(program: &Path) -> String {
    let program = escaped(&program.display().to_string());
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<!-- Blackbox's own action: written by `blackbox-netd install`, removed by its uninstall. -->
<policyconfig>
  <vendor>Blackbox</vendor>
  <action id="{ACTION_ID}">
    <description>{DESCRIPTION}</description>
    <message>{MESSAGE}</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">{program}</annotate>
  </action>
</policyconfig>
"#)
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Writes the policy for *program* at *path* (0644): `Ok(true)` when written, `Ok(false)` when this machine has no
/// polkit actions folder.
pub fn write(path: &Path, program: &Path) -> Result<bool, String> {
    if !path.parent().is_some_and(Path::is_dir) {
        return Ok(false);
    }
    fs::write(path, policy_text(program)).map_err(|error| format!("{}: {error}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644)).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(true)
}

/// Removes the policy at *path* (nothing when it is not there).
pub fn remove(path: &Path) {
    let _ = fs::remove_file(path);
}

#[cfg(test)]
#[path = "polkit_action_tests.rs"]
mod tests;
