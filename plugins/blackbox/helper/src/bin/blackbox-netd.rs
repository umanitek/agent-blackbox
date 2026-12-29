//! `blackbox-netd` — Network Shield's enforcer (DNS Shield and the Threat Firewall).
//! Started by launchd (`ai.umanitek.blackbox.netd`) as root; applies the plan the Blackbox
//! plugin's Network Shield publishes. See the `blackbox_helper` crate.
//!
//! `blackbox-netd install …` / `blackbox-netd uninstall [--undo-hardening]` put it on the Mac
//! and take it off (`blackbox_helper::platform::subcommand`); `blackbox-netd organisation …` pins
//! the organisation this machine belongs to (`blackbox_helper::ssh_access::organisation`). Started as `blackbox-sandbox` (the
//! Linux install's copy beside it) it is the agent sandbox launcher instead, as the crate's
//! `blackbox-sandbox` binary is.

/// The name the install gives this same program as the agent sandbox launcher (Linux).
const SANDBOX_NAME: &str = "blackbox-sandbox";
/// The name the install gives this same program as the no-op the dashboard's password dialog confirms with (Linux).
const CONFIRM_NAME: &str = "blackbox-confirm";

fn main() {
    let called = std::env::args_os().next().unwrap_or_default();
    // Started as `blackbox-confirm`, the program the dashboard's password dialog runs through pkexec so the dialog says
    // Blackbox's own message (the polkit action org.blackbox.confirm names it): it reads nothing and runs nothing, and
    // answers 0. WHY first, before the pkexec dispatch below: through pkexec every other call is refused, and this one
    // must succeed while doing nothing at all, whatever its arguments or environment.
    if std::path::Path::new(&called).file_name().is_some_and(|name| name == CONFIRM_NAME) {
        std::process::exit(0);
    }
    // Through the password dialog (pkexec), Set up only: asked before ANY other dispatch, so no other call — under
    // any of this program's names — runs with Blackbox's dialog (review A2).
    let all: Vec<String> = std::env::args_os().skip(1).map(|arg| arg.to_string_lossy().into_owned()).collect();
    if let Some(code) = blackbox_helper::platform::elevated(&called.to_string_lossy(), &all) {
        std::process::exit(code);
    }
    // Started as the agent sandbox launcher (the install's copy of this program, unprivileged).
    if std::path::Path::new(&called).file_name().is_some_and(|name| name == SANDBOX_NAME) {
        std::process::exit(blackbox_helper::platform::sandbox_main(std::env::args_os().skip(1).collect()));
    }
    // Started as the investigators' read-only collector (the copy the helper places, Linux): sshd
    // runs it as the account's login shell, `blackbox-inspect -c <forced command>`.
    let name = std::path::Path::new(&called).file_name().map(|name| name.to_string_lossy().trim_start_matches('-').to_string());
    if name.as_deref() == Some(blackbox_helper::inspect::PROGRAM_NAME) {
        std::process::exit(blackbox_helper::platform::inspect_main(std::env::args_os().skip(1).map(|arg| arg.to_string_lossy().into_owned()).collect()));
    }
    // SAFETY: getuid has no preconditions.
    if unsafe { libc::getuid() } != 0 {
        eprintln!("blackbox-netd must run as root (launchd starts it; install / uninstall run with sudo)");
        std::process::exit(2);
    }
    let args: Vec<String> = std::env::args_os().skip(1).map(|arg| arg.to_string_lossy().into_owned()).collect();
    // `organisation pin <key> <machine id>` / `unpin` / `show`: the organisation this machine
    // belongs to, pinned by root only (never from the plan the person's side writes).
    if let Some(result) = blackbox_helper::ssh_access::organisation::subcommand(&args) {
        match result {
            Ok(text) => println!("{text}"),
            Err(error) => {
                eprintln!("blackbox-netd: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(result) = blackbox_helper::platform::subcommand(&args) {
        match result {
            Ok(()) => return,
            Err(error) => {
                eprintln!("blackbox-netd: {error}");
                std::process::exit(1);
            }
        }
    }
    if let Err(error) = blackbox_helper::run() {
        eprintln!("blackbox-netd: {error}");
        std::process::exit(1);
    }
}
