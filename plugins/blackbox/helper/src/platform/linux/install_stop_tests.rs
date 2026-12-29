//! The install step never swaps the program, and the uninstall never puts DNS back, while the old
//! helper is still stopping (BB-LINUX-126). An old helper can wait out a slow plan read for up to
//! 120 s before it stops, past the 10 s `systemctl stop` bound: the next start queued behind it and
//! timed out (the upgrade kept the old helper), and an uninstall put DNS back while the helper could
//! still apply one more plan, then be killed at systemd's 90 s with DNS on its resolver.

use super::systemd::{fake::FakeSystemd, STOP_WAIT};
use std::time::Duration;
use super::tests::{args_for, layout};
use super::*;
use std::cell::Cell;

#[test]
fn an_upgrade_starts_the_new_helper_only_once_the_old_one_has_stopped() {
    let (dir, layout) = layout("stop-then-swap");
    install_into(&args_for(&dir, b"old helper"), &layout, &FakeSystemd::default(), &|| Vec::new()).unwrap();
    let systemd = FakeSystemd::default();
    systemd.state.borrow_mut().stopping_for = 12;   // the old helper is still finishing a plan read
    install_into(&args_for(&dir, b"new helper"), &layout, &systemd, &|| Vec::new()).unwrap();
    let state = systemd.state.borrow();
    assert_eq!(state.stopping_for, 0, "the install went on while the old helper was still stopping");
    assert_eq!(fs::read(&layout.binary).unwrap(), b"new helper");
    assert!(state.active);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_uninstall_puts_dns_back_only_once_the_helper_has_stopped() {
    let (dir, layout) = layout("stop-then-put-back");
    install_into(&args_for(&dir, b"helper"), &layout, &FakeSystemd::default(), &|| Vec::new()).unwrap();
    let systemd = FakeSystemd::default();
    systemd.state.borrow_mut().stopping_for = 12;
    let still_stopping_at_put_back = Cell::new(None);
    uninstall_from(&layout, &systemd, &|| {
        still_stopping_at_put_back.set(Some(systemd.state.borrow().stopping_for));
        Vec::new()
    }).unwrap();
    assert_eq!(still_stopping_at_put_back.get(), Some(0), "DNS was put back while the helper could still apply a plan");
    let _ = fs::remove_dir_all(&dir);
}

/// The wait is bounded IN TIME: a unit that never stops (systemd itself stuck) does not hang the
/// install, even when every ask itself takes a while (a `systemctl show` is bounded at 10 s, so a
/// bound in tries could wait 400 x 10 s).
#[test]
fn the_wait_for_a_stop_gives_up_after_its_bound_in_time() {
    let systemd = FakeSystemd::default();
    {
        let mut state = systemd.state.borrow_mut();
        state.stopping_for = u32::MAX;
        state.ask_takes = Duration::from_secs(10);
    }
    assert!(!systemd::stop_and_wait(&systemd, UNIT_NAME));
    let waited = systemd.state.borrow().elapsed;
    assert!(waited >= STOP_WAIT, "gave up early: {waited:?}");
    assert!(waited <= STOP_WAIT + Duration::from_secs(11), "waited {waited:?}, past its bound of {STOP_WAIT:?}");
}
