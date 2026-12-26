//! Whether something listens on a port that lets people in, judged from readings that can miss it.
//!
//! WHY: a reading that shows the listener proves it is there; one that does not is weak evidence
//! (`netstat` or the socket table can miss a row while many connections come and go). Taken as an
//! answer, one such reading became "Remote Login was switched off", then "on" two seconds later
//! (BB-256). So "on" is said at the first reading that sees it, never later, and "off" only when
//! two readings in a row do not.

/// One service's listener. Usage: `if let Some(on) = listener.see(seen) { /* report the change */ }`
#[derive(Debug, Clone, Copy)]
pub struct Listener {
    on: bool,
    missed: bool,
}

impl Listener {
    /// The first reading: the baseline, never a change.
    pub fn first(seen: bool) -> Self {
        Self { on: seen, missed: false }
    }

    /// The next reading. `Some(on)` when the service is now known to have been switched on or off.
    pub fn see(&mut self, seen: bool) -> Option<bool> {
        let gone = !seen && self.missed;
        self.missed = !seen && self.on;
        if seen == self.on || (!seen && !gone) {
            return None;
        }
        self.on = seen;
        self.missed = false;
        Some(seen)
    }

    /// Whether it listens, as far as is known.
    pub fn on(&self) -> bool {
        self.on
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_is_said_at_once_and_off_after_two_readings_in_a_row() {
        let mut listener = Listener::first(true);
        let said: Vec<Option<bool>> = [false, true, false, false, false, true, true].iter().map(|seen| listener.see(*seen)).collect();
        assert_eq!(said, [None, None, None, Some(false), None, Some(true), None]);
        assert!(listener.on());
    }

    #[test]
    fn a_service_that_was_off_at_the_start_stays_quiet_until_it_is_on() {
        let mut listener = Listener::first(false);
        assert_eq!([listener.see(false), listener.see(false), listener.see(true)], [None, None, Some(true)]);
    }
}
