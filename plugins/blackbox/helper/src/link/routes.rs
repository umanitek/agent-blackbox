//! Which route the link asks: the v1 route ([`super::V1_ROUTES`]) first, the old shield route only
//! while an engine too old to have v1 answered a 404, or an older engine's 403 ([`means_no_v1`];
//! engine-sdk §14.2.4). State pattern: one
//! link remembers "v1 missing" and since when, and forgets it after [`V1_RETRY_AFTER`].
//!
//! Usage:
//! ```text
//! let mut routes = Routes::default();
//! if let Some(v1) = routes.v1_for(old) { /* ask v1; on means_no_v1(status): */ routes.v1_missing(); }
//! /* on any other answer from v1: */ routes.v1_answered();
//! ```

use std::time::{Duration, Instant};

/// How long a link goes straight to the old routes after v1 answered as an engine without it (a 404, or an
/// older engine's 403). WHY a bound and not for good: that answer comes from an engine mid-upgrade, and the upgraded engine must get the helper back on
/// v1 (where plan reads are signed) without a helper restart; WHY 10 minutes: an upgrade restarts
/// the dashboard within that, and one extra such answer per link per window costs nothing.
pub const V1_RETRY_AFTER: Duration = Duration::from_secs(600);

/// Whether *status*, answered on a v1 route, means the engine has no v1 routes: a 404, or a 403 from
/// an engine before v1, whose session gate asks a token of every read and change it does not know
/// (seen on a Linux test droplet: the new helper got no plan from such an engine). WHY a 403 is safe
/// to read so: an engine with v1 never answers its helper rows 403 (they are open at the boundary,
/// and the helper's key is judged with a 401), and a squatter could already answer 404.
pub fn means_no_v1(status: u16) -> bool {
    matches!(status, 403 | 404)
}

/// One link's memory of whether the engine has the v1 routes.
#[derive(Debug, Default)]
pub struct Routes {
    /// When v1 last answered as an engine without it, a 404 or an older engine's 403 (None: it is asked).
    missing_since: Option<Instant>,
}

impl Routes {
    /// The v1 route answering *old*, unless *old* has none or v1 answered as missing within [`V1_RETRY_AFTER`].
    pub fn v1_for(&self, old: &str) -> Option<&'static str> {
        let missing = self.missing_since.is_some_and(|at| at.elapsed() < V1_RETRY_AFTER);
        if missing { None } else { super::V1_ROUTES.iter().find(|(known, _)| *known == old).map(|(_, v1)| *v1) }
    }

    /// v1 answered as missing ([`means_no_v1`]): go to the old routes for [`V1_RETRY_AFTER`].
    pub fn v1_missing(&mut self) {
        self.missing_since = Some(Instant::now());
    }

    /// v1 answered (anything [`means_no_v1`] does not read as missing): keep asking it.
    pub fn v1_answered(&mut self) {
        self.missing_since = None;
    }

    /// Tests: as if v1 last answered as missing *ago* earlier.
    #[cfg(test)]
    pub fn forget_after(&mut self, ago: Duration) {
        self.missing_since = self.missing_since.and_then(|at| at.checked_sub(ago));
    }
}
