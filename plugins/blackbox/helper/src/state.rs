//! What survives a restart: the helper's saved state.

#[allow(unused_imports)]
use crate::*;

fn state_path() -> PathBuf {
    Path::new(HOME).join("state.json")
}

pub(crate) fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// What survives a restart: what the helper changed on the Mac, so it can always put it back.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// What each network service's DNS was before DNS Shield took over (restored exactly).
    pub saved_dns: platform::SavedDns,
    pub dns_active: bool,
    pub firewall_active: bool,
    pub cut_active: bool,
    pub ssh_lockdown_active: bool,
    pub remote_lock_active: bool,
    pub pf_token: Option<String>,
    /// The addresses cut so far (kept blocked while cutting is on).
    pub cut_ips: Vec<String>,
    /// The plan version last applied (for the record; the next start re-applies the plan in full).
    pub version: String,
    /// The boot the pf token belongs to (kern.boottime): a token from another boot is stale.
    pub boot: u64,
    /// The freeze held (only here, in root's state: the plugin asks, the helper decides).
    pub freeze: Option<crate::ssh_access::FreezeRecord>,
    /// The freeze ids already taken or refused (a request is acted on once; newest last, bounded).
    pub freeze_seen: Vec<String>,
    /// The last freeze lifted (reported while nothing is held, so the plugin settles its request).
    pub freeze_last: String,
    /// What Blackbox gave sshd (Some while its files are in place): what undo takes out.
    pub sshd_written: Option<platform::sshd_files::Written>,
    /// What those files give sshd (BB-024: a refused tightening keeps it, minus revocations). None
    /// in a state from an older helper: then a held sshd takes the plan as it is.
    pub sshd_given: Option<crate::ssh_access::Control>,
    /// `user fingerprint` of every key already reported (an event per key once; "new" keys trip
    /// an automatic freeze). None until the first inventory: what was there before is not "new".
    pub ssh_keys_seen: Option<Vec<String>>,
    /// How far sshd's log was read for logins, and those told, as of the last report delivered.
    pub ssh_logins: crate::ssh_access::logins::Progress,
    /// The organisation's last verified statement (kept when a plan carries none: the person's
    /// side can not drop the organisation's rules by withholding it).
    pub organisation_held: Option<crate::ssh_access::organisation::Held>,
}

impl State {
    pub(crate) fn load() -> State {
        fs::read_to_string(state_path()).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
    }

    pub(crate) fn save(&self) {
        if let Ok(text) = serde_json::to_string_pretty(self) {
            let _ = private_files::write(&state_path(), text.as_bytes());
        }
    }
}
