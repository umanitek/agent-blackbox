//! DNS Shield's system settings on Linux: point the system's DNS at Blackbox's resolver
//! (127.0.0.1:53) and put back exactly what was there (design "Linux deep layers" §2.2). Three
//! ways a Linux machine resolves, each its own [`Mode`]:
//!
//! * **Resolved** (systemd-resolved owns `/etc/resolv.conf`): a drop-in
//!   `/etc/systemd/resolved.conf.d/90-blackbox-dns-shield.conf` gives resolved the global server
//!   127.0.0.1, and no other (the person's own are forwarded to: [`super::resolved_settings`]), for every
//!   domain (`Domains=~.`; a link to it, [`RESOLVED_LAST`], has it read again after every other file), and each link loses its default route
//!   (`resolvectl default-route <link> false`) so no query also goes to the link's own servers; a
//!   link's routing domains (a VPN's split DNS) keep working. Restore: the drop-in removed,
//!   resolved restarted, each link's default route put back as it was.
//! * **NetworkManager** (NetworkManager writes resolv.conf itself): a drop-in
//!   `/etc/NetworkManager/conf.d/90-blackbox-dns-shield.conf` with a global DNS of 127.0.0.1,
//!   then `nmcli general reload`. Restore: the drop-in removed, reloaded.
//! * **Plain** (nothing manages it): `/etc/resolv.conf` replaced (atomically) by one naming
//!   127.0.0.1. Restore: its bytes back exactly, or the link it was, back.
//!
//! What was there is kept in the helper's saved state ([`SavedDns`], keys below) — never a
//! tampered value: a setting that is already Blackbox's is not saved as "the original".
//! Pattern: **Command** — [`point`] and [`restore`] only PLAN a list of [`Action`]s from a
//! [`DnsView`] (pure, tested on recorded views); [`run`] carries them out.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use super::resolved_settings;
use crate::platform::SavedDns;

pub const RESOLV_CONF: &str = "/etc/resolv.conf";
pub const RESOLVED_DIR: &str = "/run/systemd/resolve";
pub const RESOLVED_UPSTREAMS: &str = "/run/systemd/resolve/resolv.conf";
pub const RESOLVED_DROP_IN: &str = "/etc/systemd/resolved.conf.d/90-blackbox-dns-shield.conf";
/// A link to that drop-in under a name systemd sorts last, so it is read once more after every other file.
/// WHY: a server set in a file that sorts after `90-` (`DigitalOcean.conf` on every machine of that cloud) would
/// come back beside Blackbox's. WHY a link: a helper from before it removes only the drop-in, and a link to nothing
/// is not read, so a rollback never leaves the machine pointed at a resolver that is gone.
pub const RESOLVED_LAST: &str = "/etc/systemd/resolved.conf.d/zz-blackbox-dns-shield.conf";
pub const NM_DROP_IN: &str = "/etc/NetworkManager/conf.d/90-blackbox-dns-shield.conf";
pub const NETWORKD_LEASES: &str = "/run/systemd/netif/leases";
pub const RESOLVECTL: &str = "resolvectl";
pub const SYSTEMCTL: &str = "systemctl";
pub const NMCLI: &str = "nmcli";
/// Blackbox's resolver.
pub const RESOLVER: &str = "127.0.0.1";
/// The first line of every file Blackbox writes here: how a setting already ours is told.
pub const MARK: &str = "# Blackbox DNS Shield";
/// The empty `DNS=` forgets the servers of the files read before it: without it resolved keeps asking those
/// ([`super::resolved_settings`]). `Domains=` only adds, so the person's search domains keep working.
pub const RESOLVED_TEXT: &str = "# Blackbox DNS Shield — removed when DNS Shield is turned off.\n[Resolve]\nDNS=\nDNS=127.0.0.1\nDomains=~.\n";
pub const NM_TEXT: &str = "# Blackbox DNS Shield — removed when DNS Shield is turned off.\n[global-dns-domain-*]\nservers=127.0.0.1\n";
pub const PLAIN_TEXT: &str = "# Blackbox DNS Shield — the original comes back when DNS Shield is turned off.\nnameserver 127.0.0.1\n";
/// Saved-state keys (each maps to a list of strings).
pub const MODE_KEY: &str = "linux-mode";
pub const LINK_SERVERS: &str = "resolved-link:";
pub const LINK_ROUTE: &str = "resolved-default-route:";
pub const RESOLV_BYTES: &str = "resolv.conf-hex";
pub const RESOLV_LINK: &str = "resolv.conf-link";
/// The drop-in folder Blackbox had to create (it did not exist before): removed again on restore
/// when it is still empty — never a folder that was there before (KI-677).
pub const MADE_FOLDER: &str = "made-folder";
const SMALL: u64 = 64 * 1024;
pub(super) const STUBS: [&str; 2] = ["127.0.0.53", "127.0.0.54"];

/// How this machine resolves (see the module doc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Resolved,
    NetworkManager,
    Plain,
}

impl Mode {
    fn name(self) -> &'static str {
        match self { Mode::Resolved => "resolved", Mode::NetworkManager => "networkmanager", Mode::Plain => "plain" }
    }
}

/// One of systemd-resolved's links.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Link {
    pub name: String,
    pub servers: Vec<String>,
    /// `resolvectl default-route`'s answer for it ("yes" / "no"; "" unknown).
    pub default_route: String,
}

/// What the system's DNS looks like now: read by [`read_view`], or recorded for a test.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsView {
    pub resolv: Vec<u8>,
    /// Where `/etc/resolv.conf` points, when it is a link.
    pub resolv_link: Option<String>,
    pub resolved_running: bool,
    pub links: Vec<Link>,
    /// The servers systemd-resolved asks whatever the link (`resolvectl dns`'s `Global:` line).
    pub global: Vec<String>,
    pub resolved_drop_in: bool,
    pub nm_drop_in: bool,
    /// Whether the folders the drop-ins go in exist (resolved's, NetworkManager's).
    pub resolved_folder: bool,
    pub nm_folder: bool,
    /// systemd-resolved runs but could not be asked for its links (`resolvectl` failed or timed
    /// out): `links` is then empty because nothing was read, not because no link has a server.
    pub links_unread: bool,
}

/// One change to the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Write *bytes* to *path* (mode 0644), replacing it atomically.
    Write(String, Vec<u8>),
    Remove(String),
    /// Remove the folder *path* if it is empty (a folder with anything in it stays, silently).
    RemoveEmptyFolder(String),
    /// Make *path* (second) a link to *target* (first).
    Symlink(String, String),
    Run(Vec<String>),
}

/// The `nameserver` addresses of a resolv.conf.
pub fn nameservers(text: &str) -> Vec<String> {
    text.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        (words.next() == Some("nameserver")).then(|| words.next().map(str::to_string)).flatten()
    }).collect()
}

/// `Link 2 (enp0s1): a b` lines of `resolvectl dns` / `default-route` → {name: words}.
pub fn parse_links(text: &str) -> BTreeMap<String, Vec<String>> {
    text.lines().filter_map(|line| {
        let rest = line.trim().strip_prefix("Link ")?;
        let (head, values) = rest.split_once(':')?;
        let name = head.split_once('(')?.1.trim_end_matches(')').trim().to_string();
        Some((name, values.split_whitespace().map(str::to_string).collect()))
    }).collect()
}

/// The words of the `Global:` line of `resolvectl dns`.
pub fn parse_global(text: &str) -> Vec<String> {
    text.lines().filter_map(|line| line.trim().strip_prefix("Global:")).flat_map(str::split_whitespace).map(str::to_string).collect()
}

/// How the machine of *view* resolves.
pub fn mode(view: &DnsView) -> Mode {
    let text = String::from_utf8_lossy(&view.resolv);
    let servers = nameservers(&text);
    let stub_only = !servers.is_empty() && servers.iter().all(|s| STUBS.contains(&s.as_str()));
    let resolved_link = view.resolv_link.as_deref().is_some_and(|target| target.contains("/run/systemd/resolve/"));
    if view.resolved_running && (resolved_link || stub_only || view.resolved_drop_in) {
        Mode::Resolved
    } else if text.contains("Generated by NetworkManager") || view.nm_drop_in {
        Mode::NetworkManager
    } else {
        Mode::Plain
    }
}

fn run_line(words: &[&str]) -> Action {
    Action::Run(words.iter().map(|w| w.to_string()).collect())
}

/// What pointing DNS at the resolver does, and what to save. Nothing already Blackbox's is saved
/// as an original; a link already changed whose original is not in *already* (it was lost) is
/// saved with its default route on — WHY: "off" would leave it unable to resolve once DNS Shield
/// is off, while "on" is how resolved sets up a link with servers.
pub fn point(view: &DnsView, already: &SavedDns) -> (Vec<Action>, SavedDns) {
    let mode = mode(view);
    let mut saved = SavedDns::new();
    saved.insert(MODE_KEY.into(), vec![mode.name().into()]);
    let ours = String::from_utf8_lossy(&view.resolv).starts_with(MARK);
    if !ours && mode != Mode::Resolved {
        saved.insert(RESOLV_BYTES.into(), vec![hex::encode(&view.resolv)]);
        if let Some(target) = &view.resolv_link { saved.insert(RESOLV_LINK.into(), vec![target.clone()]); }
    }
    let made = match mode {
        Mode::Resolved if !view.resolved_folder => folder_of(RESOLVED_DROP_IN),
        Mode::NetworkManager if !view.nm_folder => folder_of(NM_DROP_IN),
        _ => None,
    };
    if let Some(folder) = made {
        saved.insert(MADE_FOLDER.into(), vec![folder]);
    }
    let actions = match mode {
        Mode::Resolved => {
            let mut actions = vec![Action::Write(RESOLVED_DROP_IN.into(), RESOLVED_TEXT.into()),
                                   Action::Symlink(RESOLVED_DROP_IN.into(), RESOLVED_LAST.into()), run_line(&[SYSTEMCTL, "restart", "systemd-resolved"])];
            for link in view.links.iter().filter(|link| !link.servers.is_empty() || link.default_route == "yes") {
                let route_key = format!("{LINK_ROUTE}{}", link.name);
                if !view.resolved_drop_in {
                    saved.insert(format!("{LINK_SERVERS}{}", link.name), link.servers.clone());
                    saved.insert(route_key, vec![link.default_route.clone()]);
                } else if !already.contains_key(&route_key) {   // already changed by us, original lost
                    saved.insert(format!("{LINK_SERVERS}{}", link.name), link.servers.clone());
                    saved.insert(route_key, vec!["yes".into()]);
                }
                actions.push(run_line(&[RESOLVECTL, "default-route", &link.name, "false"]));
            }
            actions
        }
        Mode::NetworkManager => vec![Action::Write(NM_DROP_IN.into(), NM_TEXT.into()), run_line(&[NMCLI, "general", "reload"])],
        Mode::Plain => vec![Action::Write(RESOLV_CONF.into(), PLAIN_TEXT.into())],
    };
    (actions, saved)
}

fn folder_of(drop_in: &str) -> Option<String> {
    Path::new(drop_in).parent().map(|folder| folder.display().to_string())
}

/// The folder of *drop_in* to remove again, when *saved* says Blackbox made exactly that one.
fn made_folder(saved: &SavedDns, drop_in: &str) -> Option<Action> {
    let made = saved.get(MADE_FOLDER)?.first()?;
    (Some(made.as_str()) == folder_of(drop_in).as_deref()).then(|| Action::RemoveEmptyFolder(made.clone()))
}

/// What putting back *saved* does (an empty plan when nothing was saved).
pub fn restore(saved: &SavedDns) -> Vec<Action> {
    let mode = saved.get(MODE_KEY).and_then(|v| v.first()).map(String::as_str).unwrap_or("");
    let mut actions = vec![];
    match mode {
        "resolved" => {
            actions.push(Action::Remove(RESOLVED_DROP_IN.into()));
            actions.push(Action::Remove(RESOLVED_LAST.into()));
            actions.extend(made_folder(saved, RESOLVED_DROP_IN));
            actions.push(run_line(&[SYSTEMCTL, "restart", "systemd-resolved"]));
            for (key, value) in saved.iter().filter(|(key, _)| key.starts_with(LINK_ROUTE)) {
                let route = if value.first().map(String::as_str) == Some("no") { "false" } else { "true" };
                actions.push(run_line(&[RESOLVECTL, "default-route", &key[LINK_ROUTE.len()..], route]));
            }
        }
        "networkmanager" => {
            actions.push(Action::Remove(NM_DROP_IN.into()));
            actions.extend(made_folder(saved, NM_DROP_IN));
            actions.push(run_line(&[NMCLI, "general", "reload"]));
        }
        "plain" => match (saved.get(RESOLV_LINK).and_then(|v| v.first()), saved.get(RESOLV_BYTES).and_then(|v| v.first())) {
            (Some(target), _) => actions.push(Action::Symlink(target.clone(), RESOLV_CONF.into())),
            (None, Some(bytes)) => actions.push(Action::Write(RESOLV_CONF.into(), hex::decode(bytes).unwrap_or_default())),
            (None, None) => {}
        },
        _ => {}
    }
    actions
}

/// Whether DNS Shield is in effect in *view*: None when that could not be read (systemd-resolved
/// did not answer for its links) — the caller then reports "could not tell", never "on" (security
/// review 2026-12-04: a failed `resolvectl` read as no link with a server, so as in effect).
pub fn in_effect(view: &DnsView) -> Option<bool> {
    if mode(view) == Mode::Resolved && view.links_unread && view.resolved_drop_in {
        return None;
    }
    Some(!drifted(view))
}

/// Whether DNS no longer points at the resolver in *view* (someone changed it under DNS Shield).
pub fn drifted(view: &DnsView) -> bool {
    match mode(view) {
        Mode::Resolved => !view.resolved_drop_in || view.global != [RESOLVER] || view.links.iter().any(|link| !link.servers.is_empty() && link.default_route == "yes"),
        // The drop-in is only asked for: what NetworkManager really wrote is resolv.conf (LES-166).
        Mode::NetworkManager => !view.nm_drop_in || nameservers(&String::from_utf8_lossy(&view.resolv)) != [RESOLVER],
        Mode::Plain => nameservers(&String::from_utf8_lossy(&view.resolv)) != [RESOLVER],
    }
}

/// Non-loopback addresses among *servers*, as port-53 upstreams, each once.
pub fn upstreams(servers: impl IntoIterator<Item = String>) -> Vec<SocketAddr> {
    let mut seen = std::collections::BTreeSet::new();
    servers.into_iter().filter_map(|s| s.split('%').next()?.parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && seen.insert(*ip)).map(|ip| SocketAddr::new(ip, 53)).collect()
}

/// The upstreams the saved settings name (after a restart, when the system shows only ours).
pub fn upstreams_from_saved(saved: &SavedDns) -> Vec<SocketAddr> {
    let mut servers: Vec<String> = saved.iter().filter(|(key, _)| key.starts_with(LINK_SERVERS)).flat_map(|(_, v)| v.clone()).collect();
    if let Some(bytes) = saved.get(RESOLV_BYTES).and_then(|v| v.first()).and_then(|h| hex::decode(h).ok()) {
        servers.extend(nameservers(&String::from_utf8_lossy(&bytes)));
    }
    upstreams(servers)
}

/// `IP4.DNS[1]:192.168.1.1` lines of `nmcli -t -f IP4.DNS,IP6.DNS dev show`, and `DNS=a b` lines of
/// systemd-networkd's lease files: the servers this network handed out.
pub fn parse_dhcp(nmcli: &str, leases: &str) -> Vec<String> {
    let from_nm = nmcli.lines().filter_map(|line| line.split_once(':')).filter(|(key, _)| key.contains(".DNS[")).map(|(_, v)| v.trim().to_string());
    let from_leases = leases.lines().filter_map(|line| line.strip_prefix("DNS=")).flat_map(|v| v.split_whitespace().map(str::to_string).collect::<Vec<_>>());
    from_nm.chain(from_leases).collect()
}

// ── reading and changing the system ───────────────────────────────────────────────────────

fn text(path: &str) -> String {
    crate::safe_read::read_regular(Path::new(path), SMALL).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

pub(super) fn output(words: &[&str]) -> Option<String> {
    let out = crate::command::output(Command::new(words[0]).args(&words[1..]), crate::command::TIMEOUT).ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The system's DNS now.
pub fn read_view() -> DnsView {
    let resolv_link = fs::read_link(RESOLV_CONF).ok().map(|target| target.display().to_string());
    // The file itself or what it points to (a link is the system's own, read as such).
    let resolv = fs::read(RESOLV_CONF).ok().filter(|b| b.len() as u64 <= SMALL).unwrap_or_default();
    let resolved_running = Path::new(RESOLVED_UPSTREAMS).exists() || Path::new(RESOLVED_DIR).join("io.systemd.Resolve").exists();
    let mut links = vec![];
    let mut links_unread = false;
    let mut global = vec![];
    if resolved_running {
        let (asked_servers, asked_routes) = (output(&[RESOLVECTL, "dns"]), output(&[RESOLVECTL, "default-route"]));
        links_unread = asked_servers.is_none() || asked_routes.is_none();
        let asked_servers = asked_servers.unwrap_or_default();
        global = parse_global(&asked_servers);
        let servers = parse_links(&asked_servers);
        let routes = parse_links(&asked_routes.unwrap_or_default());
        for (name, found) in servers {
            let default_route = routes.get(&name).and_then(|v| v.first().cloned()).unwrap_or_default();
            links.push(Link { name, servers: found, default_route });
        }
    }
    DnsView { resolv, resolv_link, resolved_running, links, links_unread, global,
              resolved_drop_in: Path::new(RESOLVED_DROP_IN).exists(), nm_drop_in: Path::new(NM_DROP_IN).exists(),
              resolved_folder: folder_of(RESOLVED_DROP_IN).is_some_and(|folder| Path::new(&folder).is_dir()),
              nm_folder: folder_of(NM_DROP_IN).is_some_and(|folder| Path::new(&folder).is_dir()) }
}

fn write_atomically(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let target = Path::new(path);
    if let Some(folder) = target.parent() {
        // Each folder this makes is 0755 whatever the umask (the unit's UMask=0077, G19.3):
        // systemd-resolved reads its drop-in folder as its own user, so a 0700 one silently
        // left DNS Shield off.
        let missing: Vec<&Path> = folder.ancestors().take_while(|level| !level.exists()).collect();
        fs::create_dir_all(folder)?;
        for level in missing {
            fs::set_permissions(level, fs::Permissions::from_mode(0o755))?;
        }
    }
    let temporary = format!("{path}.blackbox-new");
    let _ = fs::remove_file(&temporary);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o644).custom_flags(libc::O_NOFOLLOW).open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644))?;
    fs::rename(&temporary, target)   // replaces a link with the file: the saved link comes back on restore
}

/// Carries out *actions* in order; answers what failed (nothing → empty). One failure never
/// stops the rest: a restore puts back all it can.
pub fn run(actions: &[Action]) -> Vec<String> {
    let mut errors = vec![];
    for action in actions {
        let result = match action {
            Action::Write(path, bytes) => write_atomically(path, bytes).map_err(|e| format!("{path}: {e}")),
            Action::Remove(path) => match fs::remove_file(path) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(format!("{path}: {error}")),
                _ => Ok(()),
            },
            Action::RemoveEmptyFolder(path) => {
                let _ = fs::remove_dir(path);   // fails when not empty: then it stays, as meant
                Ok(())
            }
            Action::Symlink(target, path) => {
                let _ = fs::remove_file(path);
                std::os::unix::fs::symlink(target, path).map_err(|e| format!("{path} -> {target}: {e}"))
            }
            Action::Run(words) => {
                let words: Vec<&str> = words.iter().map(String::as_str).collect();
                output(&words).map(|_| ()).ok_or_else(|| format!("{} failed", words.join(" ")))
            }
        };
        if let Err(error) = result { errors.push(error); }
    }
    errors
}

/// The servers the system resolves with now (resolved's real upstreams behind its stub).
pub fn current_upstreams() -> Vec<SocketAddr> {
    let view = read_view();
    let source = if mode(&view) == Mode::Resolved { text(RESOLVED_UPSTREAMS) } else { String::from_utf8_lossy(&view.resolv).into_owned() };
    let mut servers = nameservers(&source);
    let resolved = mode(&view) == Mode::Resolved;
    servers.extend(view.links.into_iter().flat_map(|link| link.servers));
    let servers = upstreams(servers);
    if resolved { resolved_settings::read().first(servers) } else { servers }
}

/// *network*, the person's own servers in systemd-resolved's settings before it while DNS Shield's drop-in stands there.
pub fn with_own_servers(network: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if Path::new(RESOLVED_DROP_IN).exists() { resolved_settings::read().first(network) } else { network }
}

/// Why DNS Shield can not work with the settings of *view*'s machine, None when it can: asked before it is
/// switched on and by everything that keeps it on (the person can change them meanwhile).
pub fn refusal(view: &DnsView) -> Option<String> {
    (mode(view) == Mode::Resolved).then(|| resolved_settings::read().refusal()).flatten()
}

/// The servers this network handed out (NetworkManager's, else systemd-networkd's leases).
pub fn dhcp_upstreams() -> Vec<SocketAddr> {
    let nm = output(&[NMCLI, "-t", "-f", "IP4.DNS,IP6.DNS", "dev", "show"]).unwrap_or_default();
    let leases: String = fs::read_dir(NETWORKD_LEASES).map(|entries| entries.flatten().take(64)
        .map(|e| text(&e.path().display().to_string())).collect()).unwrap_or_default();
    upstreams(parse_dhcp(&nm, &leases))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Security review 2026-12-04: resolved running, our drop-in there, and `resolvectl` not answering
    /// is "could not tell" — it read as in effect (no link with a server was seen, because none was read).
    #[test]
    fn links_that_could_not_be_read_are_not_dns_shield_in_effect() {
        let asked = DnsView { resolved_drop_in: true, global: vec![RESOLVER.into()], ..resolved_view() };
        assert_eq!(mode(&asked), Mode::Resolved);
        assert_eq!(in_effect(&DnsView { links_unread: true, links: vec![], ..asked.clone() }), None);
        assert_eq!(in_effect(&DnsView { links: vec![], ..asked.clone() }), Some(true));
        assert_eq!(in_effect(&DnsView { resolved_drop_in: false, links_unread: true, ..asked }), Some(false), "no drop-in: off, whatever was read");
    }

    /// Private security finding, 2026-12-26: a server the person set in resolved's own settings stayed first in its
    /// list, every name went past Blackbox's resolver, and DNS Shield read as in effect.
    #[test]
    fn a_server_beside_blackboxs_in_resolveds_list_is_not_dns_shield_in_effect() {
        let with = |servers: &str| DnsView { resolved_drop_in: true, links: vec![], global: parse_global(&format!("Global: {servers}\nLink 2 (eth0): 192.168.64.1\n")), ..resolved_view() };
        assert_eq!(in_effect(&with("9.9.9.9 127.0.0.1")), Some(false));
        assert_eq!(in_effect(&with("127.0.0.1 9.9.9.9")), Some(false), "asked as soon as Blackbox's is slow once");
        assert_eq!(in_effect(&with("")), Some(false), "Blackbox's not in the list");
        assert_eq!(in_effect(&with("127.0.0.1")), Some(true));
    }

    /// The same finding: resolved adds each file's servers to the list, unless a file empties it first.
    #[test]
    fn the_resolved_drop_in_empties_the_server_list_before_it_names_blackboxs() {
        let servers: Vec<&str> = RESOLVED_TEXT.lines().filter(|line| line.starts_with("DNS=")).collect();
        assert_eq!(servers, ["DNS=", "DNS=127.0.0.1"]);
        assert!(!RESOLVED_TEXT.lines().any(|line| line == "Domains="), "the person's search domains stay");
    }

    /// A server set in a file that sorts after `90-` came back beside Blackbox's (a cloud's own `DigitalOcean.conf`).
    #[test]
    fn the_resolved_drop_in_is_read_once_more_after_every_other_file_and_leaves_nothing_behind() {
        let (actions, saved) = point(&resolved_view(), &SavedDns::new());
        let restart = |actions: &[Action]| actions.iter().position(|a| matches!(a, Action::Run(words) if words[0] == SYSTEMCTL)).unwrap();
        let linked = actions.iter().position(|a| *a == Action::Symlink(RESOLVED_DROP_IN.into(), RESOLVED_LAST.into())).expect("linked");
        assert!(linked < restart(&actions), "resolved reads it when it starts");
        let back = restore(&saved);
        let removed = back.iter().position(|a| *a == Action::Remove(RESOLVED_LAST.into())).expect("removed");
        assert!(removed < restart(&back));
    }

    fn resolved_view() -> DnsView {
        DnsView { resolv: b"nameserver 127.0.0.53\noptions edns0 trust-ad\n".to_vec(),
                  resolv_link: Some("../run/systemd/resolve/stub-resolv.conf".into()), resolved_running: true,
                  links: vec![Link { name: "enp0s1".into(), servers: vec!["192.168.64.1".into()], default_route: "yes".into() },
                              Link { name: "wg0".into(), servers: vec!["10.8.0.1".into()], default_route: "no".into() }],
                  ..Default::default() }
    }

    #[test]
    fn resolved_gets_a_drop_in_and_each_link_loses_its_default_route_then_all_comes_back() {
        let view = resolved_view();
        assert_eq!(mode(&view), Mode::Resolved);
        let (actions, saved) = point(&view, &SavedDns::new());
        assert_eq!(actions[0], Action::Write(RESOLVED_DROP_IN.into(), RESOLVED_TEXT.into()));
        assert!(actions.contains(&run_line(&[RESOLVECTL, "default-route", "enp0s1", "false"])));
        assert_eq!(saved["resolved-default-route:wg0"], vec!["no"]);
        assert_eq!(upstreams_from_saved(&saved), vec!["192.168.64.1:53".parse().unwrap(), "10.8.0.1:53".parse().unwrap()]);
        let back = restore(&saved);
        assert_eq!(back[0], Action::Remove(RESOLVED_DROP_IN.into()));
        assert!(back.contains(&run_line(&[RESOLVECTL, "default-route", "enp0s1", "true"])));
        assert!(back.contains(&run_line(&[RESOLVECTL, "default-route", "wg0", "false"])), "a link without a default route stays without");
        let again = DnsView { resolved_drop_in: true, ..resolved_view() };
        assert!(!point(&again, &saved).1.keys().any(|k| k.starts_with(LINK_ROUTE)), "an already-changed link is never saved as the original");
    }

    /// Review finding 2026-11-26 (partial DNS switch): a retry after a failed switch finds the drop-in
    /// in place; a link whose original was never saved is saved with its route ON (never "no", which
    /// would leave it unable to resolve after DNS Shield is off), and NetworkManager mode counts as
    /// in effect only when resolv.conf really names the resolver (LES-166).
    #[test]
    fn a_link_with_no_saved_original_is_saved_routed_and_nm_drift_reads_resolv_conf() {
        let changed = DnsView { resolved_drop_in: true, links: vec![Link { name: "enp0s1".into(), servers: vec!["192.168.64.1".into()], default_route: "no".into() }], ..resolved_view() };
        let saved = point(&changed, &SavedDns::new()).1;
        assert_eq!(saved["resolved-default-route:enp0s1"], vec!["yes"]);
        assert!(restore(&saved).contains(&run_line(&[RESOLVECTL, "default-route", "enp0s1", "true"])));
        let nm = |resolv: &str| DnsView { resolv: resolv.as_bytes().to_vec(), nm_drop_in: true, ..Default::default() };
        assert!(drifted(&nm("# Generated by NetworkManager\nnameserver 192.168.1.1\n")), "drop-in there, resolv.conf not ours: not in effect");
        assert!(!drifted(&nm("# Generated by NetworkManager\nnameserver 127.0.0.1\n")));
    }

    /// KI-677 (Linux round L2): after DNS Shield was turned off, an empty
    /// /etc/systemd/resolved.conf.d was left — Ubuntu ships without that folder, the drop-in made it.
    #[test]
    fn the_drop_in_folder_blackbox_made_goes_again_and_one_that_was_there_stays() {
        let made = restore(&point(&resolved_view(), &SavedDns::new()).1);
        assert!(made.contains(&Action::RemoveEmptyFolder("/etc/systemd/resolved.conf.d".into())), "{made:?}");
        let there = restore(&point(&DnsView { resolved_folder: true, ..resolved_view() }, &SavedDns::new()).1);
        assert!(!there.iter().any(|action| matches!(action, Action::RemoveEmptyFolder(_))), "{there:?}");
        let folder = std::env::temp_dir().join(format!("bb-dns-folder-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        fs::create_dir_all(folder.join("kept")).unwrap();
        fs::create_dir_all(folder.join("empty")).unwrap();
        fs::write(folder.join("kept/the-persons.conf"), b"[Resolve]\n").unwrap();
        let actions = [Action::RemoveEmptyFolder(folder.join("empty").display().to_string()),
                       Action::RemoveEmptyFolder(folder.join("kept").display().to_string())];
        assert!(run(&actions).is_empty(), "a folder with something in it is not a failure");
        assert!(!folder.join("empty").exists() && folder.join("kept/the-persons.conf").exists());
        let _ = fs::remove_dir_all(folder);
    }

    #[test]
    fn plain_and_networkmanager_resolv_conf_come_back_exactly() {
        let original = b"# my own\nnameserver 9.9.9.9\nsearch home\n".to_vec();
        let plain = DnsView { resolv: original.clone(), ..Default::default() };
        let (actions, saved) = point(&plain, &SavedDns::new());
        assert_eq!(actions, vec![Action::Write(RESOLV_CONF.into(), PLAIN_TEXT.into())]);
        assert_eq!(restore(&saved), vec![Action::Write(RESOLV_CONF.into(), original)]);
        assert_eq!(upstreams_from_saved(&saved), vec!["9.9.9.9:53".parse().unwrap()]);
        let linked = DnsView { resolv_link: Some("/run/resolvconf/resolv.conf".into()), ..plain.clone() };
        assert_eq!(restore(&point(&linked, &SavedDns::new()).1), vec![Action::Symlink("/run/resolvconf/resolv.conf".into(), RESOLV_CONF.into())]);
        let ours = DnsView { resolv: PLAIN_TEXT.into(), ..Default::default() };
        assert!(!point(&ours, &SavedDns::new()).1.contains_key(RESOLV_BYTES), "ours is never saved as the original");
        let nm = DnsView { resolv: b"# Generated by NetworkManager\nnameserver 192.168.1.1\n".to_vec(), ..Default::default() };
        assert_eq!(point(&nm, &SavedDns::new()).0[0], Action::Write(NM_DROP_IN.into(), NM_TEXT.into()));
        assert_eq!(restore(&point(&nm, &SavedDns::new()).1)[0], Action::Remove(NM_DROP_IN.into()));
        assert!(restore(&SavedDns::new()).is_empty());
    }

    #[test]
    fn drift_links_and_dhcp_parse() {
        assert!(drifted(&resolved_view()), "no drop-in yet");
        let pointed = DnsView { resolved_drop_in: true, links: vec![], global: vec![RESOLVER.into()], ..resolved_view() };
        assert!(!drifted(&pointed));
        assert!(!drifted(&DnsView { resolv: PLAIN_TEXT.into(), ..Default::default() }));
        let links = parse_links("Global: 1.1.1.1\nLink 2 (enp0s1): 192.168.64.1 fe80::1%enp0s1\nLink 3 (wg0):\n");
        assert_eq!(links["enp0s1"], vec!["192.168.64.1", "fe80::1%enp0s1"]);
        assert!(links["wg0"].is_empty());
        let dhcp = parse_dhcp("IP4.DNS[1]:192.168.1.1\nIP6.DNS[1]:fd00::1\nGENERAL.DEVICE:x\n", "ADDRESS=1\nDNS=10.0.0.1 10.0.0.2\n");
        assert_eq!(dhcp, vec!["192.168.1.1", "fd00::1", "10.0.0.1", "10.0.0.2"]);
        assert_eq!(upstreams(["127.0.0.1".into(), "fe80::1%eth0".into(), "fe80::1".into()]), vec!["[fe80::1]:53".parse().unwrap()]);
    }

    /// G19.3: under the unit's UMask=0077 a drop-in folder this makes is 0755 (systemd-resolved
    /// reads it as its own user) and the drop-in 0644.
    #[test]
    fn a_new_drop_in_folder_stays_readable_under_a_private_umask() {
        crate::platform::under_private_umask("platform::linux::enforce::dns::tests::a_new_drop_in_folder_stays_readable_under_a_private_umask", || {
            let root = std::env::temp_dir().join(format!("bb-dns-umask-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let file = root.join("resolved.conf.d/blackbox.conf");
            write_atomically(&file.display().to_string(), b"[Resolve]\n").unwrap();
            for (path, mode) in [(root.as_path(), 0o755), (file.parent().unwrap(), 0o755), (file.as_path(), 0o644)] {
                assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, mode, "{}", path.display());
            }
            let _ = fs::remove_dir_all(&root);
        });
    }
}
