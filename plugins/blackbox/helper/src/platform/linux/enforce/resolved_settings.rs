//! What the person set in systemd-resolved's own settings (`resolved.conf` and its drop-ins), read as
//! systemd itself merges them (`systemd-analyze cat-config`), Blackbox's own drop-in left out.
//!
//! WHY: resolved ADDS each file's `DNS=` to the list, so a server the person set stayed in front of
//! Blackbox's and DNS Shield refused nothing while it read as on (private security finding,
//! 2026-12-26). The drop-in now empties the list; so the person's servers are read here, and
//! Blackbox's resolver forwards to them.
//!
//! ```text
//! let own = resolved_settings::read();
//! own.refusal()        // Some(why) when DNS Shield can not work beside these settings
//! own.first(network)   // the servers to forward to: the person's, then this network's
//! ```

use std::net::{IpAddr, SocketAddr};

use super::dns::{output, RESOLVED_DROP_IN, RESOLVED_LAST, RESOLVER, STUBS};

const DROP_INS: &str = "/resolved.conf.d/";
/// Every name goes to the servers this `Domains=` entry stands beside, never to a link's.
const EVERY_NAME: &str = "~.";

/// The person's own settings of systemd-resolved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnSettings {
    pub servers: Vec<SocketAddr>,
    /// The person sends every name to *servers* only (`Domains=~.`).
    pub only_these: bool,
    /// `DNSOverTLS=yes`: resolved asks no server without encryption.
    pub must_encrypt: bool,
    /// A file read after Blackbox's that sets `DNS=` again.
    pub set_after_ours: Option<String>,
}

/// The settings now; none when `systemd-analyze` could not print them (systemd before 240, or Blackbox's link
/// left without its drop-in: pointing DNS writes that again, and the next cycle reads the settings).
pub fn read() -> OwnSettings {
    OwnSettings::parse(&output(&["systemd-analyze", "cat-config", "systemd/resolved.conf"]).unwrap_or_default())
}

impl OwnSettings {
    /// Reads *merged*: every file in the order systemd reads it, each after a `# /its/path.conf` line.
    pub fn parse(merged: &str) -> OwnSettings {
        let mut own = OwnSettings::default();
        let mut file = "";
        for line in merged.lines().map(str::trim) {
            if let Some(path) = line.strip_prefix("# ").filter(|path| path.starts_with('/') && path.ends_with(".conf") && !path.contains(' ')) {
                file = path;
            }
            let Some((key, value)) = line.split_once('=').filter(|_| !line.starts_with(['#', ';']) && ![RESOLVED_DROP_IN, RESOLVED_LAST].contains(&file)) else { continue };
            let value = value.trim();
            match key.trim() {
                "DNS" => {
                    if value.is_empty() { own.servers.clear(); }
                    own.servers.extend(value.split_whitespace().filter_map(server));
                    if read_after_ours(file) { own.set_after_ours = Some(file.into()); }
                }
                "Domains" => own.only_these = !value.is_empty() && (own.only_these || value.split_whitespace().any(|domain| domain == EVERY_NAME)),
                "DNSOverTLS" => own.must_encrypt = matches!(value.to_ascii_lowercase().as_str(), "yes" | "y" | "true" | "t" | "on" | "1"),
                _ => {}
            }
        }
        own
    }

    /// Why DNS Shield can not be switched on beside these settings, None when it can.
    pub fn refusal(&self) -> Option<String> {
        if self.must_encrypt {
            // Pointed at Blackbox's resolver, which speaks plain DNS on this machine, resolved would resolve nothing.
            return Some("DNS Shield stays off: this computer's systemd-resolved settings allow only encrypted DNS (DNSOverTLS=yes), \
                         which DNS Shield can not use yet".into());
        }
        // WHY refused, not repaired: pointed again each cycle, resolved would restart every few seconds for nothing.
        self.set_after_ours.as_ref().map(|file| format!(
            "DNS Shield stays off: {file} sets another DNS server after Blackbox's own setting; give that file a name that sorts before zz-"))
    }

    /// The servers to forward to: the person's own, then *network*'s (none of them when the person sends every name to
    /// their own only), each once.
    pub fn first(&self, network: Vec<SocketAddr>) -> Vec<SocketAddr> {
        let mut servers = self.servers.clone();
        if servers.is_empty() || !self.only_these {
            servers.extend(network.into_iter().filter(|address| !self.servers.contains(address)));
        }
        servers
    }
}

/// Whether systemd reads *file* after Blackbox's drop-in, its last name included: it sorts drop-ins by file name, whatever their folder.
fn read_after_ours(file: &str) -> bool {
    let name = |path: &str| path.rsplit('/').next().unwrap_or_default().to_string();
    file.contains(DROP_INS) && name(file) > name(RESOLVED_LAST)
}

/// One word of `DNS=`: `address[%link][#name]` or `address:port[#name]`. None for what can not be read, and for this
/// machine's own two resolvers (Blackbox's and resolved's), which would ask each other for ever. Another resolver on
/// this machine (dnscrypt-proxy, unbound) is a real way out.
fn server(word: &str) -> Option<SocketAddr> {
    let address = word.split('#').next()?;
    let plain = address.split('%').next()?.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53));
    let found = plain.or_else(|| address.parse().ok())?;
    let ip = found.ip().to_string();
    (found.port() != 53 || (ip != RESOLVER && !STUBS.contains(&ip.as_str()))).then_some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `systemd-analyze cat-config systemd/resolved.conf` as systemd 255 printed it, shortened.
    fn merged(files: &[(&str, &str)]) -> String {
        let main = "# /etc/systemd/resolved.conf\n#\n# should be created by either modifying this file (or a copy of it placed in\n\
                    # /etc/ if the original file is shipped in /usr/), or by creating \"drop-ins\" in\n\n[Resolve]\n#DNS=\n#DNSOverTLS=no\n";
        files.iter().fold(main.to_string(), |text, (name, body)| format!("{text}\n# /etc/systemd/resolved.conf.d/{name}\n[Resolve]\n{body}\n"))
    }
    const OURS: (&str, &str) = ("90-blackbox-dns-shield.conf", "DNS=\nDNS=127.0.0.1\nDomains=~.");

    const OURS_LAST: (&str, &str) = ("zz-blackbox-dns-shield.conf", OURS.1);

    fn addresses(words: &[&str]) -> Vec<SocketAddr> {
        words.iter().map(|word| word.parse().unwrap()).collect()
    }

    #[test]
    fn the_persons_servers_are_forwarded_to_first_in_every_spelling_resolved_takes() {
        let own = OwnSettings::parse(&merged(&[("10-mine.conf", "DNS=9.9.9.9#dns.quad9.net 127.0.0.1:5353\nDNS=2620:fe::fe [2620:fe::9]:54#x\nDomains=corp.example"), OURS]));
        assert_eq!(own.servers, addresses(&["9.9.9.9:53", "127.0.0.1:5353", "[2620:fe::fe]:53", "[2620:fe::9]:54"]));
        let network = addresses(&["192.168.1.1:53", "9.9.9.9:53"]);
        assert_eq!(own.first(network.clone())[..], [own.servers.clone(), addresses(&["192.168.1.1:53"])].concat()[..], "then the network's, each once");
        assert_eq!(OwnSettings::parse(&merged(&[OURS])).first(network.clone()), network, "none of their own: the network's");
        let only = OwnSettings::parse(&merged(&[("10-mine.conf", "DNS=9.9.9.9\nDomains=~."), OURS]));
        assert_eq!(only.first(network), addresses(&["9.9.9.9:53"]), "every name to theirs: never the network's");
    }

    #[test]
    fn an_empty_dns_line_forgets_the_servers_before_it_and_blackboxs_own_address_is_never_a_way_out() {
        let own = OwnSettings::parse(&merged(&[("10-a.conf", "DNS=9.9.9.9"), ("20-b.conf", "DNS=\nDNS=1.1.1.1 127.0.0.1 127.0.0.53"), OURS]));
        assert_eq!(own.servers, addresses(&["1.1.1.1:53"]), "forwarding to itself or to resolved would go round in circles");
    }

    #[test]
    fn dns_shield_stays_off_and_says_why_beside_settings_it_can_not_work_with() {
        assert_eq!(OwnSettings::parse(&merged(&[("10-mine.conf", "DNS=9.9.9.9\nDNSOverTLS=opportunistic"), OURS])).refusal(), None);
        let encrypted = OwnSettings::parse(&merged(&[("10-mine.conf", "DNSOverTLS=yes")])).refusal().expect("resolved would resolve nothing");
        assert!(encrypted.contains("DNSOverTLS"), "{encrypted}");
        for ours_there in [vec![("zzz-late.conf", "DNS=9.9.9.9")], vec![OURS, OURS_LAST, ("zzz-late.conf", "DNS=9.9.9.9")]] {
            let late = OwnSettings::parse(&merged(&ours_there)).refusal().expect("that server would be asked beside Blackbox's");
            assert!(late.contains("/etc/systemd/resolved.conf.d/zzz-late.conf"), "{late}");
        }
    }

    #[test]
    fn a_file_between_blackboxs_two_names_is_the_persons_own_and_no_reason_to_stay_off() {
        for ours_there in [vec![("DigitalOcean.conf", "DNS=9.9.9.9")], vec![OURS, ("DigitalOcean.conf", "DNS=9.9.9.9"), OURS_LAST]] {
            let own = OwnSettings::parse(&merged(&ours_there));
            assert_eq!((own.refusal(), own.servers, own.only_these), (None, addresses(&["9.9.9.9:53"]), false));
        }
    }
}
