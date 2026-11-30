//! Whether one nftables set holds one element, asked of the kernel directly (nfnetlink
//! `NFT_MSG_GETSETELEM`), not through the `nft` program.
//!
//! WHY not `nft get element` (measured, nft 1.0.9, 1.1.3 and 1.1.6, a private network namespace):
//! the program first copies the elements of EVERY set on the machine into its cache, so one lookup
//! costs ~1.8 s as soon as any set holds 225,000 elements (the verified graph's endpoints) — even
//! a lookup in a one-element set of another table. The integrity check ([`super::nft::intact`])
//! looks up one element of each set every plan cycle (every 3 s while watching): the kernel answers
//! the same question with one hash or tree lookup, whatever the sets hold.
//!
//! An element is spelled as the canaries spell it: an address (`203.0.113.7`, `2001:db8::7`), a
//! network (`192.168.1.0/24`: its first address, which an interval set answers for) or an
//! address-and-port pair (`203.0.113.7 . 443`). The message is built and parsed here as plain bytes
//! (tested without a kernel); only [`contains`] makes the system calls.

use std::net::IpAddr;

/// nfnetlink's nftables subsystem and the two messages used.
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFT_MSG_NEWSETELEM: u16 = 12;
const NFT_MSG_GETSETELEM: u16 = 13;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
/// The `inet` family (NFPROTO_INET).
const NFPROTO_INET: u8 = 1;
const NLA_F_NESTED: u16 = 0x8000;
/// Attribute numbers: the element list's table, set and elements; one element; its key; a value.
const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_DATA_VALUE: u16 = 1;
/// The kernel's answer when the set (or table) does not hold the element.
const ENOENT: i32 = 2;
/// One answer is one small message; a reply is never waited on longer than this.
const RECEIVE: usize = 8192;
const RECEIVE_TIMEOUT_SECONDS: libc::time_t = 1;

/// The key bytes for *element* as nftables stores it: each field in network order, padded to
/// 4 bytes (a port is 2 bytes + 2 zero bytes). None when it is not a spelling listed above.
pub fn key(element: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let fields: Vec<&str> = element.split(" . ").collect();
    let (address, port) = match fields.as_slice() {
        [address] => (*address, None),
        [address, port] => (*address, Some(port.trim().parse::<u16>().ok()?)),
        _ => return None,
    };
    let address = address.trim();
    let address = address.split_once('/').map_or(address, |(network, _prefix)| network);
    match address.parse::<IpAddr>().ok()? {
        IpAddr::V4(ip) => bytes.extend(ip.octets()),
        IpAddr::V6(ip) => bytes.extend(ip.octets()),
    }
    if let Some(port) = port {
        bytes.extend(port.to_be_bytes());
        bytes.extend([0, 0]);
    }
    Some(bytes)
}

fn attribute(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len() + 3);
    out.extend(((4 + payload.len()) as u16).to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(payload);
    out.resize(out.len().div_ceil(4) * 4, 0);
    out
}

fn text(value: &str) -> Vec<u8> {
    let mut bytes = value.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

/// The `GETSETELEM` request for *key* in `inet` *table* / *set*, sequence number *seq*.
pub fn request(table: &str, set: &str, key: &[u8], seq: u32) -> Vec<u8> {
    let value = attribute(NFTA_DATA_VALUE, key);
    let element = attribute(NFTA_LIST_ELEM | NLA_F_NESTED, &attribute(NFTA_SET_ELEM_KEY | NLA_F_NESTED, &value));
    let mut body = vec![NFPROTO_INET, 0, 0, 0];   // nfgenmsg: family, version 0, resource id 0
    body.extend(attribute(NFTA_SET_ELEM_LIST_TABLE, &text(table)));
    body.extend(attribute(NFTA_SET_ELEM_LIST_SET, &text(set)));
    body.extend(attribute(NFTA_SET_ELEM_LIST_ELEMENTS | NLA_F_NESTED, &element));
    let mut message = Vec::with_capacity(16 + body.len());
    message.extend(((16 + body.len()) as u32).to_ne_bytes());
    message.extend(((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETSETELEM).to_ne_bytes());
    message.extend(NLM_F_REQUEST.to_ne_bytes());
    message.extend(seq.to_ne_bytes());
    message.extend(0u32.to_ne_bytes());
    message.extend(body);
    message
}

/// The kernel's reply: Some(true) when it sent the element back, Some(false) when it answered
/// "no such element / set / table", None for any other answer (not known — the caller asks `nft`).
pub fn parse(reply: &[u8]) -> Option<bool> {
    let header = reply.get(..16)?;
    let kind = u16::from_ne_bytes([header[4], header[5]]);
    if kind == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM {
        return Some(true);
    }
    if kind == NLMSG_ERROR {
        let error = i32::from_ne_bytes(reply.get(16..20)?.try_into().ok()?);
        return (error == -ENOENT).then_some(false);
    }
    None
}

/// Whether `inet` *table*'s *set* holds *element* (spelled as in the module doc); None when the
/// kernel could not be asked or gave another answer.
pub fn contains(table: &str, set: &str, element: &str) -> Option<bool> {
    let key = key(element)?;
    // SAFETY: a plain socket call; the descriptor is closed below on every path.
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_NETFILTER) };
    if fd < 0 {
        return None;
    }
    let answer = exchange(fd, &request(table, set, &key, 1));
    // SAFETY: fd is ours and open.
    unsafe { libc::close(fd) };
    answer
}

fn exchange(fd: i32, message: &[u8]) -> Option<bool> {
    // tv_usec must stay below one million (EDOM otherwise): whole seconds only.
    let timeout = libc::timeval { tv_sec: RECEIVE_TIMEOUT_SECONDS, tv_usec: 0 };
    // SAFETY: a timeval of the given size; a failure only leaves recv without a timeout bound, so stop.
    let set = unsafe {
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&timeout as *const libc::timeval).cast(),
                         std::mem::size_of::<libc::timeval>() as libc::socklen_t)
    };
    if set != 0 {
        return None;
    }
    // SAFETY: a zeroed sockaddr_nl addressed to the kernel (pid 0), passed with its own size.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: message outlives the call; the address is a valid sockaddr_nl of the given length.
    let sent = unsafe {
        libc::sendto(fd, message.as_ptr().cast(), message.len(), 0, (&kernel as *const libc::sockaddr_nl).cast(),
                     std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t)
    };
    if sent < 0 {
        return None;
    }
    let mut buffer = vec![0u8; RECEIVE];
    // SAFETY: the buffer holds RECEIVE bytes and recv writes at most that many.
    let received = unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) };
    if received <= 0 {
        return None;
    }
    parse(&buffer[..received as usize])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_the_fields_in_network_order_each_padded_to_four_bytes() {
        assert_eq!(key("203.0.113.7"), Some(vec![203, 0, 113, 7]));
        assert_eq!(key("192.168.1.0/24"), Some(vec![192, 168, 1, 0]));
        assert_eq!(key("203.0.113.7 . 443"), Some(vec![203, 0, 113, 7, 1, 187, 0, 0]));
        assert_eq!(key("2001:db8::7 . 8080").map(|k| k.len()), Some(20));
        assert_eq!(key("nonsense"), None);
        assert_eq!(key("203.0.113.7 . 99999"), None);
    }

    #[test]
    fn the_request_names_the_table_set_and_key_and_the_reply_reads_found_absent_or_unknown() {
        let message = request("blackbox_netd", "endpoints4", &[203, 0, 113, 7, 1, 187, 0, 0], 9);
        assert_eq!(u32::from_ne_bytes(message[..4].try_into().unwrap()) as usize, message.len());
        assert_eq!(u16::from_ne_bytes([message[4], message[5]]), (10 << 8) | 13);
        assert_eq!(message.len() % 4, 0);
        let found = [&(20u32).to_ne_bytes()[..], &((10u16 << 8) | 12).to_ne_bytes(), &[0; 10], &[1, 0, 0, 0]].concat();
        assert_eq!(parse(&found), Some(true));
        let error = |code: i32| [&(36u32).to_ne_bytes()[..], &2u16.to_ne_bytes(), &[0; 10], &code.to_ne_bytes(), &[0; 16]].concat();
        assert_eq!(parse(&error(-2)), Some(false));
        assert_eq!(parse(&error(-1)), None, "not permitted is not an answer");
        assert_eq!(parse(&[0; 4]), None);
    }
}
