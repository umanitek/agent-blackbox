//! The sandbox's seccomp filter, assembled as classic BPF: a short list of system calls an agent
//! never needs and that reach OUTSIDE its namespaces, each answered `EPERM`:
//!
//! * `ioctl(TIOCSTI)` / `ioctl(TIOCLINUX)` — typing into the person's terminal (a command pushed
//!   into the shell that started the agent runs outside the sandbox). Only the low 32 bits of the
//!   request are compared: the kernel ignores the rest, so setting high bits gains nothing;
//! * `ioctl(TIOCSETD)` — a terminal's line discipline, whose module the kernel loads on first use
//!   (`n_hdlc`, CVE-2017-2636): [`TIOCSETD`];
//! * `keyctl`, `add_key`, `request_key` — the kernel keyrings are not namespaced (the person's
//!   session keyring holds tokens);
//! * `bpf`, `perf_event_open`, `userfaultfd` — kernel attack surface no coding agent uses;
//! * `io_uring_setup`, `io_uring_enter`, `io_uring_register` — a ring's operations (open, connect,
//!   read, write) are not system calls, so this filter would never see them (LWN 1054225: allowing
//!   io_uring under seccomp "almost certainly" escapes the sandbox); io_uring was also behind most
//!   of the kernel exploits Google's kCTF received, and Google turns it off in production. No coding
//!   agent's tools need it: Node, Python and git fall back to ordinary calls when it is refused;
//! * `syslog` — the kernel's log (dmesg): device serials, network events and kernel addresses, which
//!   any user reads where `dmesg_restrict` is 0 (Fedora, Arch); no coding agent needs it (DOM-006 N2);
//! * `socket` / `socketpair` of any family but [`SOCKET_FAMILIES`] (unix, IPv4, IPv6, netlink) —
//!   answered `EAFNOSUPPORT`, as if the kernel had no such family, so a program falls back as it
//!   would there. AF_ALG (the kernel's crypto API, a long exploit history), AF_VSOCK (a VM guest's
//!   line to its host's services), AF_BLUETOOTH (paired devices; L2CAP and RFCOMM need no
//!   privilege), AF_PACKET (raw frames; namespace root inside the sandbox's own network) and the
//!   rarely loaded families (TIPC, RDS, CAN, X.25, …) whose `socket` call makes the kernel LOAD
//!   their module, a common way into old kernel code (DOM-006 DN-2104, DN-1342, DN-1344). On i386
//!   the multiplexed `socketcall(SYS_SOCKET | SYS_SOCKETPAIR)` hides the family behind a pointer
//!   the filter can not read, so those two are refused whole (32-bit x86 programs that create
//!   sockets through it lose them inside the sandbox; the direct calls stay judged). A netlink
//!   socket passes only for [`NETLINK_PROTOCOLS`] (route, sock_diag, generic; never uevents), every other
//!   protocol answered `EPROTONOSUPPORT` (DOM-006 N31: crypto_user and the protocols whose module the
//!   kernel loads on first use);
//!
//! Every architecture a Linux build of the launcher can meet is covered: x86-64 and its 32-bit
//! i386 calls, arm64 and its 32-bit arm calls; x32 calls (the x86-64 ABI with 32-bit pointers,
//! which nothing ships) are refused whole. An unknown architecture passes untouched (fail-open:
//! the namespaces still hold).
//!
//! Default-deny (design step 3, enforcing since the founder's decision after the census): the
//! launcher installs [`program_for`] with [`OffList::Refuse`], so a call off its architecture's
//! allow-list ([`super::allow_list`], Docker's default profile) is refused too; see [`OffList`].
//!
//! Pure: [`program`] returns the instructions; `system.rs` installs them. The tests run the
//! program in a small BPF interpreter, so they prove behaviour, not text.

use super::policy::Switch;

/// One classic BPF instruction (`struct sock_filter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instruction {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
const RET_K: u16 = 0x06; // BPF_RET | BPF_K
const JA: u16 = 0x05; // BPF_JMP | BPF_JA: an unconditional jump, its offset a 32-bit k

pub const RET_ALLOW: u32 = 0x7fff_0000;
pub const RET_ERRNO: u32 = 0x0005_0000;
/// `SECCOMP_RET_LOG` (Linux 4.14): allowed, and logged by the kernel (audit type 1326). The census
/// of the design's step 2: a call off the allow-list is LOGGED, never refused.
pub const RET_LOG: u32 = 0x7ffc_0000;
pub const EPERM: u32 = 1;

/// `struct seccomp_data` offsets: the call number, the architecture, the low word of argument 1.
const NR_AT: u32 = 0;
const ARCH_AT: u32 = 4;
const ARG0_LOW_AT: u32 = 16;
const ARG1_LOW_AT: u32 = 16 + 8;
const ARG2_LOW_AT: u32 = 16 + 16;

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_I386: u32 = 0x4000_0003;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
pub const AUDIT_ARCH_ARM: u32 = 0x4000_0028;
/// x32 calls carry this bit in their number.
pub const X32_BIT: u32 = 0x4000_0000;

pub const TIOCSTI: u32 = 0x5412;
pub const TIOCLINUX: u32 = 0x541C;
/// The ioctl that sets a terminal's line discipline: with `dev.tty.ldisc_autoload` on (most
/// distributions) the kernel LOADS that discipline's module (`n_hdlc`, CVE-2017-2636; `n_gsm`), and
/// no agent tool sets one (`slattach`, `pppd` run as root). DOM-006 N31.
pub const TIOCSETD: u32 = 0x5423;

/// The socket families an agent may create: unix, IPv4, IPv6 and netlink (`ip`, `getifaddrs`).
pub const SOCKET_FAMILIES: [u32; 4] = [1, 2, 10, 16];
/// What a refused family answers: `EAFNOSUPPORT`, the kernel's own "no such family".
pub const EAFNOSUPPORT: u32 = 97;
/// The netlink family (`AF_NETLINK`), judged again by its protocol: [`NETLINK_PROTOCOLS`].
pub const AF_NETLINK: u32 = 16;
/// The netlink protocols an agent may open: route (`ip`, `getifaddrs`), sock_diag (`ss`) and generic
/// netlink (`ethtool`, `iw`). WHY a list (DOM-006 N31): every other protocol is a door into kernel code
/// no coding tool needs, and an unregistered one makes the kernel LOAD its module on first use
/// (`net-pf-16-proto-N`): crypto_user (21, CVE-2018-19854), netfilter (12), xfrm (6), RDMA (20), SCSI
/// transport (18), the process connector (11), audit (9). Kobject uevents (15) are refused too (the
/// manager's decision): `udevadm monitor --property` hears ID_SERIAL for every device that appears or
/// changes while the agent runs. The cost, stated: every hot-plug listener inside the sandbox gets
/// nothing (`udevadm monitor`, a libudev monitor, Chromium's and Electron's device watching, libusb's
/// hot-plug callbacks); a device present at start is still found, since libudev ENUMERATION reads
/// /sys and needs no netlink.
/// On SELinux hosts libselinux's AVC fallback (protocol 7, used only when its status page can not be
/// mapped) is refused too: it degrades quietly. Netfilter (12) stays refused with nested sandboxes
/// allowed: nf_tables from a user namespace is the main way such a sandbox reaches kernel bugs.
pub const NETLINK_PROTOCOLS: [u32; 3] = [0, 4, 16];
/// What a refused netlink protocol answers: `EPROTONOSUPPORT`, as a kernel without it would.
pub const EPROTONOSUPPORT: u32 = 93;
/// i386's `socketcall` operations that create a socket (`SYS_SOCKET`, `SYS_SOCKETPAIR`).
pub const SOCKETCALL_CREATES: [u32; 2] = [1, 8];

/// io_uring's three calls (`io_uring_setup`, `io_uring_enter`, `io_uring_register`): the same
/// numbers on every architecture, from the shared range all of them took in Linux 5.1.
pub const IO_URING: [u32; 3] = [425, 426, 427];

/// One architecture's numbers: `ioctl`, then the calls refused outright
/// (`keyctl`, `add_key`, `request_key`, `bpf`, `perf_event_open`, `userfaultfd`, [`IO_URING`], then `syslog`).
pub struct Numbers {
    pub arch: u32,
    pub ioctl: u32,
    pub refused: [u32; 10],
    /// `socket` and `socketpair`, their family judged.
    pub sockets: [u32; 2],
    /// What a sandbox the agent makes itself needs beyond clone and unshare, allowed only with nested
    /// sandboxes allowed (review): mount, umount2, pivot_root, chroot, setns, then the new mount API
    /// (open_tree, move_mount, fsopen, fsconfig, fsmount, fspick, mount_setattr). Docker's list keeps
    /// them for a privileged container, so without this bubblewrap and rootless Podman still failed.
    pub nested_calls: [u32; 12],
    /// `clone` and `unshare`, their namespace flags judged (DEC-165), and `personality`, its value.
    pub clone: u32,
    pub unshare: u32,
    pub personality: u32,
    /// i386's multiplexed `socketcall`, where the architecture has one.
    pub socketcall: Option<u32>,
}

pub const ARCHES: [Numbers; 4] = [
    Numbers { arch: AUDIT_ARCH_X86_64, ioctl: 16, refused: [250, 248, 249, 321, 298, 323, IO_URING[0], IO_URING[1], IO_URING[2], 103],
              sockets: [41, 53], socketcall: None, clone: 56, unshare: 272, personality: 135,
              nested_calls: [165, 166, 155, 161, 308, 428, 429, 430, 431, 432, 433, 442] },
    Numbers { arch: AUDIT_ARCH_I386, ioctl: 54, refused: [288, 286, 287, 357, 336, 374, IO_URING[0], IO_URING[1], IO_URING[2], 103],
              sockets: [359, 360], socketcall: Some(102), clone: 120, unshare: 310, personality: 136,
              nested_calls: [21, 52, 217, 61, 346, 428, 429, 430, 431, 432, 433, 442] },
    Numbers { arch: AUDIT_ARCH_AARCH64, ioctl: 29, refused: [219, 217, 218, 280, 241, 282, IO_URING[0], IO_URING[1], IO_URING[2], 116],
              sockets: [198, 199], socketcall: None, clone: 220, unshare: 97, personality: 92,
              nested_calls: [40, 39, 41, 51, 268, 428, 429, 430, 431, 432, 433, 442] },
    // ARM EABI has no socketcall (its 102 is not wired): only the direct calls exist.
    Numbers { arch: AUDIT_ARCH_ARM, ioctl: 54, refused: [311, 309, 310, 386, 364, 388, IO_URING[0], IO_URING[1], IO_URING[2], 103],
              sockets: [281, 288], socketcall: None, clone: 120, unshare: 337, personality: 136,
              nested_calls: [21, 52, 218, 61, 375, 428, 429, 430, 431, 432, 433, 442] },
];

/// A tiny assembler: jumps name labels, resolved once every block is placed.
#[derive(Default)]
struct Assembler {
    code: Vec<(u16, Option<usize>, Option<usize>, u32)>,
    labels: Vec<Option<usize>>,
}

impl Assembler {
    fn label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }
    fn place(&mut self, label: usize) {
        self.labels[label] = Some(self.code.len());
    }
    fn load(&mut self, at: u32) {
        self.code.push((LD_W_ABS, None, None, at));
    }
    /// If the accumulator equals *k* go to *to*, else fall through.
    fn jump_if(&mut self, code: u16, k: u32, to: usize) {
        self.code.push((code, Some(to), None, k));
    }
    fn jump_if_else(&mut self, code: u16, k: u32, yes: usize, no: usize) {
        self.code.push((code, Some(yes), Some(no), k));
    }
    /// A jump of any length (the conditional ones reach 255 instructions only).
    fn jump_always(&mut self, to: usize) {
        self.code.push((JA, Some(to), None, 0));
    }
    fn ret(&mut self, k: u32) {
        self.code.push((RET_K, None, None, k));
    }
    fn finish(self) -> Vec<Instruction> {
        self.code.iter().enumerate().map(|(index, (code, jt, jf, k))| {
            let offset = |label: &Option<usize>| -> u8 {
                label.map(|l| {
                    let target = self.labels[l].expect("every label placed");
                    u8::try_from(target - index - 1).expect("the filter's jumps stay short")
                }).unwrap_or(0)
            };
            if *code == JA {
                let target = self.labels[jt.expect("a jump names its label")].expect("every label placed");
                return Instruction { code: JA, jt: 0, jf: 0, k: u32::try_from(target - index - 1).expect("a filter fits in u32") };
            }
            Instruction { code: *code, jt: offset(jt), jf: offset(jf), k: *k }
        }).collect()
    }
}

/// The allow-list of *arch* (design "Linux default-deny" step 2; [`super::allow_list`]), when it has one.
pub fn allow_list(arch: u32) -> Option<&'static [u32]> {
    match arch {
        AUDIT_ARCH_X86_64 => Some(super::allow_list::ALLOWED_X86_64),
        AUDIT_ARCH_AARCH64 => Some(super::allow_list::ALLOWED_AARCH64),
        _ => None,
    }
}

/// What a call off its architecture's allow-list gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffList {
    /// Allowed (the filter before design step 2).
    Allow,
    /// Allowed and logged: the census (step 2; RET_LOG needs kernel 4.14+, where an unknown action kills).
    Log,
    /// Refused (design step 3, the founder's decision after the census, 2026-12-13): `EPERM`, as
    /// Docker's default profile answers; `clone3` answers `ENOSYS` so glibc falls back to `clone`
    /// (the one call the census found off the list, as Docker does); on an architecture with no
    /// allow-list — the 32-bit compat ones, i386 on x86-64 and arm on arm64 — every call the
    /// filter does not judge by its argument first (ioctl, socket and socketcall, clone and unshare,
    /// personality) is refused, so a 32-bit program can not skip default-deny; an unknown
    /// architecture is refused whole.
    Refuse,
}

/// Every namespace flag of `clone` / `unshare`: mount, cgroup, UTS, IPC, user, PID, network, time.
pub const NAMESPACE_FLAGS: u32 = 0x0002_0000 | 0x0200_0000 | 0x0400_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000 | 0x80;
/// The `personality` values Docker's default profile allows: Linux, `UNAME26`, `PER_LINUX32`, both,
/// and the query `0xffffffff`. Any other turns on an execution domain or `READ_IMPLIES_EXEC`.
pub const PERSONALITIES: [u32; 5] = [0x0, 0x0008, 0x0002_0000, 0x0002_0008, 0xffff_ffff];
const JSET_K: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K

/// `clone3`, the same number on x86-64 and arm64 (the shared range from Linux 5.3).
pub const CLONE3: u32 = 435;
/// What `clone3` answers while calls off the list are refused: "not implemented", so glibc uses `clone`.
pub const ENOSYS: u32 = 38;

/// The census filter (*census* true) or the one before it: [`program_for`] with [`OffList::Log`] / [`OffList::Allow`].
pub fn program_with(census: bool) -> Vec<Instruction> {
    program_for(if census { OffList::Log } else { OffList::Allow }, Switch::Allow)
}

/// The whole filter (see the module doc), calls off the allow-list answered as *off_list* says;
/// with *nested* refused, `clone` and `unshare` asking for any namespace answer EPERM (DEC-165).
pub fn program_for(off_list: OffList, nested: Switch) -> Vec<Instruction> {
    let mut asm = Assembler::default();
    let blocks: Vec<usize> = ARCHES.iter().map(|_| asm.label()).collect();
    let hops: Vec<usize> = ARCHES.iter().map(|_| asm.label()).collect();
    asm.load(ARCH_AT);
    for (numbers, hop) in ARCHES.iter().zip(&hops) {
        asm.jump_if(JEQ_K, numbers.arch, *hop);
    }
    // An architecture this filter does not know: refused once calls off the list are (the review's note).
    asm.ret(if off_list == OffList::Refuse { RET_ERRNO | EPERM } else { RET_ALLOW });
    // A hop per architecture: its block may be further than a conditional jump reaches.
    for (hop, block) in hops.iter().zip(&blocks) {
        asm.place(*hop);
        asm.jump_always(*block);
    }
    // Each architecture's block keeps its own refusal and puts its allow-list LAST, so every jump
    // stays within the filter's 8-bit offsets however long the list is.
    for (numbers, block) in ARCHES.iter().zip(&blocks) {
        let (refuse, ioctl, rest, family, no_family) = (asm.label(), asm.label(), asm.label(), asm.label(), asm.label());
        let (namespaces, persona) = (asm.label(), asm.label());
        let netlink = asm.label();
        asm.place(*block);
        asm.load(NR_AT);
        if numbers.arch == AUDIT_ARCH_X86_64 {
            asm.jump_if(JGE_K, X32_BIT, refuse);
        }
        for number in numbers.refused {
            asm.jump_if(JEQ_K, number, refuse);
        }
        for number in numbers.sockets {
            asm.jump_if(JEQ_K, number, family);
        }
        // clone and unshare are decided by the nested-sandboxes switch alone (DEC-165), before the
        // allow-list: Docker's lists unshare only for a privileged container, so with the person's
        // allowance the agent must still be able to make its own sandbox.
        if nested == Switch::Refuse || off_list == OffList::Refuse {
            asm.jump_if(JEQ_K, numbers.clone, namespaces);
            asm.jump_if(JEQ_K, numbers.unshare, namespaces);
        }
        if off_list == OffList::Refuse {
            asm.jump_if(JEQ_K, numbers.personality, persona);
            if nested == Switch::Allow {
                // The agent's own sandbox: inside its own user namespace these act on nothing of ours.
                let (mounts, skip) = (asm.label(), asm.label());
                for number in numbers.nested_calls {
                    asm.jump_if(JEQ_K, number, mounts);
                }
                asm.jump_always(skip);
                asm.place(mounts);
                asm.ret(RET_ALLOW);
                asm.place(skip);
            }
        }
        if let Some(socketcall) = numbers.socketcall {
            let (multiplexed, other) = (asm.label(), asm.label());
            asm.jump_if_else(JEQ_K, socketcall, multiplexed, other);
            asm.place(multiplexed);
            asm.load(ARG0_LOW_AT);
            for operation in SOCKETCALL_CREATES {
                asm.jump_if(JEQ_K, operation, no_family);
            }
            asm.ret(RET_ALLOW);
            asm.place(other);
            asm.load(NR_AT);
        }
        asm.jump_if_else(JEQ_K, numbers.ioctl, ioctl, rest);
        asm.place(family);
        asm.load(ARG0_LOW_AT);
        for allowed in SOCKET_FAMILIES {
            let (yes, next) = (asm.label(), asm.label());
            asm.jump_if_else(JEQ_K, allowed, if allowed == AF_NETLINK { netlink } else { yes }, next);
            asm.place(yes);
            asm.ret(RET_ALLOW);
            asm.place(next);
        }
        asm.place(no_family);
        asm.ret(RET_ERRNO | EAFNOSUPPORT);
        // clone / unshare: allowed whole with nested sandboxes; refused, any namespace flag answers EPERM.
        asm.place(namespaces);
        if nested == Switch::Refuse {
            asm.load(ARG0_LOW_AT);
            let (any_namespace, no_namespace) = (asm.label(), asm.label());
            asm.jump_if_else(JSET_K, NAMESPACE_FLAGS, any_namespace, no_namespace);
            asm.place(any_namespace);
            asm.ret(RET_ERRNO | EPERM);
            asm.place(no_namespace);
        }
        asm.ret(RET_ALLOW);
        // personality: only Docker's values.
        asm.place(persona);
        asm.load(ARG0_LOW_AT);
        for value in PERSONALITIES {
            let (yes, next) = (asm.label(), asm.label());
            asm.jump_if_else(JEQ_K, value, yes, next);
            asm.place(yes);
            asm.ret(RET_ALLOW);
            asm.place(next);
        }
        asm.ret(RET_ERRNO | EPERM);
        // A netlink socket: its protocol (the third argument; the kernel reads an int, so the low
        // half) must be one of NETLINK_PROTOCOLS.
        asm.place(netlink);
        asm.load(ARG2_LOW_AT);
        for allowed in NETLINK_PROTOCOLS {
            let (yes, next) = (asm.label(), asm.label());
            asm.jump_if_else(JEQ_K, allowed, yes, next);
            asm.place(yes);
            asm.ret(RET_ALLOW);
            asm.place(next);
        }
        asm.ret(RET_ERRNO | EPROTONOSUPPORT);
        asm.place(ioctl);
        asm.load(ARG1_LOW_AT);
        asm.jump_if(JEQ_K, TIOCSTI, refuse);
        asm.jump_if(JEQ_K, TIOCLINUX, refuse);
        asm.jump_if(JEQ_K, TIOCSETD, refuse);
        asm.ret(RET_ALLOW);
        asm.place(refuse);
        asm.ret(RET_ERRNO | EPERM);
        asm.place(rest);   // the call number is still loaded
        match (allow_list(numbers.arch), off_list) {
            // One short jump per listed call: listed → allowed; anything else → logged or refused.
            (Some(listed), OffList::Log | OffList::Refuse) => {
                if off_list == OffList::Refuse {
                    let (enosys, list) = (asm.label(), asm.label());
                    asm.jump_if_else(JEQ_K, CLONE3, enosys, list);
                    asm.place(enosys);
                    asm.ret(RET_ERRNO | ENOSYS);
                    asm.place(list);
                }
                for number in listed {
                    let (allow, next) = (asm.label(), asm.label());
                    asm.jump_if_else(JEQ_K, *number, allow, next);
                    asm.place(allow);
                    asm.ret(RET_ALLOW);
                    asm.place(next);
                }
                asm.ret(if off_list == OffList::Refuse { RET_ERRNO | EPERM } else { RET_LOG });
            }
            (None, OffList::Refuse) => asm.ret(RET_ERRNO | EPERM),   // a compat architecture: refused whole
            _ => asm.ret(RET_ALLOW),
        }
    }
    asm.finish()
}

/// The filter without the census (what every launch installed before step 2).
pub fn program() -> Vec<Instruction> {
    program_with(false)
}

/// Runs *program* on one call (a test's interpreter of the instructions [`program`] uses).
#[cfg(test)]
fn run(program: &[Instruction], arch: u32, nr: u32, arg1: u64) -> u32 {
    run_with(program, arch, nr, 0, arg1)
}

/// [`run`] with the first argument too.
#[cfg(test)]
fn run_with(program: &[Instruction], arch: u32, nr: u32, arg0: u64, arg1: u64) -> u32 {
    run_with_three(program, arch, nr, [arg0, arg1, 0])
}

/// [`run`] with the first three arguments (a socket's family, type and protocol).
#[cfg(test)]
fn run_with_three(program: &[Instruction], arch: u32, nr: u32, args: [u64; 3]) -> u32 {
    let [arg0, arg1, arg2] = args;
    let mut data = [0u8; 64];
    data[32..40].copy_from_slice(&arg2.to_le_bytes());
    data[16..24].copy_from_slice(&arg0.to_le_bytes());
    data[0..4].copy_from_slice(&nr.to_le_bytes());
    data[4..8].copy_from_slice(&arch.to_le_bytes());
    data[24..32].copy_from_slice(&arg1.to_le_bytes());
    let (mut pc, mut acc) = (0usize, 0u32);
    loop {
        let op = program[pc];
        pc += 1;
        match op.code {
            LD_W_ABS => {
                let at = op.k as usize;
                acc = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
            }
            JEQ_K => pc += usize::from(if acc == op.k { op.jt } else { op.jf }),
            JGE_K => pc += usize::from(if acc >= op.k { op.jt } else { op.jf }),
            JSET_K => pc += usize::from(if acc & op.k != 0 { op.jt } else { op.jf }),
            JA => pc += op.k as usize,
            RET_K => return op.k,
            other => panic!("unexpected instruction {other:#x}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFUSED: u32 = RET_ERRNO | EPERM;

    /// DOM-006 N31: a netlink socket is judged by its protocol too. Route, sock_diag and generic
    /// netlink pass (`ip`, `ss`, `getifaddrs`, `ethtool`); kobject uevents (15: device serials at
    /// hot-plug), crypto_user (21, a module
    /// the kernel LOADS on first use, with an exploit history), netfilter (12), xfrm (6), RDMA (20),
    /// SCSI transport (18), the connector (11) and audit (9) answer EPROTONOSUPPORT.
    #[test]
    fn a_netlink_socket_passes_only_for_the_protocols_agents_tools_use() {
        const AF_NETLINK: u64 = 16;
        const NO_PROTOCOL: u32 = RET_ERRNO | EPROTONOSUPPORT;
        for filter in [program(), program_with(true), program_for(OffList::Refuse, Switch::Refuse), program_for(OffList::Refuse, Switch::Allow)] {
            for numbers in &ARCHES {
                for call in numbers.sockets {
                    for protocol in [0, 4, 16] {
                        assert_eq!(run_with_three(&filter, numbers.arch, call, [AF_NETLINK, 3, protocol]), RET_ALLOW,
                                   "arch {:#x} protocol {protocol}", numbers.arch);
                    }
                    for protocol in [15, 21, 12, 6, 20, 18, 11, 9, 2, 0x1_0000_0015] {
                        assert_eq!(run_with_three(&filter, numbers.arch, call, [AF_NETLINK, 3, protocol]), NO_PROTOCOL,
                                   "arch {:#x} protocol {protocol:#x}", numbers.arch);
                    }
                    assert_eq!(run_with_three(&filter, numbers.arch, call, [2, 1, 21]), RET_ALLOW, "IPv4 never reads the netlink list");
                }
            }
        }
    }

    #[test]
    fn terminal_injection_is_refused_on_every_architecture_and_other_ioctls_pass() {
        let filter = program();
        for numbers in &ARCHES {
            assert_eq!(run(&filter, numbers.arch, numbers.ioctl, u64::from(TIOCSTI)), REFUSED);
            assert_eq!(run(&filter, numbers.arch, numbers.ioctl, u64::from(TIOCLINUX)), REFUSED);
            assert_eq!(run(&filter, numbers.arch, numbers.ioctl, 0xFFFF_FFFF_0000_0000 | u64::from(TIOCSTI)), REFUSED,
                       "high bits the kernel ignores change nothing");
            assert_eq!(run(&filter, numbers.arch, numbers.ioctl, u64::from(TIOCSETD)), REFUSED, "a line discipline loads its module");
            assert_eq!(run(&filter, numbers.arch, numbers.ioctl, 0x5413), RET_ALLOW, "TIOCGWINSZ (window size) passes");
        }
    }

    #[test]
    fn keyrings_bpf_perf_and_userfaultfd_are_refused_and_ordinary_calls_pass() {
        let filter = program();
        for numbers in &ARCHES {
            for number in numbers.refused {
                assert_eq!(run(&filter, numbers.arch, number, 0), REFUSED, "arch {:#x} call {number}", numbers.arch);
            }
            assert_eq!(run(&filter, numbers.arch, 1, 0), RET_ALLOW);
            assert_eq!(run(&filter, numbers.arch, 59, 0), RET_ALLOW);
        }
    }

    /// G6.1 / BB-LINUX-PENDING-541bd5: io_uring is refused on every architecture. seccomp can not
    /// see what a ring does (an openat or connect queued on it is never a system call the filter
    /// judges: LWN 1054225), so the only safe answer is to refuse the ring itself. 425-427 are the
    /// shared numbers every architecture took in 5.1 (libc's tables agree on all four).
    #[test]
    fn io_uring_is_refused_on_every_architecture() {
        let filter = program();
        for numbers in &ARCHES {
            for number in [425, 426, 427] {
                assert_eq!(run(&filter, numbers.arch, number, 0), REFUSED, "arch {:#x} call {number}", numbers.arch);
            }
            assert_eq!(run(&filter, numbers.arch, 424, 0), RET_ALLOW, "pidfd_send_signal, just below, passes");
        }
    }

    /// DOM-006 N2 (the kernel's log): `syslog(2)` is how dmesg reads the kernel ring buffer, which
    /// holds device serials, network events and kernel addresses. Where `dmesg_restrict` is 0 (Fedora,
    /// Arch) any user reads it, and no coding agent needs it: refused on every architecture.
    #[test]
    fn the_kernel_log_call_is_refused_on_every_architecture() {
        let filter = program();
        for (numbers, syslog) in ARCHES.iter().zip([103, 103, 116, 103]) {
            assert_eq!(run(&filter, numbers.arch, syslog, 3), REFUSED, "arch {:#x} syslog", numbers.arch);
        }
    }

    #[test]
    fn x32_calls_are_refused_and_an_unknown_architecture_passes() {
        let filter = program();
        assert_eq!(run(&filter, AUDIT_ARCH_X86_64, X32_BIT | 16, u64::from(TIOCSTI)), REFUSED);
        assert_eq!(run(&filter, AUDIT_ARCH_X86_64, X32_BIT | 1, 0), REFUSED);
        assert_eq!(run(&filter, 0xC000_00F3, 16, u64::from(TIOCSTI)), RET_ALLOW, "riscv64: untouched (fail-open)");
    }

    #[test]
    fn the_filter_fits_the_kernel_limit() {
        assert!(program().len() < 4096);
    }

    /// Design step 2 (census only): a listed call is allowed, an unlisted one is LOGGED, never
    /// refused; the refused calls stay refused; without the census every unlisted call passes as
    /// before; the filter fits the kernel's limit and its jumps stay short.
    #[test]
    fn the_census_logs_calls_off_the_allow_list_and_refuses_nothing_new() {
        let census = program_with(true);
        assert!(census.len() < 4096, "BPF_MAXINSNS: {}", census.len());
        for (arch, unlisted) in [(AUDIT_ARCH_X86_64, 165 /* mount */), (AUDIT_ARCH_AARCH64, 40 /* mount */)] {
            let numbers = ARCHES.iter().find(|n| n.arch == arch).unwrap();
            assert_eq!(run(&census, arch, unlisted, 0), RET_LOG, "unlisted is logged");
            assert_eq!(run(&program(), arch, unlisted, 0), RET_ALLOW, "without the census it passes");
            for listed in allow_list(arch).unwrap().iter().take(40) {
                if *listed != numbers.ioctl {
                    assert_eq!(run(&census, arch, *listed, 0), RET_ALLOW, "arch {arch:#x} call {listed}");
                }
            }
            for refused in numbers.refused {
                assert_eq!(run(&census, arch, refused, 0), REFUSED, "still refused: {refused}");
            }
            assert_eq!(run(&census, arch, numbers.ioctl, u64::from(TIOCSTI)), REFUSED);
        }
        assert_eq!(run(&census, AUDIT_ARCH_I386, 21, 0), RET_ALLOW, "no list for the 32-bit calls: unchanged");
    }

    /// DOM-006 DN-2104 / DN-1342 / DN-1344: socket families other than unix, IPv4, IPv6 and netlink
    /// are answered EAFNOSUPPORT on every architecture, with and without the census; i386's
    /// multiplexed socketcall can not show its family, so its socket-creating operations are refused.
    #[test]
    fn only_unix_ip_and_netlink_sockets_can_be_made() {
        const AF_PACKET: u64 = 17;
        const AF_BLUETOOTH: u64 = 31;
        const AF_TIPC: u64 = 30;
        const AF_ALG: u64 = 38;
        const AF_VSOCK: u64 = 40;
        const NO_FAMILY: u32 = RET_ERRNO | EAFNOSUPPORT;
        for filter in [program(), program_with(true), program_for(OffList::Refuse, Switch::Refuse), program_for(OffList::Refuse, Switch::Allow)] {
            for numbers in &ARCHES {
                for call in numbers.sockets {
                    for family in [AF_PACKET, AF_BLUETOOTH, AF_TIPC, AF_ALG, AF_VSOCK, 0x1_0000_0000 | AF_ALG] {
                        assert_eq!(run_with(&filter, numbers.arch, call, family, 0), NO_FAMILY, "arch {:#x} call {call} family {family:#x}", numbers.arch);
                    }
                    for family in [1u64, 2, 10, 16] {
                        assert_eq!(run_with(&filter, numbers.arch, call, family, 0), RET_ALLOW, "arch {:#x} call {call} family {family}", numbers.arch);
                    }
                }
            }
            // i386: socketcall(SYS_SOCKET / SYS_SOCKETPAIR) refused; its other operations (connect, send) pass.
            assert_eq!(run_with(&filter, AUDIT_ARCH_I386, 102, 1, 0), NO_FAMILY);
            assert_eq!(run_with(&filter, AUDIT_ARCH_I386, 102, 8, 0), NO_FAMILY);
            assert_eq!(run_with(&filter, AUDIT_ARCH_I386, 102, 3, 0), RET_ALLOW, "SYS_CONNECT");
            // ioctl and the refused calls are unchanged.
            assert_eq!(run(&filter, AUDIT_ARCH_X86_64, 16, u64::from(TIOCSTI)), RET_ERRNO | EPERM);
            assert_eq!(run(&filter, AUDIT_ARCH_X86_64, 321, 0), RET_ERRNO | EPERM);
        }
    }

    /// Design step 3, ENFORCING (the founder's decision after the census): a call off the
    /// allow-list is refused with EPERM; clone3 answers ENOSYS (glibc falls back to clone); a listed
    /// call passes; the 32-bit compat architectures and an unknown one are refused whole; every
    /// earlier refusal stays; the filter fits the kernel's limit.
    #[test]
    fn calls_off_the_allow_list_are_refused_and_clone3_answers_enosys() {
        let enforcing = program_for(OffList::Refuse, Switch::Refuse);   // every agent's default (DEC-165)
        assert!(enforcing.len() < 4096, "BPF_MAXINSNS: {}", enforcing.len());
        for (arch, unlisted) in [(AUDIT_ARCH_X86_64, 165 /* mount */), (AUDIT_ARCH_AARCH64, 40 /* mount */)] {
            let numbers = ARCHES.iter().find(|n| n.arch == arch).unwrap();
            assert_eq!(run(&enforcing, arch, unlisted, 0), REFUSED, "unlisted is refused");
            assert_eq!(run(&enforcing, arch, CLONE3, 0), RET_ERRNO | ENOSYS, "clone3: ENOSYS");
            let judged = [numbers.ioctl, CLONE3, numbers.sockets[0], numbers.sockets[1], numbers.personality, numbers.clone, numbers.unshare];
            for listed in allow_list(arch).unwrap().iter().filter(|n| !judged.contains(n)) {
                assert_eq!(run(&enforcing, arch, *listed, 0), RET_ALLOW, "arch {arch:#x} call {listed}");
            }
            for refused in numbers.refused {
                assert_eq!(run(&enforcing, arch, refused, 0), REFUSED, "still refused: {refused}");
            }
            assert_eq!(run(&enforcing, arch, numbers.ioctl, u64::from(TIOCSTI)), REFUSED);
        }
        for compat in [AUDIT_ARCH_I386, AUDIT_ARCH_ARM] {
            assert_eq!(run(&enforcing, compat, 1, 0), REFUSED, "a 32-bit program skips default-deny otherwise");
        }
        assert_eq!(run(&enforcing, 0xC000_00F3, 1, 0), REFUSED, "riscv64: an unknown architecture is refused");
        assert_eq!(run(&program_with(true), AUDIT_ARCH_X86_64, 165, 0), RET_LOG, "the census filter is unchanged");
    }

    /// Review (HIGH) of the enforcing step: with nested sandboxes refused (DEC-165), clone and unshare
    /// asking for ANY namespace answer EPERM on every architecture, while a plain clone (a thread, a
    /// fork) passes; allowed, they pass. personality takes only Docker's values once calls off the
    /// list are refused.
    #[test]
    fn new_namespaces_are_refused_unless_allowed_and_personality_is_held_to_dockers_values() {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const CLONE_NEWNET: u64 = 0x4000_0000;
        const THREAD: u64 = 0x0003_d0f00;   // CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | …
        let refused = program_for(OffList::Refuse, Switch::Refuse);
        let allowed = program_for(OffList::Refuse, Switch::Allow);
        for arch in [AUDIT_ARCH_X86_64, AUDIT_ARCH_AARCH64] {
            let numbers = ARCHES.iter().find(|n| n.arch == arch).unwrap();
            for call in [numbers.clone, numbers.unshare] {
                for flags in [CLONE_NEWUSER, CLONE_NEWNET, CLONE_NEWUSER | CLONE_NEWNET | 0x11, 0x8_0000_0000 | CLONE_NEWUSER] {
                    assert_eq!(run_with(&refused, arch, call, flags, 0), REFUSED, "arch {arch:#x} call {call} flags {flags:#x}");
                    assert_eq!(run_with(&allowed, arch, call, flags, 0), RET_ALLOW, "allowed: arch {arch:#x} call {call}");
                }
            }
            assert_eq!(run_with(&refused, arch, numbers.clone, THREAD, 0), RET_ALLOW, "a thread or a fork still passes");
            assert_eq!(run_with(&refused, arch, numbers.clone, 0x11 /* SIGCHLD */, 0), RET_ALLOW);
            for value in PERSONALITIES {
                assert_eq!(run_with(&refused, arch, numbers.personality, u64::from(value), 0), RET_ALLOW, "{value:#x}");
            }
            assert_eq!(run_with(&refused, arch, numbers.personality, 0x0040_0000 /* READ_IMPLIES_EXEC */, 0), REFUSED);
            // Review: a sandbox of the agent's own needs the mount family and setns too — only when allowed.
            for call in numbers.nested_calls {
                assert_eq!(run(&allowed, arch, call, 0), RET_ALLOW, "allowed: arch {arch:#x} call {call}");
                assert_eq!(run(&refused, arch, call, 0), REFUSED, "refused: arch {arch:#x} call {call}");
            }
        }
        assert!(refused.len() < 4096, "BPF_MAXINSNS: {}", refused.len());
        assert_eq!(run_with(&program(), AUDIT_ARCH_X86_64, 56, CLONE_NEWUSER, 0), RET_ALLOW, "the filter before it: unchanged");
    }
}
