//! The mounts one policy becomes when an agent starts: every glob expanded against the disk as it
//! is now, every place that does not exist dropped (a mount needs something to cover), and the
//! rest ordered so no mount undoes another.
//!
//! Ordering rules (each proven by a test below):
//!
//! * shallow before deep — a folder's own bind (read-only or pinned) is made before a mask inside
//!   it, and self-binds are recursive, so a deeper mount made earlier is never dropped;
//! * one mount per path, the strongest action winning (hide over read-only over pin);
//! * nothing beneath a hidden folder (it can not be reached anyway, and a mount there would need
//!   the folder to be traversable).
//!
//! A pin or a read-only bind made inside a read-only folder stays read-only: a bind mount takes
//! the flags of the mount it is made from.
//!
//! Pure apart from the [`Disk`] it is handed (a fake one in the tests), so it runs on any OS.

use std::collections::BTreeMap;

use super::policy::{Action, Policy, Switch, Target};

/// The most paths one glob may expand to (a bounded start for any policy).
pub const MAX_GLOB_MATCHES: usize = 4096;

/// What sits at a path, following links (a mount is made on what a link points at).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Folder,
    /// A file, a socket, a device: anything that is not a folder.
    Other,
}

/// The disk as the plan sees it.
pub trait Disk {
    /// What is at *path* (links followed), None when nothing is.
    fn kind(&self, path: &str) -> Option<Kind>;
    /// The names inside folder *path* (empty when it can not be read).
    fn names(&self, path: &str) -> Vec<String>;
}

/// One mount the sandbox makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub action: Action,
    pub path: String,
    pub kind: Kind,
}

/// Whether *name* matches one glob part (`*` any run of characters, `?` one; dot files too, as on macOS).
pub fn matches(part: &str, name: &str) -> bool {
    let (pattern, name): (Vec<char>, Vec<char>) = (part.chars().collect(), name.chars().collect());
    let (mut p, mut n, mut star, mut mark) = (0, 0, None, 0);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if let Some(at) = star {
            p = at + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

/// Every existing path *glob* names, at most [`MAX_GLOB_MATCHES`].
pub fn expand(glob: &str, disk: &dyn Disk) -> Vec<String> {
    let mut found = vec![String::new()];
    for part in glob[1..].split('/') {
        let wild = part.contains('*') || part.contains('?');
        let mut next = Vec::new();
        for base in &found {
            if wild {
                let folder = if base.is_empty() { "/" } else { base.as_str() };
                let mut names: Vec<String> = disk.names(folder).into_iter().filter(|name| matches(part, name)).collect();
                names.sort();
                next.extend(names.into_iter().map(|name| format!("{base}/{name}")));
            } else {
                next.push(format!("{base}/{part}"));
            }
            if next.len() >= MAX_GLOB_MATCHES {
                next.truncate(MAX_GLOB_MATCHES);
                break;
            }
        }
        found = next;
    }
    found.retain(|path| disk.kind(path).is_some());
    found
}

/// Whether *path* is one of *targets*: the path itself, or a glob that names it (part by part).
pub fn names(targets: &[Target], path: &str) -> bool {
    targets.iter().any(|target| match target {
        Target::Path(one) => one == path,
        Target::Glob(glob) => depth(glob) == depth(path) && glob.split('/').zip(path.split('/')).all(|(part, name)| matches(part, name)),
    })
}

fn depth(path: &str) -> usize {
    path.matches('/').count()
}

fn beneath(path: &str, folder: &str) -> bool {
    path.len() > folder.len() && path.starts_with(folder) && path.as_bytes()[folder.len()] == b'/'
}

/// The mounts *policy* needs on *disk*, in the order they must be made (see the module doc).
pub fn build(policy: &Policy, disk: &dyn Disk) -> Vec<Mount> {
    let mut strongest: BTreeMap<String, Action> = BTreeMap::new();
    for entry in &policy.entries {
        let paths = match &entry.target {
            Target::Path(path) => vec![path.clone()],
            Target::Glob(glob) => expand(glob, disk),
        };
        for path in paths {
            let action = strongest.entry(path).or_insert(entry.action);
            *action = (*action).max(entry.action);
        }
    }
    let mut mounts: Vec<Mount> = strongest.into_iter()
        .filter_map(|(path, action)| disk.kind(&path).map(|kind| Mount { action, path, kind }))
        .collect();
    let hidden: Vec<String> = mounts.iter().filter(|m| m.action == Action::Hide && m.kind == Kind::Folder).map(|m| m.path.clone()).collect();
    mounts.retain(|mount| !hidden.iter().any(|folder| beneath(&mount.path, folder)));
    // Writable pins FIRST (BB-LINUX-079): a bind made inside a read-only mount inherits read-only,
    // and the remount back failed live (an existing Hermes profile turned read-only). Made before its
    // read-only parent, a writable pin is a plain bind of the person's folder; the parent's recursive
    // bind then carries it along writable, and only the parent's own mount is made read-only.
    mounts.sort_by(|a, b| (a.action != Action::PinWritable).cmp(&(b.action != Action::PinWritable))
        .then_with(|| depth(&a.path).cmp(&depth(&b.path))).then_with(|| a.path.cmp(&b.path)));
    mounts
}

/// The session servers the agent's OWN environment names, at whatever place (review, from macOS):
/// an agent started inside a tmux, screen, Neovim, kitty or WezTerm session inherits the variable
/// that points at its server, which may live outside the fixed places hidden by default
/// (`TMUX_TMPDIR`, `tmux -S`, `SCREENDIR`, `--listen`, `listen_on`). Each is hidden: through it the
/// agent could type into another pane or run a command outside the sandbox.
///
/// * `TMUX` = `<socket>,<pid>,<session>`; `STY` = `<pid>.<tty>.<host>` inside `SCREENDIR` (the
///   default screen folder is hidden already); `NVIM` = a socket path; `KITTY_LISTEN_ON` =
///   `unix:<path>`; `WEZTERM_UNIX_SOCKET` = a path.
/// * Only an absolute path with no `..` is taken; an abstract (`unix:@…`) or TCP address can not
///   be hidden by a mount and is left to the other layers.
pub fn env_session_sockets(env: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let plain = |path: &str| path.starts_with('/') && !path.split('/').any(|part| part == "..") && path.len() < 4096;
    let mut found = Vec::new();
    if let Some(value) = env("TMUX") {
        found.push(value.split(',').next().unwrap_or_default().to_string());
    }
    if let (Some(name), Some(folder)) = (env("STY"), env("SCREENDIR")) {
        if !name.contains('/') {
            found.push(format!("{}/{name}", folder.trim_end_matches('/')));
        }
    }
    found.extend(env("NVIM"));
    found.extend(env("KITTY_LISTEN_ON").and_then(|value| value.strip_prefix("unix:").map(str::to_string)));
    found.extend(env("WEZTERM_UNIX_SOCKET"));
    found.retain(|path| plain(path));
    found.dedup();
    found
}

/// The hides for [`env_session_sockets`]: only a path that IS a socket (or a FIFO: screen's) per
/// *is_socket*, never a folder or a file (review: `TMUX='/home/me/project,0,0'` or `NVIM=$HOME` hid
/// the agent's own workspace or home).
pub fn session_socket_mounts(env: &dyn Fn(&str) -> Option<String>, is_socket: &dyn Fn(&str) -> bool) -> Vec<Mount> {
    env_session_sockets(env).into_iter().filter(|path| is_socket(path))
        .map(|path| Mount { action: Action::Hide, path, kind: Kind::Other }).collect()
}

/// The index of a Unix98 pseudo-terminal slave (`/dev/pts/<index>`) from its device numbers: majors
/// 136-143 hold the slaves, 256 a major (devices.txt). None for any other device.
pub fn pty_index(major: u32, minor: u32) -> Option<u32> {
    (136..=143).contains(&major).then(|| (major - 136) * 256 + minor)
}

/// The folder every agent gets its own copy of (see [`agent_tmp`], [`tmp_keeps`] and `system::private_folder`).
pub const TMP: &str = "/tmp";

/// The folder holding every agent's own `/tmp`, under the person's Blackbox home.
pub const AGENT_TMP_FOLDER: &str = "tmp";
/// The folder holding every agent's own runtime folder (`$XDG_RUNTIME_DIR`), beside it.
pub const AGENT_RUN_FOLDER: &str = "run";
/// The Blackbox home's sandbox folder's name: every policy file lives below it.
pub const SANDBOX_FOLDER: &str = "sandbox";

/// Where an agent's own `/tmp` lives: `<BLACKBOX_HOME>/sandbox/tmp/<policy digest>`, the same at
/// every launch. *policy* is the policy file's CANONICAL path; every policy the plugin writes is
/// below `<BLACKBOX_HOME>/sandbox/` (the agent's own, its project profiles, an allow-once one), so
/// the nearest folder above it named `sandbox` is that folder. Returns it and the agent's folder
/// name in [`AGENT_TMP_FOLDER`]; None for a policy anywhere else (the launcher then refuses).
///
/// WHY the same folder at every launch (review BB-LINUX-062): Hermes starts a new sandboxed process
/// for each tool call, so a fresh `/tmp` per launch lost a download between `curl -o /tmp/x` and
/// `tar`. WHY in the person's Blackbox home and never the shared `/tmp` (decided by the manager):
/// another user can create a name in `/tmp` first. WHY from the policy's path: the launcher reads
/// no new directive or flag an older launcher would refuse. The digest is the policy's hex digest
/// (line 2), so a name is never a path; a policy without one uses `default`.
pub fn agent_tmp(policy: &str, digest: &str) -> Option<(String, String)> {
    let mut sandbox = std::path::Path::new(policy).parent();
    while let Some(folder) = sandbox {
        if folder.file_name().is_some_and(|name| name == SANDBOX_FOLDER) {
            break;
        }
        sandbox = folder.parent();
    }
    let name = if !digest.is_empty() && digest.bytes().all(|b| b.is_ascii_hexdigit()) { digest } else { "default" };
    Some((sandbox?.to_str()?.to_string(), name.to_string()))
}

/// Whether a folder with *owner* and *mode* is the person's own and closed to everyone else
/// (owner *uid*, no group or other bits): what the agent's `/tmp` and the folder above it must be.
pub fn private_to(uid: u32, owner: u32, mode: u32) -> bool {
    owner == uid && mode & 0o077 == 0
}

/// Whether a folder with *owner* and *mode* is the person's own and nobody else can change what is
/// in it (no group or other write): what the Blackbox home's sandbox folder must be.
pub fn kept_by(uid: u32, owner: u32, mode: u32) -> bool {
    owner == uid && mode & 0o022 == 0
}

/// What one folder on the way to the agent's `/tmp` must be: [`Level::Kept`] — the Blackbox home's
/// sandbox folder (nobody else may change what is in it, [`kept_by`]); [`Level::Private`] — `tmp/`
/// and the agent's own folder (closed to everyone else, [`private_to`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Kept,
    Private,
}

/// The mode the launcher sets on a folder with *owner* and *mode* so it is what *level* needs: None
/// when it already is; Err when it is not the person's own (*uid*) — that can not be repaired, so
/// the agent is not started. WHY repair rather than refuse (review BB-LINUX-064): Ubuntu's desktop
/// umask is 002, so the plugin's own `sandbox/` folder is made group-writable (0775) and a refusal
/// refused EVERY agent; the person's own folder is theirs to set right. Only the write bits (Kept)
/// or the group and other bits (Private) are taken away: nothing is ever opened up.
pub fn repair(uid: u32, owner: u32, mode: u32, level: Level) -> Result<Option<u32>, String> {
    if owner != uid {
        return Err(format!("owned by user {owner}, not the person ({uid})"));
    }
    let fine = match level {
        Level::Kept => kept_by(uid, owner, mode),
        Level::Private => private_to(uid, owner, mode),
    };
    let taken = if level == Level::Kept { 0o022 } else { 0o077 };
    Ok((!fine).then_some(mode & !taken & 0o7777))
}

/// What a place kept in the private `/tmp` must be: anything else at its path is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepKind {
    Folder,
    Socket,
    File,
}

/// One of the person's places under `/tmp` bound into the agent's private `/tmp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keep {
    pub path: String,
    pub kind: KeepKind,
}

/// The person's places under `/tmp` the agent's private `/tmp` still shows: the folder the agent was
/// started in when it is below `/tmp` (a project there keeps working; started in `/tmp` itself, it
/// stands in its own empty one), the X11 sockets' folder and an X authority file there while the
/// display is allowed, and ssh-agent's socket in its own default form (`/tmp/ssh-*/agent.*`, what
/// `git push` over ssh asks). *env* reads the launcher's environment (the person's, set before any
/// sandbox); *started_in* is its working folder. The never-list's masks are made AFTER these binds,
/// so a session server's folder stays hidden even inside a kept folder.
///
/// WHY a private `/tmp` (security Critical L-B1, proven live in round 7): the shared `/tmp` holds
/// the servers that run what they are sent in the person's own session (tmux, screen, zellij, VS
/// Code, Emacs, kitty), and one the person starts AFTER the agent can not be hidden by name — a
/// mount needs something to cover. WHY each keep has a kind: an environment value is only a path;
/// a socket where an authority file should be (or a server's socket named like ssh-agent's) is not
/// kept, so no variable can reopen a session server.
pub fn tmp_keeps(display: Switch, env: &dyn Fn(&str) -> Option<String>, started_in: Option<&str>) -> Vec<Keep> {
    let mut keeps = Vec::new();
    if let Some(path) = started_in.filter(|path| depth_in_tmp(path).is_some()) {
        keeps.push(Keep { path: path.trim_end_matches('/').to_string(), kind: KeepKind::Folder });
    }
    if display == Switch::Allow {
        keeps.push(Keep { path: format!("{TMP}/.X11-unix"), kind: KeepKind::Folder });
        if let Some(path) = env("XAUTHORITY").filter(|path| depth_in_tmp(path) == Some(1)) {
            keeps.push(Keep { path, kind: KeepKind::File });
        }
    }
    if let Some(path) = env("SSH_AUTH_SOCK").filter(|path| depth_in_tmp(path) == Some(2)) {
        let parts: Vec<&str> = path[TMP.len() + 1..].split('/').collect();
        if matches("ssh-*", parts[0]) && matches("agent.*", parts[1]) {
            keeps.push(Keep { path, kind: KeepKind::Socket });
        }
    }
    keeps
}

/// How many plain names *path* is below `/tmp` (None when it is not below it, or has a `.`, `..`
/// or empty part; one trailing `/` is allowed).
fn depth_in_tmp(path: &str) -> Option<usize> {
    depth_below(TMP, path)
}

/// How many plain names *path* is below the folder *top* (see [`depth_in_tmp`]).
fn depth_below(top: &str, path: &str) -> Option<usize> {
    let rest = path.strip_prefix(top)?.strip_prefix('/')?;
    let parts: Vec<&str> = rest.strip_suffix('/').unwrap_or(rest).split('/').collect();
    parts.iter().all(|part| !part.is_empty() && *part != "." && *part != "..").then_some(parts.len())
}

/// The person's runtime folder the agent gets its own copy of: `$XDG_RUNTIME_DIR` (from *env*), or
/// systemd's usual `/run/user/<uid>` when it is not set (the plugin's profile reads the same,
/// LES-137: an agent started with the variable cleared must not keep the shared folder), when it is
/// an absolute path of plain names below `/`, else None (nothing to stand in for).
pub fn runtime_folder(env: &dyn Fn(&str) -> Option<String>, uid: u32) -> Option<String> {
    let path = env("XDG_RUNTIME_DIR").filter(|path| !path.is_empty()).unwrap_or_else(|| format!("/run/user/{uid}"));
    let path = path.trim_end_matches('/').to_string();
    depth_below("", &path).is_some_and(|depth| depth >= 1).then_some(path)
}

/// What the agent keeps of the person's runtime folder *runtime*, whose entries are *names*
/// (BB-LINUX-061): the agent's own runtime folder holds nothing else, so a session server the
/// person starts there AFTER the agent (Neovim, Emacs, WezTerm, tmux, zellij…) is never reachable
/// — a never-list can only hide what exists when the agent starts.
///
/// * `gnupg` — gpg-agent, reachable on purpose (it signs the agent's commits and serves ssh keys;
///   the key files stay hidden: the plugin's `REACHABLE_ON_PURPOSE`);
/// * `wayland-*` sockets — while the display is allowed (X11's live in `/tmp`, [`tmp_keeps`]);
/// * `pipewire-0`, `pulse` — while the camera, microphone and speakers are allowed;
/// * `$SSH_AUTH_SOCK` — when it is within three names below the runtime folder AND named as an ssh
///   agent's socket is ([`SSH_AGENT_SOCKETS`]: gnome-keyring's `keyring/ssh`, gcr's `gcr/ssh`,
///   OpenSSH's own `ssh-agent*`, gpg's `S.gpg-agent.ssh`): the ssh agent the person runs for git
///   pushes. WHY the names (review): a value naming another socket there (the user manager's
///   `systemd/private`, the keyring's `control`) would otherwise be kept as "the ssh agent".
///
/// Everything else — the D-Bus session bus, the user manager, the keyring's control socket,
/// Docker, Podman, dconf, every editor or multiplexer — is simply not there.
/// The names an ssh agent's socket has in the runtime folder (see [`runtime_keeps`]).
pub const SSH_AGENT_SOCKETS: [&str; 4] = ["ssh", "ssh-agent*", "S.gpg-agent.ssh", "openssh_agent"];

/// gpg-agent's and its helpers' sockets in `<runtime>/gnupg/` (gpg-agent(1), "--supervised" and the
/// standard socket names): each is kept as a socket of its own, never the folder (review).
pub const GPG_SOCKETS: [&str; 7] = ["S.gpg-agent", "S.gpg-agent.ssh", "S.gpg-agent.extra", "S.gpg-agent.browser",
                                   "S.keyboxd", "S.dirmngr", "S.scdaemon"];

pub fn runtime_keeps(runtime: &str, names: &[String], display: Switch, devices: Switch,
                     env: &dyn Fn(&str) -> Option<String>) -> Vec<Keep> {
    // WHY each socket, never its folder (review): a folder kept by a bind is the person's own folder
    // inside the agent's, so the agent could remove the real S.gpg-agent there and put a socket of
    // its own in its place, and every gpg the person runs would then talk to the agent. A socket
    // bound on its own is a mount point: it can be neither removed nor replaced (EBUSY). A socket
    // that does not exist is simply not kept.
    let mut keeps: Vec<Keep> = GPG_SOCKETS.iter().map(|name| Keep { path: format!("{runtime}/gnupg/{name}"), kind: KeepKind::Socket }).collect();
    if display == Switch::Allow {
        for name in names.iter().filter(|name| matches("wayland-*", name) && !name.ends_with(".lock")) {
            keeps.push(Keep { path: format!("{runtime}/{name}"), kind: KeepKind::Socket });
        }
    }
    if devices == Switch::Allow {
        keeps.push(Keep { path: format!("{runtime}/pipewire-0"), kind: KeepKind::Socket });
        keeps.push(Keep { path: format!("{runtime}/pulse/native"), kind: KeepKind::Socket });
    }
    let ssh_agent = |path: &str| path.rsplit('/').next().is_some_and(|name| SSH_AGENT_SOCKETS.iter().any(|pattern| matches(pattern, name)));
    if let Some(path) = env("SSH_AUTH_SOCK").filter(|path| depth_below(runtime, path).is_some_and(|depth| depth <= 3) && ssh_agent(path)) {
        keeps.push(Keep { path: path.trim_end_matches('/').to_string(), kind: KeepKind::Socket });
    }
    keeps
}

/// The places of a repository's git folder an agent may never write (DEC-167, sandbox half): the
/// hook folders git runs at the person's next git command there, in their own terminal, outside
/// every sandbox (githooks(5); CVE-2024-32002 used a planted hook). Relative to the git folder; a
/// `*` stands for each submodule. The SAME list as the plugin's
/// `kernel.persistence_places.git_settings.REPOSITORY_HOOKS` (`*/.git/hooks`,
/// `*/.git/modules/*/hooks`), proven by `fixtures/repository_hooks.json` from both sides (LES-137).
pub const REPOSITORY_HOOKS: [&str; 2] = ["hooks", "modules/*/hooks"];

/// The git folder whose hooks git runs for the repository holding *folder*: the nearest `.git` at or
/// above it — a folder, or a file saying `gitdir: <path>` (a worktree or a submodule; a relative path
/// is from the file's folder) — and then, when that folder names a `commondir` (a worktree's does),
/// the folder it names: git runs a worktree's hooks from the main repository's shared git folder,
/// never from `worktrees/<name>` (review). *kind* tells what a path is; *read* reads a small file.
/// None when there is none.
pub fn repository_git_dir(folder: &str, kind: &dyn Fn(&str) -> Option<Kind>, read: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    let mut at = std::path::Path::new(folder);
    let git_dir = loop {
        let candidate = at.join(".git");
        let path = candidate.to_str()?;
        match kind(path) {
            Some(Kind::Folder) => break candidate,
            Some(Kind::Other) => {
                let named = read(path)?.lines().find_map(|line| line.strip_prefix("gitdir:").map(|rest| rest.trim().to_string()))?;
                break if named.starts_with('/') { std::path::PathBuf::from(named) } else { at.join(named) };
            }
            None => at = at.parent()?,
        }
    };
    let common = git_dir.join("commondir");
    let shared = common.to_str().and_then(|path| read(path)).map(|text| text.trim().to_string()).filter(|text| !text.is_empty());
    let dir = match shared {
        Some(named) if named.starts_with('/') => std::path::PathBuf::from(named),
        Some(named) => git_dir.join(named),
        None => git_dir,
    };
    dir.to_str().map(String::from)
}

/// The most submodule git folders [`repository_hook_places`] walks, and how deep below `modules`
/// (a submodule's name is its path, `libs/foo`, and submodules nest: `modules/a/modules/b`).
pub const MAX_SUBMODULES: usize = 64;
pub const MAX_SUBMODULE_DEPTH: usize = 8;
/// The most folders one walk looks at, whatever the tree's shape (review: a wide tree of plain
/// folders under `modules` was otherwise listed in full at every launch).
pub const MAX_SUBMODULE_FOLDERS: usize = 512;

/// The hook folders to close for the git folder *git_dir* ([`REPOSITORY_HOOKS`]): its `hooks`, and
/// the `hooks` of every submodule git folder below its `modules` — a folder holding a `HEAD` file is
/// one; any other folder is walked for one (a name with a `/`, or a nested `modules`), within
/// [`MAX_SUBMODULE_DEPTH`], [`MAX_SUBMODULES`] and [`MAX_SUBMODULE_FOLDERS`]. *kind* tells what a
/// path is WITHOUT following a link (a link is None: never walked into, so no hooks folder is made
/// outside the repository); *list* names a folder's entries.
pub fn repository_hook_places(git_dir: &str, kind: &dyn Fn(&str) -> Option<Kind>, list: &dyn Fn(&str) -> Vec<String>) -> Vec<String> {
    let mut places = vec![format!("{git_dir}/hooks")];
    let mut pending = vec![(format!("{git_dir}/modules"), 0usize)];
    let mut looked = 0usize;
    while let Some((folder, depth)) = pending.pop() {
        if depth >= MAX_SUBMODULE_DEPTH {
            continue;
        }
        let mut names = list(&folder);
        names.sort();
        for name in names.into_iter().filter(|name| !name.is_empty() && name != "." && name != ".." && !name.contains('/')) {
            looked += 1;
            if looked > MAX_SUBMODULE_FOLDERS || places.len() > MAX_SUBMODULES {
                return places;
            }
            let below = format!("{folder}/{name}");
            if kind(&below) != Some(Kind::Folder) {
                continue;
            }
            if kind(&format!("{below}/HEAD")) == Some(Kind::Other) {
                places.push(format!("{below}/hooks"));
                pending.push((format!("{below}/modules"), depth + 1));
            } else {
                pending.push((below, depth + 1));
            }
        }
    }
    places
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_names_its_own_path_and_a_glob_the_paths_it_expands_to() {
        let targets = [Target::Path("/h/a".into()), Target::Glob("/h/.ssh/*.pem".into())];
        for (path, named) in [("/h/a", true), ("/h/a/b", false), ("/h/.ssh/x.pem", true), ("/h/.ssh/x.pub", false), ("/h/.ssh/d/x.pem", false)] {
            assert_eq!(names(&targets, path), named, "{path}");
        }
    }
    use crate::platform::linux::sandbox::policy::{parse, HEADER};
    use std::collections::BTreeSet;

    #[test]
    fn the_session_servers_the_agents_own_environment_names_are_found_wherever_they_live() {
        let env = |name: &str| match name {
            "TMUX" => Some("/srv/me/tmux-sock,4242,0".to_string()),
            "STY" => Some("1234.pts-0.box".to_string()),
            "SCREENDIR" => Some("/home/me/.screen/".to_string()),
            "NVIM" => Some("/home/me/.cache/nvim.sock".to_string()),
            "KITTY_LISTEN_ON" => Some("unix:/home/me/.kitty-sock".to_string()),
            "WEZTERM_UNIX_SOCKET" => Some("/home/me/.local/share/wezterm/sock".to_string()),
            _ => None,
        };
        assert_eq!(env_session_sockets(&env), vec!["/srv/me/tmux-sock", "/home/me/.screen/1234.pts-0.box", "/home/me/.cache/nvim.sock",
                                                   "/home/me/.kitty-sock", "/home/me/.local/share/wezterm/sock"]);
        let odd = |name: &str| match name {
            "TMUX" => Some("relative/sock,1,0".to_string()),
            "STY" => Some("1.pts.box".to_string()),   // no SCREENDIR: the default folder is hidden already
            "NVIM" => Some("127.0.0.1:6666".to_string()),
            "KITTY_LISTEN_ON" => Some("unix:@kitty".to_string()),
            "WEZTERM_UNIX_SOCKET" => Some("/a/../etc/passwd".to_string()),
            _ => None,
        };
        assert!(env_session_sockets(&odd).is_empty(), "not a plain absolute socket path: nothing to hide by a mount");
        assert!(env_session_sockets(&|_| None).is_empty());
    }

    #[test]
    fn only_a_socket_the_environment_names_is_hidden_never_the_agents_folder_or_home() {
        let env = |name: &str| match name {
            "TMUX" => Some("/home/me/project,0,0".to_string()),
            "NVIM" => Some("/home/me".to_string()),
            "WEZTERM_UNIX_SOCKET" => Some("/home/me/.local/share/wezterm/sock".to_string()),
            _ => None,
        };
        let sockets = |path: &str| path == "/home/me/.local/share/wezterm/sock";
        let mounts = session_socket_mounts(&env, &sockets);
        assert_eq!(mounts.iter().map(|mount| mount.path.as_str()).collect::<Vec<_>>(), vec!["/home/me/.local/share/wezterm/sock"]);
        assert!(mounts.iter().all(|mount| mount.action == Action::Hide && mount.kind == Kind::Other));
    }

    #[test]
    fn a_pty_slaves_index_is_read_from_its_device_numbers() {
        assert_eq!(pty_index(136, 3), Some(3));
        assert_eq!(pty_index(137, 2), Some(258));
        assert_eq!(pty_index(4, 1), None, "a virtual console is not a pty slave");
        assert_eq!(pty_index(5, 2), None, "/dev/ptmx itself");
    }

    /// A disk of folders (ending in `/`) and files.
    struct Fake(BTreeSet<String>);

    impl Fake {
        fn new(paths: &[&str]) -> Fake {
            Fake(paths.iter().map(|p| p.to_string()).collect())
        }
    }

    impl Disk for Fake {
        fn kind(&self, path: &str) -> Option<Kind> {
            if path == "/" || self.0.contains(&format!("{path}/")) {
                Some(Kind::Folder)
            } else {
                self.0.contains(path).then_some(Kind::Other)
            }
        }
        fn names(&self, path: &str) -> Vec<String> {
            let prefix = if path == "/" { "/".to_string() } else { format!("{path}/") };
            self.0.iter().filter_map(|p| p.strip_prefix(&prefix)).map(|rest| rest.trim_end_matches('/'))
                .filter(|rest| !rest.is_empty() && !rest.contains('/')).map(String::from).collect()
        }
    }

    fn plan(body: &str, disk: &Fake) -> Vec<(Action, String)> {
        let policy = parse(format!("{HEADER}\n#\n{body}").as_bytes()).unwrap();
        build(&policy, disk).into_iter().map(|m| (m.action, m.path)).collect()
    }

    #[test]
    fn globs_match_one_part_each_including_dot_files() {
        assert!(matches("*.pem", "key.pem") && matches("*.pem", ".hidden.pem") && matches("?ey*", "key.pem"));
        assert!(!matches("*.pem", "key.pem.bak") && !matches("k?y", "ky") && matches("*", ""));
        let disk = Fake::new(&["/h/", "/h/b/", "/h/b/a.pem", "/h/b/b.pem", "/h/b/c.txt", "/h/b/sub/", "/h/b/sub/d.pem"]);
        assert_eq!(expand("/h/b/*.pem", &disk), vec!["/h/b/a.pem", "/h/b/b.pem"]);
        assert_eq!(expand("/h/*/sub", &disk), vec!["/h/b/sub"]);
        assert!(expand("/h/nothing/*.pem", &disk).is_empty());
    }

    /// BB-LINUX-079: an existing profile's writable pin is mounted BEFORE the read-only profiles
    /// folder above it, so the parent's recursive bind carries it along writable.
    #[test]
    fn a_writable_pin_is_made_before_its_read_only_parent() {
        let disk = Fake::new(&["/h/", "/h/profiles/", "/h/profiles/work/", "/h/profiles/work/plugins/"]);
        assert_eq!(plan("ro /h/profiles\npin-writable /h/profiles/work\nro /h/profiles/work/plugins\npin /h\n", &disk),
                   vec![(Action::PinWritable, "/h/profiles/work".into()), (Action::Pin, "/h".into()),
                        (Action::ReadOnly, "/h/profiles".into()), (Action::ReadOnly, "/h/profiles/work/plugins".into())]);
    }

    #[test]
    fn missing_places_are_dropped_and_the_strongest_action_wins() {
        let disk = Fake::new(&["/h/", "/h/a/", "/h/b"]);
        assert_eq!(plan("pin /h/a\nro /h/a\nhide-file /h/b\nro /h/b\nhide-dir /h/missing\n", &disk),
                   vec![(Action::ReadOnly, "/h/a".into()), (Action::Hide, "/h/b".into())]);
    }

    #[test]
    fn shallow_mounts_come_first_and_nothing_is_mounted_inside_a_hidden_folder() {
        let disk = Fake::new(&["/h/", "/h/me/", "/h/me/Docs/", "/h/me/Docs/Taxes/", "/h/me/Docs/Taxes/x", "/h/me/.bb/"]);
        let mounts = plan("hide-dir /h/me/Docs/Taxes\nro-file /h/me/Docs/Taxes/x\npin /h/me/Docs\npin /h/me\nro /h/me/.bb\n", &disk);
        assert_eq!(mounts, vec![(Action::Pin, "/h/me".into()), (Action::ReadOnly, "/h/me/.bb".into()),
                                (Action::Pin, "/h/me/Docs".into()), (Action::Hide, "/h/me/Docs/Taxes".into())]);
    }

    #[test]
    fn a_hidden_file_keeps_its_kind_so_the_right_mask_covers_it() {
        let disk = Fake::new(&["/run/", "/run/bus", "/dev/", "/dev/snd/"]);
        let policy = parse(format!("{HEADER}\n#\nhide-socket /run/bus\nhide-socket /dev/snd\n").as_bytes()).unwrap();
        let kinds: Vec<Kind> = build(&policy, &disk).into_iter().map(|m| m.kind).collect();
        assert_eq!(kinds, vec![Kind::Folder, Kind::Other], "/dev/snd (a folder), then /run/bus (a socket)");
    }

    fn keeps(display: Switch, vars: &[(&str, &str)]) -> Vec<(String, KeepKind)> {
        let env = |name: &str| vars.iter().find(|(key, _)| *key == name).map(|(_, value)| value.to_string());
        tmp_keeps(display, &env, None).into_iter().map(|keep| (keep.path, keep.kind)).collect()
    }

    /// DEC-167 (sandbox half): the repository an agent starts in is found from any folder below it;
    /// a worktree's hooks are the main repository's (its `commondir`), and every submodule's hook
    /// folder is found, a submodule named by a path (`libs/foo`) and a nested one too.
    #[test]
    fn the_repository_an_agent_starts_in_has_its_hook_folders_closed() {
        let folders = ["/home/me/proj/.git", "/home/me/proj/.git/worktrees/wt", "/home/me/proj/.git/modules",
                       "/home/me/proj/.git/modules/libs", "/home/me/proj/.git/modules/libs/foo",
                       "/home/me/proj/.git/modules/libs/foo/modules", "/home/me/proj/.git/modules/libs/foo/modules/bar"];
        let files = ["/home/me/wt/.git", "/home/me/proj/.git/worktrees/wt/commondir", "/home/me/proj/.git/modules/libs/foo/HEAD",
                     "/home/me/proj/.git/modules/libs/foo/modules/bar/HEAD"];
        let kinds = move |path: &str| if folders.contains(&path) { Some(Kind::Folder) } else if files.contains(&path) { Some(Kind::Other) } else { None };
        let read = |path: &str| match path {
            "/home/me/wt/.git" => Some("gitdir: /home/me/proj/.git/worktrees/wt\n".to_string()),
            "/home/me/proj/.git/worktrees/wt/commondir" => Some("../..\n".to_string()),
            _ => None,
        };
        assert_eq!(repository_git_dir("/home/me/proj/src/deep", &kinds, &read).as_deref(), Some("/home/me/proj/.git"));
        assert_eq!(repository_git_dir("/home/me/wt", &kinds, &read).as_deref(), Some("/home/me/proj/.git/worktrees/wt/../.."),
                   "a worktree's hooks are the shared git folder's");
        assert_eq!(repository_git_dir("/home/me/elsewhere", &kinds, &read), None);
        let list = |path: &str| -> Vec<String> { match path {
            "/home/me/proj/.git/modules" => vec!["libs".into()],
            "/home/me/proj/.git/modules/libs" => vec!["foo".into()],
            "/home/me/proj/.git/modules/libs/foo/modules" => vec!["bar".into()],
            _ => vec![],
        } };
        assert_eq!(repository_hook_places("/home/me/proj/.git", &kinds, &list), vec![
            "/home/me/proj/.git/hooks".to_string(),
            "/home/me/proj/.git/modules/libs/foo/hooks".to_string(),
            "/home/me/proj/.git/modules/libs/foo/modules/bar/hooks".to_string()]);
        // Bounded both ways: many submodules side by side, and a wide tree of plain folders.
        let many = |path: &str| -> Vec<String> { if path.ends_with("/modules") { (0..500).map(|n| format!("m{n}")).collect() } else { vec![] } };
        let each_a_submodule = |path: &str| if path.ends_with("/HEAD") { Some(Kind::Other) } else { Some(Kind::Folder) };
        assert!(repository_hook_places("/r/.git", &each_a_submodule, &many).len() <= MAX_SUBMODULES + 1, "bounded by submodules");
        let looked = std::cell::Cell::new(0usize);
        let wide = |_: &str| -> Vec<String> { looked.set(looked.get() + 1); (0..50).map(|n| format!("d{n}")).collect() };
        let plain = |path: &str| if path.ends_with("/HEAD") { None } else { Some(Kind::Folder) };
        assert_eq!(repository_hook_places("/r/.git", &plain, &wide).len(), 1);
        assert!(looked.get() <= MAX_SUBMODULE_FOLDERS, "the walk itself is bounded: {} listings", looked.get());
    }

    /// LES-137: the launcher's list is the plugin's, through the fixture both sides read.
    #[test]
    fn the_hook_list_is_the_plugins() {
        let shared: Vec<String> = serde_json::from_str::<serde_json::Value>(include_str!("../fixtures/repository_hooks.json")).unwrap()
            ["launcher"].as_array().unwrap().iter().map(|value| value.as_str().unwrap().to_string()).collect();
        assert_eq!(shared, REPOSITORY_HOOKS.to_vec());
    }

    /// Security Critical L-B1: the private /tmp shows the person's X11 sockets only while the
    /// display is allowed, and ssh-agent's socket only in its own form; no other /tmp place (a tmux,
    /// kitty or VS Code server) can be kept, whatever the environment names.
    /// BB-LINUX-061: the agent's own runtime folder holds only gpg-agent, the display's and the
    /// sound server's sockets while their permissions allow them, and the ssh agent the person
    /// named — never the bus, the user manager, the keyring's control socket or any editor's server.
    #[test]
    fn the_agents_runtime_folder_keeps_only_what_its_permissions_allow() {
        let run = "/run/user/1000";
        let names: Vec<String> = ["bus", "systemd", "gnupg", "wayland-0", "wayland-0.lock", "pipewire-0", "pulse", "nvim.4242.0",
                                  "emacs", "wezterm", "tmux-1000", "zellij", "keyring", "docker.sock"].iter().map(|n| n.to_string()).collect();
        let env = |name: &str| (name == "SSH_AUTH_SOCK").then(|| format!("{run}/keyring/ssh"));
        let kept = |display, devices| -> Vec<String> {
            runtime_keeps(run, &names, display, devices, &env).into_iter().map(|keep| keep.path.trim_start_matches(run).to_string()).collect()
        };
        let gpg: Vec<String> = GPG_SOCKETS.iter().map(|name| format!("/gnupg/{name}")).collect();
        let with = |rest: &[&str]| -> Vec<String> { gpg.iter().cloned().chain(rest.iter().map(|s| s.to_string())).collect() };
        assert_eq!(kept(Switch::Refuse, Switch::Refuse), with(&["/keyring/ssh"]));
        assert_eq!(kept(Switch::Allow, Switch::Allow), with(&["/wayland-0", "/pipewire-0", "/pulse/native", "/keyring/ssh"]));
        assert!(runtime_keeps(run, &names, Switch::Allow, Switch::Allow, &env).iter().all(|keep| keep.kind == KeepKind::Socket),
                "never a folder: a kept folder's sockets could be swapped by the agent");
        let far = |name: &str| (name == "SSH_AUTH_SOCK").then(|| "/tmp/ssh-x/agent.1".to_string());
        assert_eq!(runtime_keeps(run, &[], Switch::Refuse, Switch::Refuse, &far).len(), GPG_SOCKETS.len(), "an ssh agent elsewhere is not the runtime folder's");
        for other in ["systemd/private", "keyring/control", "at-spi/bus", "bus"] {
            let named = move |name: &str| (name == "SSH_AUTH_SOCK").then(|| format!("{run}/{other}"));
            assert_eq!(runtime_keeps(run, &[], Switch::Refuse, Switch::Refuse, &named).len(), GPG_SOCKETS.len(), "{other} is no ssh agent");
        }
        for agent in ["gcr/ssh", "ssh-agent.socket", "openssh_agent"] {
            let named = move |name: &str| (name == "SSH_AUTH_SOCK").then(|| format!("{run}/{agent}"));
            assert_eq!(runtime_keeps(run, &[], Switch::Refuse, Switch::Refuse, &named).len(), GPG_SOCKETS.len() + 1, "{agent}");
        }
        let at = |value: &'static str| move |name: &str| (name == "XDG_RUNTIME_DIR").then(|| value.to_string());
        assert_eq!(runtime_folder(&at("/run/user/1000/"), 1000), Some(run.to_string()));
        for bad in ["run/user/1000", "/run/../tmp", "/"] {
            assert_eq!(runtime_folder(&at(bad), 1000), None, "{bad:?}");
        }
        let unset = |_: &str| None;
        assert_eq!(runtime_folder(&unset, 1000), Some(run.to_string()), "unset: systemd's own runtime folder, as the profile reads");
        assert_eq!(runtime_folder(&at(""), 1000), Some(run.to_string()), "set but empty: the same");
    }

    #[test]
    fn the_private_tmp_keeps_only_the_display_and_ssh_agent_in_their_own_forms() {
        let x11 = ("/tmp/.X11-unix".to_string(), KeepKind::Folder);
        let agent = ("/tmp/ssh-XXXXabcd/agent.4242".to_string(), KeepKind::Socket);
        let vars = [("XAUTHORITY", "/tmp/xauth_AbCdEf"), ("SSH_AUTH_SOCK", "/tmp/ssh-XXXXabcd/agent.4242")];
        assert_eq!(keeps(Switch::Allow, &vars), vec![x11, ("/tmp/xauth_AbCdEf".into(), KeepKind::File), agent.clone()]);
        assert_eq!(keeps(Switch::Refuse, &vars), vec![agent], "a refused display keeps no X11 place");
        for server in ["/tmp/tmux-1000/default", "/tmp/kitty-4242", "/tmp/ssh-x/../tmux-1000/default", "/tmp/ssh-x/agent.1/x",
                       "/tmp//agent.1", "/run/user/1000/ssh-x/agent.1", "tmp/ssh-x/agent.1"] {
            assert!(keeps(Switch::Refuse, &[("SSH_AUTH_SOCK", server)]).is_empty(), "{server} kept as ssh-agent");
        }
        for elsewhere in ["/tmp/tmux-1000/default", "/home/me/.Xauthority", "/tmp/../etc/x"] {
            assert_eq!(keeps(Switch::Allow, &[("XAUTHORITY", elsewhere)]).len(), 1, "{elsewhere} kept as an authority file");
        }
    }

    /// A project below /tmp keeps working inside; /tmp itself is never kept whole.
    #[test]
    fn the_folder_the_agent_started_in_below_tmp_is_kept_and_tmp_itself_never() {
        let started = |folder: &str| tmp_keeps(Switch::Refuse, &|_: &str| None, Some(folder)).into_iter().map(|keep| keep.path).collect::<Vec<_>>();
        assert_eq!(started("/tmp/scratch/project/"), vec!["/tmp/scratch/project".to_string()]);
        for not_kept in ["/tmp", "/tmp/", "/home/me/project", "/tmp/a/../..", "/tmpx/a"] {
            assert!(started(not_kept).is_empty(), "{not_kept} kept");
        }
    }

    /// Review BB-LINUX-062 and the manager's decision: one folder per agent policy, the same at every
    /// launch, under the Blackbox home's sandbox folder (never the shared /tmp), never a path the
    /// policy can steer, and used only when the person's own.
    #[test]
    fn an_agents_own_tmp_is_one_private_folder_per_policy_in_the_blackbox_home() {
        let home = "/home/me/.hermes/blackbox/sandbox";
        for policy in [format!("{home}/agents.policy"), format!("{home}/profiles/claude-code.policy"),
                       format!("{home}/profiles/claude-code/p1.policy"), format!("{home}/profiles/claude-code.run.42.policy")] {
            assert_eq!(agent_tmp(&policy, "0123abcd"), Some((home.to_string(), "0123abcd".to_string())), "{policy}");
        }
        assert_eq!(agent_tmp(&format!("{home}/agents.policy"), "").map(|found| found.1), Some("default".into()));
        assert_eq!(agent_tmp(&format!("{home}/agents.policy"), "../../x").map(|found| found.1), Some("default".into()), "a digest is never a path");
        assert_eq!(agent_tmp("/tmp/agents.policy", "0123"), None, "a policy outside a sandbox folder gets no /tmp of its own");
        assert!(private_to(1000, 1000, 0o700) && !private_to(1000, 1001, 0o700) && !private_to(1000, 1000, 0o755));
        assert!(kept_by(1000, 1000, 0o755) && !kept_by(1000, 1000, 0o775) && !kept_by(1000, 1000, 0o1777) && !kept_by(1000, 0, 0o755));
    }

    /// BB-LINUX-064: under Ubuntu's desktop umask 002 the plugin's folders are made 0775 / 0770; the
    /// launcher repairs them (only ever taking bits away) instead of refusing every agent, and under
    /// umask 022 (0755 / 0700) there is nothing to repair. A folder of another owner is refused.
    #[test]
    fn folders_made_under_umask_002_or_022_are_repaired_never_refused() {
        for umask in [0o002, 0o022] {
            let made = 0o777 & !umask;
            let sandbox = repair(1000, 1000, made, Level::Kept).unwrap().unwrap_or(made);
            assert!(kept_by(1000, 1000, sandbox) && sandbox == 0o755, "umask {umask:o}: {sandbox:o}");
            let private = repair(1000, 1000, made, Level::Private).unwrap().unwrap_or(made);
            assert!(private_to(1000, 1000, private) && private == 0o700, "umask {umask:o}: {private:o}");
        }
        assert_eq!(repair(1000, 1000, 0o755, Level::Kept), Ok(None));
        assert_eq!(repair(1000, 1000, 0o700, Level::Private), Ok(None));
        assert_eq!(repair(1000, 1000, 0o1777, Level::Kept), Ok(Some(0o1755)), "only write bits are taken away");
        assert!(repair(1000, 0, 0o755, Level::Kept).is_err() && repair(1000, 1001, 0o700, Level::Private).is_err());
    }
}
