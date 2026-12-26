# Shields

A shield is one area of protection: **File Shield** keeps agents away from files and folders
the person protects, and **Network Shield** watches and limits what agents reach over the
network. `bb.shields` reads them, and, for File Shield, changes what is protected.

## List the shields

<!-- sample: python/guides/shields_list.py -->
```python
import blackbox

bb = blackbox.connect()

for shield in bb.shields.list().items:
    state = "on" if shield.enabled else "off"
    action = "blocks" if shield.blocking else "records only"
    print(f"{shield.name}: {state}, {action}")
```

<!-- sample: typescript/guides/shields_list.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = await blackbox.connect();

for (const shield of (await bb.shields.list()).items) {
  const state = shield.enabled ? "on" : "off";
  const action = shield.blocking ? "blocks" : "records only";
  console.log(`${shield.name}: ${state}, ${action}`);
}
```

<!-- output: shields_list -->
```text
File Shield: on, blocks
```

| Python | TypeScript | What it does |
|---|---|---|
| `bb.shields.list()` | `bb.shields.list()` | every shield, on or off, blocking or recording only |
| `bb.shields.get(id)` | `bb.shields.get(id)` | one shield's card |
| `bb.shields.events(id)` | `bb.shields.events(id)` | a shield's report: what happened and what to do |
| `bb.shields.settings(id)` | `bb.shields.settings(id)` | a shield's settings form, as Settings draws it, and its saved values |
| `bb.shields.set_settings(id, enabled=…, values=…)` | `bb.shields.setSettings(id, { enabled, values })` | switch a shield on or off, or change its settings |

A shield's settings change names only what changes; the rest is kept. Switching a shield on or
protecting more applies at once. Switching it off, picking fewer protections, allowing more or
protecting fewer entries waits for the person, as the same change does in Settings.

## File Shield

| Python | TypeScript | What it does |
|---|---|---|
| `bb.shields.files.list()` | `bb.shields.files.list()` | the files and folders protected from agents |
| `bb.shields.files.add(path)` | `bb.shields.files.add(path)` | protect one more item; this applies at once |
| `bb.shields.files.remove(path)` | `bb.shields.files.remove(path)` | stop protecting an item; this waits for the person |
| `bb.shields.files.refusals()` | `bb.shields.files.refusals()` | the latest times an agent was refused a protected item |
| `bb.shields.files.changes()` | `bb.shields.files.changes()` | changes inside protected items and watched folders, a page at a time |
| `bb.shields.files.sandbox.get()` | `bb.shields.files.sandbox.get()` | the operating system sandbox agents run in, and its layers |
| `bb.shields.files.sandbox.open(app)` | `bb.shields.files.sandbox.open(app)` | open an editor (Cursor or Windsurf) inside the sandbox |

Protecting more is never held: making protection stronger applies straight away. Protecting
less waits for the person, and comes back as a held change (see
[Permissions and approvals](permissions.md#held-changes)).

## Network Shield

| Python | TypeScript | What it does |
|---|---|---|
| `bb.shields.network.overview()` | `bb.shields.network.overview()` | the page's top: the protections in force, the helper's report (each protection active only when wanted and freshly reported), the threat graph's state, the busiest refused names, the shield's alerts, and whether an add-on is registered |
| `bb.shields.network.blocked(limit=100)` | `bb.shields.network.blocked({ limit })` | the latest names the helper refused, newest first |
| `bb.shields.network.address(ip)` | `bb.shields.network.address(ip)` | what this machine knows of an address: the name DNS Shield saw it looked up as, and when; country and network are always `"unknown"` (Blackbox never asks an outside service) |
| `bb.shields.network.posture.exposure()` | `bb.shields.network.posture.exposure()` | what is exposed on this machine: what listens for connections and what starts by itself (each with its program, risk, why and signer), and the tamper look |
| `bb.shields.network.posture.get()` | `bb.shields.network.posture.get()` | how well this machine is set up: the score, each check (status, why, the fix, the System Settings link), the fixes wanted and applied |
| `bb.shields.network.posture.fix(fix, apply=True)` | `bb.shields.network.posture.fix(fix, { apply })` | ask for a one-click fix (at once) or its undo (undoing a wanted fix waits for the person) |
| `bb.shields.network.posture.refresh()` | `bb.shields.network.posture.refresh()` | ask for a fresh posture look (at once) |
| `bb.shields.network.posture.set_tamper_guard(on=…)` | `bb.shields.network.posture.setTamperGuard({ on })` | switch the tamper guard on (at once) or off (that waits for the person) |
| `bb.shields.network.system()` | `bb.shields.network.system()` | the machine now: CPU (per core, load, cores), memory (in detail, swap), disks (sizes, read and write rates), network interfaces, processes, battery, uptime |
| `bb.shields.network.traffic()` | `bb.shields.network.traffic()` | which programs talk to the internet now, and how fast: each program's process, bytes and rates, each connection's protocol, bytes and rates and whether it is dropped or was cut, and how many reach a listed address |
| `bb.shields.network.ssh.get()` | `bb.shields.network.ssh.get()` | SSH access, as Network Shield sees it: the level, the keys (each with its file) and when they were read, the approvals in force (`approved`), the sessions (ports, process, start, key) |
| `bb.shields.network.freeze.get()` | `bb.shields.network.freeze.get()` | whether this machine is frozen, and when it lifts by itself (`auto_release_at`) |
| `bb.shields.network.lists()` | `bb.shields.network.lists()` | the public blocklists Network Shield reads |
| `bb.shields.network.remote.get()` | `bb.shields.network.remote.get()` | remote access: its lock (and `lock_active`: in force now), the automatic block, blocked addresses, failed logins and their timeline, the live sessions (who, how, the processes in them), recent alerts, the remote services, remote-control apps and tunnels |
| `bb.shields.network.ssh.set(level=…, remove_unreadable=[…])` | `bb.shields.network.ssh.set({ level, removeUnreadable })` | set SSH access's level (lowering it waits for the person), and remove stored approvals Blackbox can no longer read |
| `bb.shields.network.ssh.approve(fingerprint, users=…, label=…)` | `bb.shields.network.ssh.approve(fingerprint, { users, label })` | let a key log in over SSH, under a label; this waits for the person |
| `bb.shields.network.ssh.unapprove(fingerprint)` | `bb.shields.network.ssh.unapprove(fingerprint)` | take back the person's own approval of a key |
| `bb.shields.network.ssh.remove(user, fingerprint)` | `bb.shields.network.ssh.remove(user, fingerprint)` | remove a key from one user's authorized-keys file |
| `bb.shields.network.freeze.start(reason=…, auto_release_seconds=0)` | `bb.shields.network.freeze.start({ reason, autoReleaseSeconds })` | freeze this machine now; this applies at once. With `auto_release_seconds` the freeze lifts by itself after that long (0: it waits for the person) |
| `bb.shields.network.freeze.lift(release_code=None)` | `bb.shields.network.freeze.lift({ releaseCode })` | lift the freeze: with the organisation's `release_code` it lifts at once, without one it waits for the person |
| `bb.shields.network.accept_list_size(list_id)` | `bb.shields.network.acceptListSize(list)` | accept a public list's new, smaller size; this waits for the person |
| `bb.shields.network.remote.end_session(session_id)` | `bb.shields.network.remote.endSession(sessionId)` | end a live remote session (at once); refused on Linux, where you block its address instead |
| `bb.shields.network.remote.block(ip, minutes=60)` | `bb.shields.network.remote.block(ip, { minutes })` | refuse an address inbound for some minutes (at once) |
| `bb.shields.network.remote.set(lock=…, failures=…, window_minutes=…, block_minutes=…)` | `bb.shields.network.remote.set({ lock, failures, windowMinutes, blockMinutes })` | lock or unlock remote access, switch the automatic block, or set its rules (a looser rule waits for the person) |
| `bb.shields.network.remote.unblock(ip)` | `bb.shields.network.remote.unblock(ip)` | unblock an address the automatic block blocked; this waits for the person |

Every Network Shield call is the owner's: an agent is refused each one, because the users, keys,
addresses and programs are the person's. Freezing makes protection stronger, so it applies at once.
A client always freezes at the trusted level: only approved SSH keys and the organisation's
addresses stay reachable, and the person can lift it. A full freeze, which only the organisation
can lift, is never started through the SDK. Everything that turns protection down (lifting a
freeze, approving a key, unlocking, unblocking) comes back as a held change (see
[Permissions and approvals](permissions.md#held-changes)).

Every argument and field is in the [reference](reference/shields.md).
