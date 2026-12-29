/**
 * The shields' namespaces of a client: `bb.shields` (what every shield has: the list, one shield, its events, its
 * settings and its add-ons' additions), and each shield of its own under it, named after it: `bb.shields.network`
 * (Network Shield, with its parts `ssh`, `freeze`, `remote` and `posture`) and `bb.shields.files` (File Shield, with
 * its part `sandbox`). A future shield is `bb.shields.<its name>`. Every call is the owner's. What turns protection
 * down waits for the person (`Change.wait`); the rest apply at once. The Python client's `_namespaces/network/` and
 * `_namespaces/files.py`.
 *
 *   const apps = (await bb.shields.network.traffic()).apps;              // which programs talk to the internet now
 *   const keys = (await bb.shields.network.ssh.get()).keys;              // the keys that can log in
 *   let change = await bb.shields.network.remote.unblock("203.0.113.9");
 *   if (!change.applied) change = await change.wait({ timeoutMs: 120_000 });   // unblocking waits for the person
 */

import { aSwitch, listsByKey } from "./arguments.ts";
import type * as m from "./generated/models.ts";
import { Namespace, op, type Change, type Page, type Requester } from "./namespaces.ts";

/** SSH access, a part of Network Shield: its level and the keys that may log in. Approving a key and lowering the
 * level wait for the person. */
export class NetworkSsh extends Namespace {
  get(): Promise<m.SshAccessStatus> { return this.fetchOne(op("shields.network.ssh")); }
  /** Set SSH access's level (lowering it waits for the person) and/or remove stored approvals not in force. */
  set(options: { level?: string; removeUnreadable?: string[] }): Promise<Change<m.SshAccessStatus>> {
    return this.change(op("shields.network.ssh_settings"), { remove_unreadable: options.removeUnreadable ?? [],
                                                             ...(options.level !== undefined ? { level: options.level } : {}) });
  }
  /** Let the key with this SHA256 fingerprint log in as `users`, under `label` ("" names it by the key's comment);
   * that waits for the person. */
  approve(fingerprint: string, options: { users?: string[]; label?: string } = {}): Promise<Change<m.SshAccessStatus>> {
    return this.change(op("shields.network.approve_key"), { fingerprint, users: options.users ?? [],
                                                            ...(options.label ? { label: options.label } : {}) });
  }
  unapprove(fingerprint: string): Promise<Change<m.SshAccessStatus>> {
    return this.change(op("shields.network.unapprove_key"), { fingerprint });
  }
  /** Remove a key from `user`'s authorized-keys file (the system protection helper does it). */
  remove(user: string, fingerprint: string): Promise<Change<m.SshKeyRemovalRequested>> {
    return this.change(op("shields.network.remove_key"), { user, fingerprint });
  }
}

/** The freeze, a part of Network Shield. `start` freezes at the trusted level only, which the person can lift
 * themselves (a full freeze, which only the organisation can lift, is never a client's). Lifting waits for the person. */
export class NetworkFreeze extends Namespace {
  get(): Promise<m.FreezeStatus> { return this.fetchOne(op("shields.network.freeze")); }
  /** Freeze this machine now (at once): only approved SSH keys and the organisation's addresses stay reachable.
   * `reason` is shown with the freeze; `autoReleaseSeconds` lifts it by itself after that long (0 never).
   * `applied` means the freeze was asked: the answer's `agents_paused` and `network` say what it does now (a Mac can
   * not close its network yet: `not_supported`). */
  start(options: { reason?: string; autoReleaseSeconds?: number } = {}): Promise<Change<m.FreezeStatus>> {
    return this.change(op("shields.network.freeze_machine"), { reason: options.reason ?? "",
                                                               auto_release_seconds: options.autoReleaseSeconds ?? 0 });
  }
  /** Lift the freeze: with the organisation's release code, or the person's own yes (that waits for them). While the
   * system protection helper holds the freeze the answer is still `frozen`: read `get()` until it is not. */
  lift(options: { releaseCode?: string } = {}): Promise<Change<m.FreezeStatus>> {
    return this.change(op("shields.network.unfreeze"),
                       options.releaseCode ? { by: "code", release_code: options.releaseCode } : { by: "local" });
  }
  /** Lift the freeze with the organisation's signed release: its ed25519 signature and the command, expiry and machine
   * it is bound to (that waits for the person). */
  liftSigned(signatureHex: string, options: { commandId?: string; expiresAt?: number; machineId?: string } = {}): Promise<Change<m.FreezeStatus>> {
    return this.change(op("shields.network.unfreeze"), { by: "organisation", signature_hex: signatureHex,
                                                         command_id: options.commandId ?? "", expires_at: options.expiresAt ?? 0,
                                                         machine_id: options.machineId ?? "" });
  }
}

/** Remote access, a part of Network Shield: who is logged in, the lock and the automatic block. Unlocking, switching
 * the automatic block off, a looser rule and unblocking wait for the person. */
export class NetworkRemote extends Namespace {
  get(): Promise<m.RemoteAccess> { return this.fetchOne(op("shields.network.remote")); }
  /** Lock or unlock remote access, switch the automatic block on or off, and/or set its rules (`failures` failed logins
   * within `windowMinutes` block an address for `blockMinutes`); unlocking, off and a looser rule wait for the person. */
  set(options: { lock?: boolean; autoBlock?: boolean; failures?: number; windowMinutes?: number;
                 blockMinutes?: number }): Promise<Change<m.RemoteLock>> {
    const fields: [string, unknown][] = [["lock", options.lock], ["brute_force_enabled", options.autoBlock],
      ["brute_force_failures", options.failures], ["brute_force_window_minutes", options.windowMinutes],
      ["brute_force_block_minutes", options.blockMinutes]];
    return this.change(op("shields.network.remote_settings"), Object.fromEntries(fields.filter(([, value]) => value !== undefined)));
  }
  /** End a live remote session (its `RemoteSession.id`): at once, the system protection helper ends it. Refused on Linux,
   * where it ends none yet: `block` its address instead. */
  endSession(sessionId: string): Promise<Change<m.SessionEndRequested>> {
    return this.change(op("shields.network.end_session"), { session_id: sessionId });
  }
  /** Refuse `ip` inbound for `minutes` (5 to 10080): at once, it only protects more. */
  block(ip: string, options: { minutes?: number } = {}): Promise<Change<m.RemoteLock>> {
    return this.change(op("shields.network.block_address"), { ip, minutes: options.minutes ?? 60 });
  }
  /** Unblock an address the automatic block blocked (that waits for the person). */
  unblock(ip: string): Promise<Change<m.RemoteLock>> { return this.change(op("shields.network.unblock"), { ip }); }
}

/** Posture, a part of Network Shield: how well this machine is set up, what it exposes, and the tamper guard. */
export class NetworkPosture extends Namespace {
  /** How well this machine is set up: the score, each check and the fixes wanted and applied. */
  get(): Promise<m.PostureView> { return this.fetchOne(op("shields.network.posture")); }
  /** Ask for a one-click fix (at once) or its undo (`apply: false`; undoing a wanted fix waits for the person). */
  fix(fix: string, options: { apply?: boolean } = {}): Promise<Change<m.PostureFixes>> {
    return this.change(op("shields.network.posture_fix"), { fix, apply: options.apply ?? true });
  }
  /** Ask the system protection helper for a fresh posture look (at once). */
  refresh(): Promise<Change<m.PostureRefreshRequested>> { return this.change(op("shields.network.posture_refresh"), {}); }
  /** What is exposed on this machine: what listens for connections, what starts by itself, the tamper look. */
  exposure(): Promise<m.ExposureView> { return this.fetchOne(op("shields.network.exposure")); }
  /** Switch the tamper guard on (at once) or off (while it is on, that waits for the person). */
  setTamperGuard(options: { on: boolean }): Promise<Change<m.TamperGuardState>> {
    return this.change(op("shields.network.tamper_guard"), { on: aSwitch("on", options.on) });
  }
}

/** Network Shield: the machine, its internet traffic and the public lists; SSH access, the freeze, remote access and
 * posture are its parts. */
export class NetworkShield extends Namespace {
  readonly ssh: NetworkSsh;
  readonly freeze: NetworkFreeze;
  readonly remote: NetworkRemote;
  readonly posture: NetworkPosture;
  constructor(c: Requester) {
    super(c);
    this.ssh = new NetworkSsh(c);
    this.freeze = new NetworkFreeze(c);
    this.remote = new NetworkRemote(c);
    this.posture = new NetworkPosture(c);
  }
  /** The page's top: the protections in force, the helper's report, the threat graph, the busiest refused names and
   * the shield's alerts. */
  overview(): Promise<m.NetworkOverview> { return this.fetchOne(op("shields.network.overview")); }
  system(): Promise<m.SystemStatus> { return this.fetchOne(op("shields.network.system")); }
  traffic(): Promise<m.NetworkTraffic> { return this.fetchOne(op("shields.network.traffic")); }
  /** What this machine knows of `ip`: the name DNS Shield saw it looked up as, and when; country and network are
   * "unknown" (Blackbox never asks an outside service). */
  address(ip: string): Promise<m.AddressInfo> { return this.fetchOne(op("shields.network.address"), { ip }); }
  /** The latest names the helper refused, newest first (at most `limit`, 300 at most). */
  blocked(options: { limit?: number } = {}): Promise<Page<m.BlockedName>> {
    return this.fetchPage(op("shields.network.blocks"), { limit: options.limit ?? 100 });
  }
  lists(): Promise<Page<m.PublicList>> { return this.fetchPage(op("shields.network.lists")); }
  /** Accept a public list's new size (that waits for the person); the change's value is every list. */
  acceptListSize(listId: string): Promise<Change<Page<m.PublicList>>> {
    return this.change(op("shields.network.accept_list_size"), { list: listId }, true);
  }
}

/** The OS sandbox agents run in, a part of File Shield: its state, and relaunching an editor app inside it. */
export class FileSandbox extends Namespace {
  get(): Promise<m.SandboxStatus> { return this.fetchOne(op("shields.files.sandbox")); }
  /** Relaunch GUI editor `app` (`cursor` | `windsurf`) inside the sandbox. */
  open(app: string): Promise<Change<m.SandboxOpened>> { return this.change(op("shields.files.open"), { app }); }
}

/** File Shield: the files and folders protected from agents, its refusals and its real-time changes; the sandbox is
 * its part. Protecting is at once; stopping protection waits for the person (`Change.wait`). */
export class FileShield extends Namespace {
  readonly sandbox: FileSandbox;
  constructor(c: Requester) { super(c); this.sandbox = new FileSandbox(c); }
  list(): Promise<Page<m.ProtectedItem>> { return this.fetchPage(op("shields.files.protected")); }
  /** Protect one more file or folder (from `~/` or `/`); the change's value is the protected list. */
  add(path: string): Promise<Change<Page<m.ProtectedItem>>> { return this.change(op("shields.files.protect"), { path }, true); }
  /** Stop protecting a file or folder: it turns protection down, so it waits for the person. */
  remove(path: string): Promise<Change<Page<m.ProtectedItem>>> { return this.change(op("shields.files.unprotect"), { path }, true); }
  refusals(options: { limit?: number } = {}): Promise<Page<m.FileRefusal>> {
    return this.fetchPage(op("shields.files.refusals"), { limit: options.limit ?? 50 });
  }
  /** The real-time changes after `cursor`; read on from the page's `next_cursor` (also when it is empty). */
  changes(options: { cursor?: string } = {}): Promise<Page<m.FileChange>> {
    return this.fetchPage(op("shields.files.changes"), { cursor: options.cursor });
  }
}

/** Every shield: what each has in common (the list, one shield, its events, its settings and its add-ons'
 * additions, each by the shield's id); each shield of its own is a part named after it (`network`, `files`). */
export class Shields extends Namespace {
  readonly network: NetworkShield;
  readonly files: FileShield;
  constructor(c: Requester) { super(c); this.network = new NetworkShield(c); this.files = new FileShield(c); }
  list(): Promise<Page<m.ShieldStatus>> { return this.fetchPage(op("shields.list")); }
  get(id: string): Promise<m.ShieldStatus> { return this.fetchOne(op("shields.get", id)); }
  /** The shield's local events report, newest first (never the person's request in a list). */
  events(id: string): Promise<Page<m.ShieldEvent>> { return this.fetchPage(op("shields.events", id)); }
  /** One event whole (the person's request and its story, which never quotes it) by its `event_id`, while the person's
   * conversation-text switch allows this program (else `ScopeRefused`). */
  event(id: string, eventId: string): Promise<m.ShieldEvent> { return this.fetchOne(op("shields.event", id), { event: eventId }); }
  /** The shield's settings form (its fields, the engage switch first) and its saved values. */
  settings(id: string): Promise<m.ShieldSettingsForm> { return this.fetchOne(op("shields.settings", id)); }
  /** Switch the shield on or off and/or replace some fields' values (by key), or remove stored entries not in force
   * (by key, their text). What is not named is kept; turning protection down waits for the person. */
  setSettings(id: string, options: { enabled?: boolean; values?: Record<string, string[]>; removeUnreadable?: Record<string, string[]> }): Promise<Change<m.ShieldSettingsForm>> {
    return this.change(op("shields.update_settings", id), { values: listsByKey("values", options.values),
                                                            remove_unreadable: listsByKey("removeUnreadable", options.removeUnreadable),
                                                            ...(options.enabled !== undefined ? { enabled: options.enabled } : {}) });
  }
  /** What installed add-ons serve on this shield: each addition's method, query names and data's JSON Schema. */
  additions(id: string): Promise<Page<m.ShieldAdditionInfo>> { return this.fetchPage(op("shields.additions", id)); }
  /** Read addition `name` (it only reads); `params` are its own query names (the listing's). Its `data` is the add-on's
   * record as JSON: decode it with your own type or the listing's schema. */
  addition(id: string, name: string, params: Record<string, string> = {}): Promise<m.ShieldAddition> {
    return this.fetchOne(op("shields.addition", id), { ...params, name });
  }
  /** Send `body` (the add-on's own) to addition `name`; one that may turn protection down waits for the person. */
  changeAddition(id: string, name: string, body: Record<string, unknown>): Promise<Change<m.ShieldAddition>> {
    return this.change(op("shields.change_addition", id), { name, body });
  }
}
