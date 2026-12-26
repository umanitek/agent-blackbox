# The helper ↔ plugin contract

`blackbox-netd` (this crate) applies what the plugin's Network Shield decides. It decides nothing.
This file is the ONE place the JSON shapes and the authentication are written down; the plugin
side lives in `plugins/blackbox/shields/network/`. Additive changes only: a field the other side
does not know is ignored.

## Authentication (security wave 2, finding 1)

`blackbox-netd install` creates a per-install key: 32 random bytes in
`/Library/Application Support/Blackbox/netd/plan.key` (root, 0600) and a copy for the person
who installed it at `~/Library/Application Support/Blackbox/helper/plan.key` (owner: that
person, 0600, written as them). ONE place per person, not per `BLACKBOX_HOME`: the installer's
Blackbox and any companion app both read it, so either can drive a helper the other
installed. Another account on the Mac has no key and cannot drive it (by design).
A later install (an upgrade) keeps the key, so pairing survives it. An upgrade that fails puts
the previous helper back and starts it again; a successful install writes the public receipt
`/Library/Application Support/Blackbox/netd-installed` (`sha256 <hex>`, 0644), which the
installer compares with the helper it carries to upgrade only one that differs.

* **Plans.** Every plan request carries a fresh `nonce` (32 hex characters) as a query parameter.
  The plugin answers with the header
  `X-Blackbox-Signature: hex(HMAC-SHA256(key, nonce + "\n" + <the exact response body bytes>))`.
  The helper refuses a plan that is unsigned, signed with another key, or signed for another nonce,
  keeps its last verified plan, and reports the refusal in `last_error`.
* **Reports.** The helper POSTs a report only to a server that proved the key within the last
  120 s, with `X-Blackbox-Helper-Signature: hex(HMAC-SHA256(key, "blackbox-helper-report-v2\n" +
  ts + "\n" + nonce + "\n" + <the exact request body bytes>))`, `X-Blackbox-Helper-Timestamp` (ts)
  and `X-Blackbox-Helper-Nonce` (nonce). The plugin refuses (401) an unsigned, wrongly signed,
  stale or replayed report.
* **v1 routes (engine-sdk §14).** Each call goes first to its v1 route (`src/link.rs`
  `V1_ROUTES`: `GET /api/v1/helper/plans/{network|files|system}`, `POST
  /api/v1/helper/reports/{network|files|system|incident}`), which the engine delegates to the old
  shield route below. A v1 plan GET is signed as well: `X-Blackbox-Helper-Signature =
  hex(HMAC-SHA256(key, "blackbox-helper-plan-request-v1\n" + "GET" + "\n" + <v1 path, no query> +
  "\n" + ts + "\n" + nonce))` with the timestamp and nonce headers, the nonce the SAME one as the
  query's `nonce=` (one shared vector: key 32×0x07, path `/api/v1/helper/plans/network`, ts
  1700000000, nonce `00112233445566778899aabbccddeeff` → `9a739fd2…4d34fa7`). A v1 report carries no
  `X-Blackbox-Token`: the signature proves the helper. ONLY a 404 from a v1 route, or an older
  engine's 403 (an engine from before v1, whose session gate refuses a path it does not know), sends the
  call to the old route — as before v1: an unsigned plan request, a report
  with the token `/api/session` answers — and the link asks the old routes for 10 minutes before it
  tries v1 again (`V1_RETRY_AFTER`). A 401 or 5xx from v1 never falls back (`link/routes.rs` `means_no_v1`).
* **Plugin side:** `plugins/blackbox/shields/helper_link.py` reads the key, signs the
  `enforcement` and `system-plan` answers (exact bytes, sent through `shields.RawAnswer`) and
  checks reports; the card says "not paired" when the helper is installed but this person has
  no key. Both sides check one shared vector (key 32×0x07, nonce `abc`, body
  `{"version":"v1"}` → `556ad530…85eafa`).
* **No usable key.** A helper with no key file (`"unkeyed"`, an install from before keys) or a
  damaged one (`"broken"`) refuses every plan and sends no report (fail closed); the plugin
  refuses unsigned reports and its card says the helper is not paired, with the fix. Until
  2026-11-28 a missing key was "legacy" and accepted unsigned plans (external review).
* Losing the plugin never undoes anything: the last verified plan stays applied.

## Plan — `GET /api/shields/network-shield/api/enforcement?have=<version>&nonce=<hex>`

```json
{"version": "<sha>", "unchanged": false,
 "dns": {"enabled": true, "verified": ["evil.example"], "lists": [], "block": []},
 "firewall": {"enabled": true, "ips": ["203.0.113.9"], "endpoints": ["198.51.100.7:443", "[2001:db8::7]:8080"]},
 "cut": {"enabled": false, "ips": []},
 "ssh": {"lockdown": false, "allow": []},
 "remote": {"lock": false, "block": [], "end": [{"session_id": "...", "pid": 1, "started": 0, "how": "ssh"}]},
 "watch": true, "allow": ["example.org"], "keep_verified": false,
 "ssh_access": {"level": "flag", "approved": [], "revoked": [], "refused": null, "remove": []},
 "freeze": {"request": null, "unfreeze": null, "auto": {"level": "trusted", "release_public_key": "", "organisation": "", "keep_reachable": []}}}
```

`{"version": "<sha>", "unchanged": true}` when `have` matches. The helper validates every
address before pf sees it (`plan.rs`).

`firewall.endpoints` — the verified graph's exact address-and-port pairs: refused outbound on that
port only, never the whole address (absent from an older plugin: none). Linux holds them in one
nftables pair set per family; macOS pf can not yet, and the report says so (`endpoints` below).
Kept through an incomplete plan like the addresses.

`keep_verified: true` — the verified graph's lists in this plan are not the whole truth (its store
is down, not read yet, or only partly read). The helper keeps the verified domains and firewall
addresses it last applied and adds these (`plan.rs` `Kept`), and does not save the plan as its
last one. A list is cleared only by switching its protection off, or by a complete plan
(`keep_verified: false`). Absent (an older plugin) means false.

A plan is never held back by the graph: it is answered from the last reading of the graph, which is
renewed in the background, so a lock, a blocked address or SSH lockdown goes out at the next poll
while the graph is still being downloaded.

## System plan — `GET /api/shields/network-shield/api/system-plan?nonce=<hex>`

`{"watch": bool, "posture_fixes": ["firewall-on", …], "tamper_guard": bool, "posture_refresh": n,
"event_kinds": ["listener-new", …]}` — all off when absent. `event_kinds` names every event kind the
report's reader takes (it refuses a whole report holding another): a kind added after the first ones
is sent only when named (LES-226). Linux's `journal-dropped` (`observe/journal_drops.rs`) is one:
`{"kind": "journal-dropped", "ts": n, "dropped": n, "uid": n}`, journald's own message that it dropped
messages from a person's system unit (`user@UID.service`, `user-UID.slice`, a login session), so a
refused agent action's journal mark may be lost. `look-timed-out` (`observe/home_looks.rs`): `{"kind": "look-timed-out", "ts": n, "uid": n|null}`,
a home the root watch could not look at by its deadline (a FUSE or network folder), said once per episode. It runs whatever `watch` says: with the watch off its events go in a
`{"watching": false, "at": n, "events": [...]}` report.

## File Shield's watch plan — `GET /api/shields/file-shield/api/watch-plan?nonce=<hex>`

Signed like every plan. `{"watch": bool, "paths": ["/abs/path", …]}` — every item the person
protected and every watched folder, absolute. The helper watches those that exist (at most 256)
with the operating system's file events (FSEvents on macOS, `platform/macos/file_shield.rs`) and
starts again when the set changes; `"watch": false` (or an old plugin's empty answer) stops it; an
unreachable plugin keeps the last plan.

Linux adds `"agents": [{"digest": "<12 hex>", "local_ports": bool, "allow": [port, …], "docker_tcp": bool}, …]`
(only when an agent is sandboxed there): each sandboxed agent's network rules, keyed by its
policy's digest — the start of its cgroup scope's name (`blackbox-agent-<digest>-<id>.scope`).
The helper's agent guard (`platform/linux/agent_guard.rs`) keeps one nftables table,
`inet blackbox_agents`, with a chain per running scope: ssh to this computer refused always, Docker's
TCP ports while `docker_tcp`, every local TCP port but `allow` and DNS while `local_ports`; then it
writes `/run/blackbox-netd/agents/<scope>.ready`, which the launcher waits for (at most 2 s: `sandbox/scope.rs` `READY_WAIT`, raised from 500 ms for BB-LINUX-011).
A running agent keeps the rules it started with until its scope ends, whatever a later plan says: they are
saved in `/var/lib/blackbox/netd/agent-rules.json` (root's, 0600, tied to the scope and the boot), so a
restarted helper has them before any plan (`platform/linux/agent_guard/kept.rs`). A scope with no rules kept
and none in the plan gets no internet, no local DNS and no proxy port.

Report — `POST /api/shields/file-shield/api/file-report`, signed like every report, within about a
second of a change (changes are gathered for 300 ms): `{"at": <unix s>, "events": [{"path": "/abs",
"kind": "created|removed|renamed|modified|changed|denied", "ts": <unix s>, "program": "<name>"}, …]}`,
at most 200 events. `denied` is the kernel sandbox refusing a program (File Shield Layer 2): the
helper reads the sandbox's deny messages for the same paths from the system log
(`observe/sandbox_denials.rs`), and only a denial carries `program` (≤ 64 characters, the name the
log gives). The plugin keeps only changes inside its current items and folders (a denial only inside
a protected item). FSEvents cannot say which program made a change, and the helper never reads a file.

A refusal (`denied`, `sandbox_refusal`) carries the time it was READ and waits in a root-only file
(`src/spool.rs`, `sandbox-refusals.jsonl` in the helper's folder, at most 2,000 events and 1 MiB) until the
plugin answers 2xx, so it arrives, oldest first, after the dashboard or the helper was away
(`platform/macos/refusals_kept.rs`). A file change does not wait: it is news only now. Two event kinds, sent
only when the plan's `event_kinds` names them, say what could not be kept:
`{"kind": "sandbox_refusals_dropped", "ts", "refused": "<label>", "count": n}` — the file was full; the label
that filled it most lost its oldest — and
`{"kind": "sandbox_refusals_gap", "since", "ts", "agents": "running|none|unknown"}` — no refusal was read from
`since` to `ts`, because the helper was stopped or the system log's reader ended, and whether a sandboxed agent
ran then (`platform/macos/refusal_reading.rs`).

## SSH access and the freeze — plan `ssh_access` / `freeze`, report `ssh_access`

The plugin's `shields/network/ssh_access/plan_part.py` documents both plan parts; its
`report_part.py` the report part (validated strictly: one bad item refuses the report). The helper
side is `src/ssh_access/` (pure: plan types, keys and fingerprints, what sshd is given, the freeze
record and its release check, the judgements) and `src/daemon/access.rs` (the cycle).

- **Level.** `flag` changes nothing. `strict` / `maximum` give sshd a drop-in
  (`/etc/ssh/sshd_config.d/00-blackbox.conf`): `AuthorizedKeysFile /etc/blackbox/ssh/authorized/%u`
  (root-owned files of the approved keys only, and `cert-authority,principals=` lines for an
  authority that names accounts), `TrustedUserCAKeys` (only the person's own authority naming no
  account), `RevokedKeys` (a KRL), passwords, keyboard-interactive, GSSAPI, host-based and the
  keys/principals commands off.
  `sshd -t` must pass before anything is reloaded; on a failure EVERY file is put back. sshd is
  reloaded, never restarted. `refused` set, or no approved entry alive: nothing is applied when
  switching it ON (the lockout guard, on both sides); once sshd is held (written, or frozen) an
  expired or revoked entry still comes out, and with none left sshd stays closed to every key
  (`control.error` says so) rather than keeping keys no longer approved. A held sshd (not frozen)
  still refuses a new plan that simply names nobody a person could use: sshd keeps what it holds
  minus the plan's revocations, `ssh_control_refused` carries the same sentence as when switching
  on, and control reads not in effect (BB-024). To cut the last key off, revoke it.
- **Event kinds.** The plan's `ssh_access.event_kinds` names the kinds the plugin's report reads;
  the helper reports no other (LES-226: one unknown kind refuses the whole part). A plugin that
  names none is sent only the first eight (`FIRST_EVENT_KINDS` in `src/daemon/access.rs`). An event
  held back is logged (`a <kind> event was not reported`) and counted per kind; nothing else changes.
- **Short logins.** On Linux every login sshd logs as accepted is judged too (the journal, root's
  sshd only), so one that is over between two looks is still told, once, with when it came in
  (BB-230). It is told only: never ended, never a freeze trigger. How far the log was read is saved
  with each delivered report, so a restart loses none and repeats none. When the log can not be read
  (the journal not kept, sshd's `LogLevel` below INFO, an open session it does not show) the helper
  says so: `ssh_log_unreadable`, once per reason, after a second look.
- **Sessions.** Live unapproved sessions are flagged once; at `strict`, `maximum` and while frozen
  they are ENDED (a freeze also ends every session it can not prove approved). The plugin refuses
  to raise the level while the asking person's OWN SSH session is unapproved, naming its key.
  Nothing is judged or rewritten until the helper has read its first plan after a start (only the
  freeze is kept).
- **Organisation.** Root pins the organisation a machine belongs to:
  `blackbox-netd organisation pin <ed25519 public key hex> <machine id>` (`unpin`, `show`), kept in
  the helper's home (`organisation.json`), never taken from the plan. Pinned, the plan's
  `organisation` part `{"statement": <json text>, "signature_hex"}` is verified (ed25519 by the
  pinned key over `b"blackbox-organisation-v1:" + text`, naming this machine, never older than the
  one held, which root keeps); the plan enforced is the person's under it: the higher level, both
  revoked lists, the organisation's entries only from the statement, the person's own only when it
  allows them, the automatic freeze's level and reachable addresses from it and its release key
  the pinned one. A freeze `by: organisation` needs the pinned key's order over
  `b"blackbox-freeze-v1:" + machine:command:level:code hash or -:auto release seconds:expiry`
  (acted on once per command) and holds the pinned key; it raises a held `trusted` freeze to
  `full`. An authority's certificates must name `<account>@<machine id>`.
- **Freeze.** Held only in the helper's root state. A request is acted on once per `freeze_id`;
  a `full` freeze lifts only for the release key's v2 release, an ed25519 signature over
  `b"blackbox-release-v2:" + machine:freeze id:command:expiry` (the pinned machine id where one is
  pinned; unexpired), or the code whose hash it holds
  (`sha256(b"blackbox-release:" + code with only ASCII letters and digits, upper-cased)`); a
  `trusted` freeze for any release; `auto_release_at` lifts either. Linux loads its own nftables
  table `inet blackbox_freeze` (loopback, established, the reachable list both ways, inbound SSH
  and sshd's answers — a session opened before the freeze is not tracked by the kernel —,
  neighbour discovery and DHCP; everything else dropped in, refused out) and checks it every
  cycle: put back and `freeze_tampered` when changed. At `maximum` the helper freezes on its own
  for an unapproved live session, a NEW unapproved key line, sshd's files changed by someone else,
  or sshd on another port — never for failed logins.
- **Report.** `control` and `freeze` are measured, never read back from saved state: `control`
  is in effect only when `sshd -T` shows it AND every running sshd listener read it (started after
  the write, or logged its reload after it in the journal or the auth log); otherwise it is given
  again ONCE, then reported not in effect with why (never a reload every cycle). The freeze table is listed. `answered` lists the request ids acted on (a release, a key removal).
- **Stops.** A service stop or an upgrade leaves the freeze and sshd's files in place; an
  uninstall takes both out. macOS and other systems answer `supported: false` with why (LES-160).

## Incident collection and `blackbox-inspect` — plan `incident`, `POST …/incident-collection`

The engine's incident report (`shields/network/incident`) asks the helper for the parts only root
can read: the plan carries `"incident": {"request": {"request_id": "<16 hex>", "hours": 1..720}}`
(present only while a request is fresh; laid over the cached plan, its version covering both). The
helper answers each request id once, on its own thread (`src/daemon/incident.rs`): it runs the
`report <hours>` inspection (below) as root and posts each section, a long one in several parts:
`{"request_id", "hours", "taken_at", "section", "complete", "reason", "truncated", "part", "parts",
"items"}` (each body under 180 KiB; sections `machine`, `processes`, `connections`, `listening`,
`logins`, `ssh`, `persistence`, `recent_files`, `findings`). A system without collectors posts
`{"request_id", "hours", "taken_at", "supported": false, "error"}`. Signed like every report; the
plugin checks every item against its section's field table (`incident/validate.py`) and refuses
the whole post on one bad item.

`blackbox-inspect` — the read-only collector investigators reach over SSH (Linux; elsewhere it
answers `not supported`). Grammar (one space between words, printable ASCII only, ≤ 1100 bytes):
`report [<hours>]`, `processes`, `process <pid>`, `connections`, `listening`, `logins`, `ssh`,
`persistence`, `file-hash <path>` (absolute, canonical, `[A-Za-z0-9/._+@%,:=~-]` only, no link
followed anywhere on the way), `recent-files <hours>`, `findings <hours>`, `journal <unit> <lines>`
(hours 1–720, lines 1–200). Answer on stdout, exit 0: `{"schema": "blackbox-inspect/1", "ok": true,
"inspection", "args", "taken_at", "truncated", "sections": {<name>: {"complete", "reason",
"truncated", "items"}}}` (≤ 2 MiB); refused, exit 2: `{"schema", "ok": false, "error"}`. Never a
file's contents or a command line (its length only); journal messages redacted.

sshd control: an organisation authority whose users include `blackbox-inspect` adds, LAST in the
drop-in, `Match User blackbox-inspect` with `AuthorizedKeysFile /etc/blackbox/ssh/authorized/%u` (holding only
that authority's `cert-authority,principals="blackbox-inspect[@<machine id>]"` line), `TrustedUserCAKeys none`,
`AuthorizedPrincipalsFile none`, `ForceCommand
/usr/local/libexec/blackbox/blackbox-inspect`, `PermitTTY no`, `AllowTcpForwarding no`,
`AllowStreamLocalForwarding no`, `X11Forwarding no`, `AllowAgentForwarding no`, `PermitTunnel no`.
Every authority naming accounts is written as such a `cert-authority,principals=` line into each
named account's file (never `TrustedUserCAKeys`: there any trusted authority could sign for any
account another one names); only the person's own authority naming no account goes to `ca.pub`.
An organisation authority naming no account is not valid. While it does, the helper keeps the system account
`blackbox-inspect` (password `*`, home `/`, the collector as its login shell, in `systemd-journal`
when that group exists) and the collector copy (root:blackbox-inspect 0750,
`cap_dac_read_search,cap_sys_ptrace=ep`); both are recorded in `Written` and taken out exactly
(only what Blackbox added) when inspections end, sshd control ends or the helper is uninstalled.
The report's `ssh_access.control.inspections` says whether the rule is in place.

## Reports

`POST /api/shields/network-shield/api/enforcer-report` — running, `dns_active`, `firewall_active`,
`cut_active`, `ssh_lockdown_active`, `version`, `queries`, `firewall_dropped`, `blocks`, `watch`,
`events`, `remote`, plus (wave 2) `auth` ("signed" | "unkeyed" | "broken"), `last_error`,
`pf_enabled`, `resolver_ok`, `dns_error`, `filter_error`, and `resolved` (KI-588:
`[{"ip", "domain", "ts"}]`, at most 500 — which name each address DNS Shield relayed an answer for
was asked as; the plugin keeps it in memory only, never on disk).
`protections` = `{"dns"|"firewall"|"cut"|"ssh_lockdown"|"remote_lock": {"applied": bool,
"error": string|null}}` — the screen shows a protection "on" only when `applied` is true.
`endpoints` = `{"applied": bool, "supported": bool, "error": string|null}` — its own key, so a
plugin that predates it ignores it; `supported: false` on a firewall that can not hold the pairs.
`ssh_access` — see "SSH access and the freeze" above.

`POST /api/shields/network-shield/api/system-report` — `watching`, `at`, `exposure`,
`persistence`, `tamper` (wave 2 adds `pf_enabled`), `posture`, `fixes`, `events`.

## After a restart

The helper saves the exact bytes of each new plan it applies (verified first when paired) in its
root-only folder as `last-plan.json`, and applies that plan again the moment it starts — before
the first poll — so a restart or an upgrade leaves no gap without DNS Shield or the firewall.
A plan that says `keep_verified` is saved beside it (`last-plan-newest.json`) and applied over its graph lists, so the
person's own blocks survive a restart while the graph downloads. The lists are loaded before the resolver answers.
A resolver slow to start keeps the system's DNS pointed at it (no name resolves meanwhile); the system's own DNS comes back
when its port is held, or when it has not answered 30 s after the start.
End requests (`remote.end`) are never carried over a restart. While the plan holds one it is tried after every remote look until the session ends (a refusal is reported once per reason), and the processes the session started are ended with it, each only while it is still that process (same start).

An upgrade is a hand-over (`src/handover.rs`, KI-537): `blackbox-netd install` writes a short-lived
`handover` mark in the root-only folder before it stops the old helper, and the old helper then
leaves DNS and the pf rules in place instead of putting them back; the new helper clears the mark
once it has applied its saved plan. An upgrade that ends with no helper running at all puts DNS and
the firewall back, so the Mac is never left pointing at a resolver that is gone.
