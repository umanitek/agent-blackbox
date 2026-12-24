/**
 * The namespaces of a client: `bb.findings`, `bb.settings`, `bb.permissions` and the rest — the same
 * operations as the Python client's, camel-cased. Each is one v1 operation and resolves to the generated
 * records. A change the engine holds for the person resolves to a held `Change`, never an error;
 * `change.wait()` resends the same change once the person said yes.
 *
 *   const page = await bb.findings.recent({ limit: 20 });   // Page<Finding>
 *   let change = await bb.settings.update({ mode: "audit" });
 *   if (!change.applied) change = await change.wait({ timeoutMs: 120_000 });
 *
 * Not here on purpose: the assistant and per-shield actions.
 */
import { ApprovalDenied, ApprovalExpired, BY_CODE, EngineError } from "./errors.js";
import { ROUTES } from "./generated/models.js";
import { DECODERS, decodeApproval } from "./generated/decode.js";
import { HELD } from "./wire.js";
export const POLL_MS = 500;
/** Each v1 operation's route by its id: the generated `ROUTES` is the one place a method and path are written (S1). */
const BY_OPERATION = new Map(ROUTES.map((route) => [route.operation, route]));
/** The method and path of `operation` (the generated `ROUTES`), its `{id}` filled with `id` as one encoded segment.
 * An operation the table does not have, an id missing, or one given to a route without one, throws. */
export function op(operation, id) {
    const route = BY_OPERATION.get(operation);
    if (!route)
        throw new Error(`no v1 operation ${operation}`);
    if (route.path.includes("{id}") !== (id !== undefined))
        throw new Error(`${operation} ${id === undefined ? "needs" : "takes no"} id`);
    return { method: route.method, path: id === undefined ? route.path : route.path.replace("{id}", encodeURIComponent(String(id))),
        response: route.response };
}
/** Each route with the pattern its filled-in path matches (an id is one segment): for telling which calls need the owner. */
const PATTERNS = ROUTES.map((route) => ({
    route, pattern: new RegExp("^" + route.path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace("\\{id\\}", "[^/]+") + "$"),
}));
/** True when the call `method` `path` is a route only the owner may use (no route it matches lets an agent in). A path
 * no route matches is the engine's to answer, so it is not owner-only here (the Python client's `_owner_only`). */
export function ownerOnly(method, path) {
    const scopes = PATTERNS.filter(({ route, pattern }) => route.method === method && pattern.test(path)).map(({ route }) => route.scopes);
    return scopes.length > 0 && scopes.every((each) => !each.includes("agent"));
}
/** *body* decoded as the record *target* answers with (`decode.ts`): defaults filled, nested records decoded, a newer
 * engine's extra fields kept, a missing required field an `EngineError` (S2: the answer is decoded, never cast). */
function decoded(target, body) {
    const decode = DECODERS[target.response];
    if (!decode)
        throw new EngineError(`no decoder for ${target.response}`);
    return decode(body);
}
/** This page holds a cursor the page itself can not follow; the message says what to do instead (for events:
 * `bb.events.stream()`, or `read({ cursor: page.nextCursor })`). A use of the client, not an engine failure. */
export class PageNotFollowable extends Error {
    name = "PageNotFollowable";
}
/** A page of `items`; `fetch` asks the same list again from a cursor; `instead` says what to do for a page with a
 * cursor and no `fetch`. */
export function makePage(items, nextCursor, total, fetch, instead = "") {
    const self = {
        items, nextCursor, total,
        nextPage: async () => {
            if (nextCursor === null)
                return null;
            if (!fetch)
                throw new PageNotFollowable(instead || "this page was not read from a list the client can ask again");
            return fetch(nextCursor);
        },
        async *iterAll() {
            const seen = new Set();
            for (let current = self; current; current = await current.nextPage()) {
                yield* current.items;
                if (current.nextCursor !== null && seen.has(current.nextCursor)) {
                    throw new EngineError(`the engine gave the cursor ${JSON.stringify(current.nextCursor)} twice`);
                }
                if (current.nextCursor !== null)
                    seen.add(current.nextCursor);
            }
        },
    };
    return self;
}
/** The result of a change: applied with its new `value`, or held with its `approval`. */
export class Change {
    applied;
    value;
    approval;
    ask;
    resend;
    replayed;
    constructor(applied, value, approval, ask, resend, 
    /** True when the engine answered this change's FIRST outcome again (its Idempotency-Key was seen): not applied twice. */
    replayed = false) {
        this.applied = applied;
        this.value = value;
        this.approval = approval;
        this.ask = ask;
        this.resend = resend;
        this.replayed = replayed;
    }
    /** Wait for the person: resend the same change once they said yes; throw `ApprovalDenied` or
     * `ApprovalExpired` when they said no or it ran out; resolve to this held change when time is up. */
    async wait(options = {}) {
        if (this.applied || !this.approval || !this.ask || !this.resend)
            return this;
        const deadline = Date.now() + (options.timeoutMs ?? 120_000);
        for (;;) {
            const { state } = await this.ask(this.approval.id);
            if (state === "approved")
                return this.resend();
            if (state === "denied")
                throw new ApprovalDenied(`the person refused: ${this.approval.summary ?? ""}`);
            if (state === "expired")
                throw new ApprovalExpired(`nobody answered in time: ${this.approval.summary ?? ""}`);
            if (Date.now() >= deadline)
                return this;
            await new Promise((done) => setTimeout(done, options.pollMs ?? POLL_MS));
        }
    }
}
function query(values) {
    return Object.fromEntries(Object.entries(values).filter(([, value]) => value !== null && value !== undefined)
        .map(([key, value]) => [key, String(value)]));
}
function page(answer, target, fetch) {
    const body = (answer.body ?? {});
    const items = (Array.isArray(body.items) ? body.items : []).map((item) => decoded(target, item));
    return makePage(items, body.next_cursor ?? null, typeof body.total === "number" && Number.isInteger(body.total) ? body.total : null, fetch);
}
class Namespace {
    c;
    constructor(c) {
        this.c = c;
    }
    /** One read. WHY the longer timeout: a read that waits (a long-poll: `wait` seconds in its query) is answered only once
     * something changes or the wait is up, so its own timeout is that wait plus the client's (as the event stream's read
     * is), for every such read at once. */
    read(target, values) {
        const wait = Number(values.wait ?? 0);
        const own = this.c.options?.timeoutMs;
        const timeoutMs = wait > 0 && own !== undefined ? wait * 1000 + own : undefined;
        return this.c.request(target.method, target.path, { query: query(values), ...(timeoutMs ? { timeoutMs } : {}) });
    }
    async fetchOne(target, values = {}) {
        return decoded(target, (await this.read(target, values)).body);
    }
    async fetchPage(target, values = {}) {
        return page(await this.read(target, values), target, (cursor) => this.fetchPage(target, { ...values, cursor }));
    }
    async post(target, body) {
        return decoded(target, (await this.c.request(target.method, target.path, { body })).body);
    }
    async change(target, body, many = false) {
        const answer = await this.c.request(target.method, target.path, { body });
        if (answer.status === HELD) {
            const approval = decodeApproval(answer.body?.approval);
            return new Change(false, null, approval, (id) => this.fetchOne(op("approvals.get", id)), () => this.change(target, body, many));
        }
        return new Change(true, (many ? page(answer, target) : decoded(target, answer.body)), null, undefined, undefined, answer.replayed === true);
    }
}
export class Findings extends Namespace {
    recent(options = {}) {
        return this.fetchPage(op("findings.recent"), { limit: options.limit ?? 20, cursor: options.cursor });
    }
    get(id) { return this.fetchOne(op("findings.get", id)); }
    /** One finding occurrence; with `conversation`, the conversation around it while the person's switch allows this
     * program (else `ScopeRefused`). Owner only; every read is audited first. */
    occurrence(occurrence, options = {}) {
        return this.fetchOne(op("findings.occurrence", occurrence), { include: options.conversation ? "conversation" : undefined });
    }
    /** This machine's agent sessions for the Local graph tab, newest first, each with its events and threats; no
     * conversation text (read it by a threat's `occurrence` with `occurrence`). Owner only. */
    localGraph(options = {}) {
        return this.fetchOne(op("findings.local_graph"), { sessions: options.sessions ?? 60 });
    }
    /** A watch rule pre-filled from one stored finding (the host or package it names; `suggested` false when none). Owner only. */
    watchSuggestion(occurrence) {
        return this.fetchOne(op("findings.watch", occurrence));
    }
}
export class AgentPermissions extends Namespace {
    list(agent) { return this.fetchPage(op("permissions.list"), { agent }); }
    requests() { return this.fetchPage(op("permissions.requests")); }
    /** Ask the person for a permission this agent does not have. */
    request(capability, options = {}) {
        return this.post(op("permissions.request"), { capability, what: options.what ?? "", reason: options.reason ?? "" });
    }
}
export class Permissions extends AgentPermissions {
    /** Tightening applies at once; loosening resolves to a held change. */
    set(capability, mode, options = {}) {
        return this.change(op("permissions.set"), { capability, mode, agents: options.agents ?? [], project: options.project ?? null,
            ...(options.ports?.length ? { ports: options.ports } : {}) }, true);
    }
    /** Answer with one of the ask's `answers` (`always` still answers, as an older client's); `project` keeps an
     * `agent` or `all` allow to the ask's `project_choice`. Every allow waits for the person; deny applies at once. */
    answer(askId, answer, project = false) {
        return this.change(op("permissions.answer", askId), { answer, project });
    }
    /** The permissions Blackbox stopped asking an agent about after several denials (one line each). */
    heldBack() { return this.fetchPage(op("permissions.held_back")); }
    /** The permissions card: each permission explained where it is set, the exceptions, the agents waiting for a
     * restart and the lists no setting relaxes — for every agent, or one agent and/or one project. */
    catalogue(options = {}) {
        return this.fetchOne(op("permissions.catalogue"), { agent: options.agent, project: options.project });
    }
    /** Remove one rule (by its words, or an unreadable stored row by `row`); removing a block waits for the person. */
    clear(rule) {
        return this.change(op("permissions.clear"), rule);
    }
    /** Keep folder `path` from agents: `none` (no read, no write) or `read` (read only), for one agent and/or one
     * project ("" = every one). A new rule and a narrowing apply at once; a widening (none -> read) waits for the person. */
    setFolder(path, access, scope = {}) {
        return this.change(op("permissions.folders_set"), { path, access, agent: scope.agent ?? "", project: scope.project ?? "" });
    }
    clearFolder(rule) {
        return this.change(op("permissions.folders_clear"), rule);
    }
    /** Accept a place this machine could not close to agents as open (that waits for the person). */
    acceptOpenPlace(place) {
        return this.change(op("permissions.open_place_accept"), typeof place === "string" ? { path: place } : place);
    }
    clearOpenPlace(place) {
        return this.change(op("permissions.open_place_clear"), place);
    }
    /** Stop a running agent that still has its old permissions, so it restarts with the new ones (the person confirms). */
    stopForRestart(instance) {
        return this.change(op("permissions.stop_for_restart"), { instance });
    }
}
export class Threats extends Namespace {
    status() { return this.fetchOne(op("threats.status")); }
    /** What the graph says about one exact value (a domain, an address, a package). */
    lookup(value) { return this.fetchOne(op("threats.lookup"), { value }); }
}
export class OwnerThreats extends Threats {
    sync() { return this.post(op("threats.sync"), {}); }
    /** Accept that verified records the node listed before are gone; it waits for the person. */
    acceptListing() { return this.change(op("threats.accept_listing"), {}); }
    /** What the verified graph says about one rule, by its identifier (a finding's rule id); NotFound when unlisted. */
    /** One page of a threat-graph tier (`public` or `community`) after the filters, with the totals of the whole filtered result. */
    browse(options = {}) {
        const params = {};
        for (const [key, value] of Object.entries(options))
            if (value !== undefined && value !== "")
                params[key] = String(value);
        return this.fetchOne(op("threats.browse"), params);
    }
    /** The community tier as this node holds it: its threats, corroboration, new today, contributing machines, this node's
     *  standing with the graph and whether it shares. */
    community() { return this.fetchOne(op("threats.community")); }
    rule(identifier) { return this.fetchOne(op("threats.rule", identifier)); }
}
export class Settings extends Namespace {
    get() { return this.fetchOne(op("settings.get")); }
    /** Lowering protection resolves to a held change (sharing consent is not a setting). */
    update(change) {
        return this.change(op("settings.update"), Object.fromEntries(Object.entries(change).filter(([, value]) => value !== null && value !== undefined)));
    }
    /** Delete every kept prompt text now; it can not be undone (the entries, findings and audit trail stay). The
     * answer says only how many entries lost their text: read the state after with `agents.prompt_text`. */
    deletePromptText() { return this.post(op("settings.delete_prompt_text"), {}); }
    /** The person's agent history to keep, a page at a time (oldest first, with its total); never a prompt's text. */
    exportHistory(options = {}) {
        return this.fetchPage(op("settings.export_history"), { limit: options.limit ?? 10, cursor: options.cursor ?? null });
    }
}
export class Approvals extends Namespace {
    waiting() { return this.fetchPage(op("approvals.waiting")); }
    get(id) { return this.fetchOne(op("approvals.get", id)); }
    /** `blackbox approve`'s first step: a one-time challenge root proves from the person's own terminal. */
    challenge(id) { return this.post(op("approvals.challenge", id), {}); }
    /** Its second step: approved only when root wrote the challenge (refused: `ApprovalDenied`). */
    confirm(id) { return this.post(op("approvals.confirm", id), {}); }
    /**
     * A companion app's answer: `proof` is the hex HMAC-SHA256, with its paired key, of
     * `<approve|deny>:<id>:<route>:<bodySha256>` (the held change's own fields). Answered only from the companion app
     * the person paired: any other program, or a proof that does not fit, is refused (`NotAuthorized`).
     */
    answer(id, answer) {
        return this.post(op("approvals.answer", id), { approve: answer.approve === true, proof: String(answer.proof) });
    }
    /** Whether a companion app's key is paired, and where the person can confirm a held change. */
    pairing() { return this.fetchOne(op("approvals.pairing")); }
    /**
     * Pair a companion app's `key` (64 hex characters). With `proof`, the hex HMAC-SHA256 of `pair:<key>` made with the
     * key in force, it pairs at once; a first or fresh key is held for the person (`Change.approval`). Paired only from
     * the companion app the person paired: any other program, or a proof that does not fit, is refused (`NotAuthorized`).
     */
    pair(key, options = {}) {
        return this.change(op("approvals.pair"), { key: String(key), proof: String(options.proof ?? "") });
    }
}
/** The agent sessions a caller may read: code an agent runs gets only its own session and the sub-agents it started
 * (the engine scopes every answer); the person's programs get every one, through `Agents`. */
export class OwnAgents extends Namespace {
    /** The agent sessions running now (state "live") or ended ("ended", newest first); an agent sees only its own. */
    instances(options = {}) {
        return this.fetchPage(op("agents.instances"), { state: options.state ?? "live", limit: options.limit ?? 20,
            cursor: options.cursor, wait: options.wait, agent: options.agent, project: options.project, since: options.since,
            until: options.until, outcome: options.outcome, kind: options.kind });
    }
    instance(id) { return this.fetchOne(op("agents.instance", id)); }
    /** An instance's timeline, oldest first, a page at a time; never a prompt's text. */
    actions(id, options = {}) {
        return this.fetchPage(op("agents.instance_actions", id), { limit: options.limit ?? 50, cursor: options.cursor });
    }
}
export class Agents extends OwnAgents {
    list() { return this.fetchPage(op("agents.list")); }
    /** What one profile (an agent and its config home, as `profiles()` lists it) runs under, from the real files. */
    profile(agent, home, project) {
        return this.fetchOne(op("agents.profile"), { agent, home, project });
    }
    /** The agents and project folders a history view of one kind (session or sub-agent) offers to narrow by. */
    historyFacets(kind = "session") {
        return this.fetchOne(op("agents.history_facets"), { kind });
    }
    /** Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running. */
    profiles() { return this.fetchPage(op("agents.profiles")); }
    /** One process: whose agent session it is, its program, its code signer and its sandbox. */
    process(pid) { return this.fetchOne(op("agents.process", Math.trunc(pid))); }
    /** Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no session. */
    coverage() { return this.fetchPage(op("agents.coverage")); }
    /** Each agent process running now with no Blackbox session: its agent, how it was started, its folder and why. */
    /** Install a coding agent's hooks (`agent` as `coverage()` names it), or remove them: removing waits for the person. */
    setHooks(agent, on = true) {
        return this.change(op("agents.set_hooks", agent), { on });
    }
    /** What Blackbox protects, per coding agent: the platform map and test registry, what is installed here and the
     * newer-than-tested notice. */
    map() { return this.fetchOne(op("agents.map")); }
    unprotected() { return this.fetchPage(op("agents.unprotected")); }
    protect(id, on = true) { return this.change(op("agents.protect", id), { on }); }
    /** Re-trust a developer's own agent (`custom:<name>`): the next use from your own program binds it again; waits for the person. */
    /** Whether the text of the person's prompts is kept, for how long, since when and how many entries still hold
     * some; never a prompt's text (the switch itself is in the settings). */
    promptText() { return this.fetchOne(op("agents.prompt_text")); }
    forget(id) { return this.change(op("agents.forget", id), {}); }
    /** The Connected agents strip: one card per protected agent, whether it is active and its findings. */
    connected() { return this.fetchPage(op("agents.connected")); }
    /** Whether new agents are protected automatically, the agents not protected, and the recent automatic ones. */
    attachCoverage() { return this.fetchOne(op("agents.attach_coverage")); }
    /** Protect every agent, now and later (never one the person switched off): how many, and every error. A half that
     * failed is still an answer, not a thrown error: read `errors`. */
    protectAll() { return this.post(op("agents.protect_all"), {}); }
    rescan() { return this.post(op("agents.rescan"), {}); }
    /** A prompt the person chose to keep, as one timeline entry (`AgentAction.entry_id`), while the person's switch
     * allows this program (else `ScopeRefused`) and recording is on (else `NotFound`). */
    keptPrompt(id, entry) { return this.fetchOne(op("agents.kept_prompt", id), { entry }); }
    /** Several kept prompts of one instance in one read (up to 500 `AgentAction.entry_id` values): each that holds kept
     * text, in the order asked, under `keptPrompt`'s rules. */
    keptPrompts(id, entries) {
        return this.fetchPage(op("agents.kept_prompts", id), { entries: entries.join(",") });
    }
}
/** Network Shield: the machine, its internet traffic, SSH access and the freeze, the public lists, remote access.
 * Every call is the owner's. What turns protection down (approving a key, lowering SSH access, lifting a freeze,
 * accepting a list's new size, unlocking remote access, switching the automatic block off, unblocking an address)
 * waits for the person (`Change.wait`). `freezeMachine` freezes at the trusted level only, which the person can lift
 * themselves (a full freeze, which only the organisation can lift, is never a client's). */
export class NetworkShield extends Namespace {
    system() { return this.fetchOne(op("shields.network.system")); }
    traffic() { return this.fetchOne(op("shields.network.traffic")); }
    ssh() { return this.fetchOne(op("shields.network.ssh")); }
    freeze() { return this.fetchOne(op("shields.network.freeze")); }
    lists() { return this.fetchPage(op("shields.network.lists")); }
    remote() { return this.fetchOne(op("shields.network.remote")); }
    /** What is exposed on this machine: what listens for connections, what starts by itself, the tamper look. */
    exposure() { return this.fetchOne(op("shields.network.exposure")); }
    /** How well this machine is set up: the score, each check and the fixes wanted and applied. */
    posture() { return this.fetchOne(op("shields.network.posture")); }
    /** Ask for a one-click fix (at once) or its undo (undoing a wanted fix waits for the person). */
    postureFix(fix, apply = true) {
        return this.change(op("shields.network.posture_fix"), { fix, apply });
    }
    /** Ask the system protection helper for a fresh posture look (at once). */
    postureRefresh() { return this.change(op("shields.network.posture_refresh"), {}); }
    /** Switch the tamper guard on (at once) or off (while it is on, that waits for the person). */
    tamperGuard(on) { return this.change(op("shields.network.tamper_guard"), { on }); }
    /** The page's top: the protections in force, the helper's report, the threat graph, the busiest refused names and
     * the shield's alerts. */
    overview() { return this.fetchOne(op("shields.network.overview")); }
    /** What this machine knows of `ip`: the name DNS Shield saw it looked up as, and when; country and network are
     * "unknown" (Blackbox never asks an outside service). */
    address(ip) { return this.fetchOne(op("shields.network.address"), { ip }); }
    /** The latest names the helper refused, newest first (at most `limit`, 300 at most). */
    blocks(limit = 100) { return this.fetchPage(op("shields.network.blocks"), { limit }); }
    /** Set SSH access's level (lowering it waits for the person) and/or remove stored approvals not in force. */
    sshSettings(options) {
        return this.change(op("shields.network.ssh_settings"), { remove_unreadable: options.removeUnreadable ?? [],
            ...(options.level !== undefined ? { level: options.level } : {}) });
    }
    /** Let the key with this SHA256 fingerprint log in as `users` (that waits for the person). */
    /** Let the key with this SHA256 fingerprint log in as `users`, under `label` ("" names it by the key's comment);
     * that waits for the person. */
    approveKey(fingerprint, users = [], label = "") {
        return this.change(op("shields.network.approve_key"), { fingerprint, users, ...(label ? { label } : {}) });
    }
    unapproveKey(fingerprint) { return this.change(op("shields.network.unapprove_key"), { fingerprint }); }
    /** Remove a key from `user`'s authorized-keys file (the system protection helper does it). */
    removeKey(user, fingerprint) { return this.change(op("shields.network.remove_key"), { user, fingerprint }); }
    /** Freeze this machine now (at once): only approved SSH keys and the organisation's addresses stay reachable.
     * `reason` is shown with the freeze; `autoReleaseSeconds` lifts it by itself after that long (0 never). */
    freezeMachine(options = {}) {
        return this.change(op("shields.network.freeze_machine"), { reason: options.reason ?? "", auto_release_seconds: options.autoReleaseSeconds ?? 0 });
    }
    /** Lift the freeze: with the organisation's release code, or the person's own yes (that waits for them). */
    unfreeze(releaseCode) {
        return this.change(op("shields.network.unfreeze"), releaseCode ? { by: "code", release_code: releaseCode } : { by: "local" });
    }
    /** Lift the freeze with the organisation's signed release: its ed25519 signature and the command, expiry and machine
     * it is bound to (that waits for the person). */
    unfreezeSigned(signatureHex, options = {}) {
        return this.change(op("shields.network.unfreeze"), { by: "organisation", signature_hex: signatureHex, command_id: options.commandId ?? "",
            expires_at: options.expiresAt ?? 0, machine_id: options.machineId ?? "" });
    }
    /** Accept a public list's new size (that waits for the person); the change's value is every list. */
    acceptListSize(list) { return this.change(op("shields.network.accept_list_size"), { list }, true); }
    /** Lock or unlock remote access, switch the automatic block on or off, and/or set its rules (`failures` failed logins
     * within `windowMinutes` block an address for `blockMinutes`); unlocking, off and a looser rule wait for the person. */
    remoteSettings(options) {
        const fields = [["lock", options.lock], ["brute_force_enabled", options.autoBlock],
            ["brute_force_failures", options.failures], ["brute_force_window_minutes", options.windowMinutes],
            ["brute_force_block_minutes", options.blockMinutes]];
        return this.change(op("shields.network.remote_settings"), Object.fromEntries(fields.filter(([, value]) => value !== undefined)));
    }
    /** End a live remote session (its `RemoteSession.id`): at once, the system protection helper ends it. */
    endSession(sessionId) {
        return this.change(op("shields.network.end_session"), { session_id: sessionId });
    }
    /** Refuse `ip` inbound for `minutes` (5 to 10080): at once, it only protects more. */
    blockAddress(ip, minutes = 60) {
        return this.change(op("shields.network.block_address"), { ip, minutes });
    }
    /** Unblock an address the automatic block blocked (that waits for the person). */
    unblock(ip) { return this.change(op("shields.network.unblock"), { ip }); }
}
/** File Shield: the files and folders protected from agents, its refusals and real-time changes, and the OS sandbox.
 * Every call is the owner's. Protecting is at once; stopping protection waits for the person (`Change.wait`). */
export class FileShield extends Namespace {
    protected() { return this.fetchPage(op("shields.files.protected")); }
    /** Protect one more file or folder (from `~/` or `/`); the change's value is the protected list. */
    protect(path) { return this.change(op("shields.files.protect"), { path }, true); }
    /** Stop protecting a file or folder: it turns protection down, so it waits for the person. */
    unprotect(path) { return this.change(op("shields.files.unprotect"), { path }, true); }
    refusals(limit = 50) { return this.fetchPage(op("shields.files.refusals"), { limit }); }
    /** The real-time changes after `cursor`; read on from the page's `next_cursor` (also when it is empty). */
    changes(cursor) { return this.fetchPage(op("shields.files.changes"), { cursor }); }
    sandbox() { return this.fetchOne(op("shields.files.sandbox")); }
    /** Relaunch GUI editor `app` (`cursor` | `windsurf`) inside the sandbox. */
    openInSandbox(app) { return this.change(op("shields.files.open"), { app }); }
}
export class Shields extends Namespace {
    network;
    files;
    constructor(c) { super(c); this.network = new NetworkShield(c); this.files = new FileShield(c); }
    list() { return this.fetchPage(op("shields.list")); }
    get(id) { return this.fetchOne(op("shields.get", id)); }
    /** The shield's local events report, newest first (never the person's request in a list). */
    events(id) { return this.fetchPage(op("shields.events", id)); }
    /** One event whole (the person's request and its story, which never quotes it) by its `event_id`, while the person's
     * conversation-text switch allows this program (else `ScopeRefused`). */
    event(id, eventId) { return this.fetchOne(op("shields.event", id), { event: eventId }); }
    /** What installed add-ons serve on this shield: each addition's method, query names and data's JSON Schema. */
    additions(id) { return this.fetchPage(op("shields.additions", id)); }
    /** Read addition `name` (it only reads); `params` are its own query names (the listing's). Its `data` is the add-on's
     * record as JSON: decode it with your own type or the listing's schema. */
    addition(id, name, params = {}) {
        return this.fetchOne(op("shields.addition", id), { ...params, name });
    }
    /** Send `body` (the add-on's own) to addition `name`; one that may turn protection down waits for the person. */
    changeAddition(id, name, body) {
        return this.change(op("shields.change_addition", id), { name, body });
    }
    /** The shield's settings form (its fields, the engage switch first) and its saved values. */
    settings(id) { return this.fetchOne(op("shields.settings", id)); }
    /** Switch the shield on or off and/or replace some fields' values (by key), or remove stored entries not in force
     * (by key, their text). What is not named is kept; turning protection down waits for the person. */
    updateSettings(id, options) {
        const pairs = (found = {}) => Object.entries(found).map(([key, values]) => ({ key, values }));
        return this.change(op("shields.update_settings", id), { values: pairs(options.values), remove_unreadable: pairs(options.removeUnreadable),
            ...(options.enabled !== undefined ? { enabled: options.enabled } : {}) });
    }
}
/** The notifications a companion app shows instead of the plugin's own notifier: the feed, the delivery lease, the
 * delivered cursor and the notifier. Every call is the owner's; the policy (mutes, quiet hours, details) is read and
 * changed with `settings`. Hold the lease while showing (`lease(name, 30)`, renewed; `lease(name, 0)` when done), read
 * `feed({ wait: 25 })` and `markDelivered(feed.top)` once shown (the cursor never moves back). */
export class Notifications extends Namespace {
    /** The notices after `since` (default: after the delivered cursor, what nobody has shown yet), oldest first, at most
     * `limit`; with `wait` seconds (at most 25), the engine answers once one arrives or the time is up. */
    feed(options = {}) {
        return this.fetchOne(op("notifications.feed"), { since: options.since, limit: options.limit ?? 100, wait: options.wait || undefined });
    }
    /** `holder` (this app's name) shows the notifications for `seconds` (at most 120; 0 gives the lease up): the plugin's
     * own notifier is silent meanwhile. A later claim by another app takes the lease over. The first claim waits for the
     * person (`Change.approval`) unless this is the companion app they paired; once they confirmed it, this process renews
     * at once. While it waits, Blackbox goes on showing the notifications. */
    lease(holder, seconds) { return this.change(op("notifications.lease"), { holder, seconds }); }
    /** The feed is shown up to `seq`; the cursor moves forward only, never past the feed's top. From a program that may not
     * show the notifications, passing one nobody has shown waits for the person. */
    markDelivered(seq) { return this.change(op("notifications.delivered"), { seq }); }
    notifier() { return this.fetchOne(op("notifications.notifier")); }
    /** Hand one harmless notification to the system now; `sent` only when the system took it. */
    test() { return this.post(op("notifications.test"), {}); }
    /** The person asked to be notified (call it from their click): the system asks them once. */
    allow() { return this.post(op("notifications.allow"), {}); }
}
/** The activity trail, the owner's: each hook event's time, agent, tool and call id, the hook's decision and its
 * findings' titles — never a prompt, a tool's input or output, or a command. */
export class Activity extends Namespace {
    /** One page, newest first; `total` is how many entries there are in all. */
    recent(options = {}) {
        return this.fetchPage(op("activity.recent"), { limit: options.limit ?? 20, cursor: options.cursor });
    }
}
/** The overview, the owner's: the agent actions checked in the last 24 hours, Network Shield's enforcer, the health
 * items `blackbox status` prints and the threat ruleset's age (seconds; null when it was never synced). */
export class Overview extends Namespace {
    get() { return this.fetchOne(op("overview.get")); }
}
/** The person's Stop: whether Blackbox is stopped, and stopping it (that waits for the person) or starting it. */
export class Protection extends Namespace {
    get() { return this.fetchOne(op("protection.get")); }
    set(stopped) { return this.change(op("protection.set"), { stopped }); }
}
/** How often `jobs.wait` asks at most, after its first quick asks (milliseconds). */
export const MAX_JOB_POLL_MS = 5000;
/** Long calls running in the engine: read one, or follow it to its end with its progress. */
export class Jobs extends Namespace {
    get(id) { return this.fetchOne(op("jobs.get", id)); }
    /** Each new state of the job (its state, `progress` or `message` changed) until it ends or the time passes. */
    async *watch(id, options = {}) {
        const deadline = Date.now() + (options.timeoutMs ?? 60_000), maxPoll = options.maxPollMs ?? MAX_JOB_POLL_MS;
        let wait = options.pollMs ?? POLL_MS, seen = "";
        for (;;) {
            const job = await this.get(id);
            const now = JSON.stringify([job.state, job.progress ?? null, job.message ?? ""]);
            if (now !== seen) {
                seen = now;
                yield job;
            }
            const left = deadline - Date.now();
            if (job.state !== "running" || left <= 0)
                return;
            await new Promise((done) => setTimeout(done, Math.min(wait, left)));
            wait = Math.min(maxPoll, wait * 2);
        }
    }
    /** Follow the job and resolve to it done; `onProgress` gets each new state. A failed job throws its typed error
     * (its `error_code`). When the time passes first, it resolves to the job still `running`. A job the engine no longer
     * knows (it restarted) is `NotFound`. */
    async wait(id, options = {}) {
        let last;
        for await (const job of this.watch(id, options)) {
            last = job;
            options.onProgress?.(job);
        }
        if (last.state === "failed") {
            const code = last.error_code ?? "internal";
            throw new (BY_CODE[code] ?? EngineError)(`the job ${last.kind || id} failed (${code})`, { code });
        }
        return last;
    }
}
