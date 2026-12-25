/**
 * The agents' namespaces of a client: `bb.agents` (the agents on this machine: their protection, hooks, config
 * profiles and processes) and its part `bb.agents.sessions` (what the agents did: their sessions, timelines and kept
 * prompts, and the history to keep). Code an agent runs gets only its own session and the sub-agents it started
 * (`OwnAgents`, `AgentSessions`: the engine scopes every answer); the person's programs get every one (`Agents`,
 * `Sessions`). The Python client's `namespaces.Agents` and `_namespaces/sessions.py`.
 *
 *   const live = await bb.agents.sessions.list({ state: "live" });          // Page<AgentInstance>
 *   const timeline = await bb.agents.sessions.actions(live.items[0].id);    // oldest first, never a prompt's text
 *   let change = await bb.agents.protect("cursor", { on: false });          // stopping protection waits for the person
 */

import { words } from "./arguments.ts";
import type * as m from "./generated/models.ts";
import { Namespace, op, type Change, type Page, type Requester } from "./namespaces.ts";

/** The agent sessions a caller may read: an agent's own client gets only its own session and its sub-agents. */
export class AgentSessions extends Namespace {
  /** The agent sessions running now (state "live") or ended ("ended", newest first); an agent sees only its own. */
  list(options: { state?: "live" | "ended"; limit?: number; cursor?: string | null; wait?: number; agent?: string;
    project?: string; since?: number; until?: number; outcome?: "refused" | "too-late" | "stopped";
    kind?: "session" | "sub-agent" | "all" } = {}): Promise<Page<m.AgentInstance>> {
    return this.fetchPage(op("agents.instances"), { state: options.state ?? "live", limit: options.limit ?? 20,
      cursor: options.cursor, wait: options.wait, agent: options.agent, project: options.project, since: options.since,
      until: options.until, outcome: options.outcome, kind: options.kind });
  }
  get(id: string): Promise<m.AgentInstance> { return this.fetchOne(op("agents.instance", id)); }
  /** An instance's timeline, oldest first, a page at a time; never a prompt's text. */
  actions(id: string, options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.AgentAction>> {
    return this.fetchPage(op("agents.instance_actions", id), { limit: options.limit ?? 50, cursor: options.cursor });
  }
}

/** Every agent session (the person's programs), its kept prompts, and the history to keep. */
export class Sessions extends AgentSessions {
  /** The agents and project folders a history view of one kind (session or sub-agent) offers to narrow by. */
  facets(options: { kind?: "session" | "sub-agent" } = {}): Promise<m.AgentHistoryFacets> {
    return this.fetchOne(op("agents.history_facets"), { kind: options.kind ?? "session" });
  }
  /** This machine's agent sessions for the Local graph tab, newest first, each with its events and threats; no
   * conversation text (read it by a threat's `occurrence` with `bb.findings.occurrence`). `limit`: how many sessions
   * (the wire's `sessions`). Owner only. */
  graph(options: { limit?: number } = {}): Promise<m.LocalGraph> {
    return this.fetchOne(op("findings.local_graph"), { sessions: options.limit ?? 60 });
  }
  /** The person's agent history to keep, a page at a time (oldest first, with its total); never a prompt's text. */
  export(options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.ExportedInstance>> {
    return this.fetchPage(op("settings.export_history"), { limit: options.limit ?? 10, cursor: options.cursor ?? null });
  }
  /** Stop a running agent that still has its old permissions, so it restarts with the new ones (the person confirms). */
  stopForRestart(instance: string): Promise<Change<m.PermissionCatalogue>> {
    return this.change(op("permissions.stop_for_restart"), { instance });
  }
  /** A prompt the person chose to keep, as one timeline entry (`AgentAction.entry_id`), while the person's switch
   * allows this program (else `ScopeRefused`) and recording is on (else `NotFound`). */
  keptPrompt(id: string, entry: string): Promise<m.KeptPrompt> { return this.fetchOne(op("agents.kept_prompt", id), { entry }); }
  /** Several kept prompts of one instance in one read (up to 500 `AgentAction.entry_id` values): each that holds kept
   * text, in the order asked, under `keptPrompt`'s rules. */
  keptPrompts(id: string, entries: string[]): Promise<Page<m.KeptPrompt>> {
    return this.fetchPage(op("agents.kept_prompts", id), { entries: words("entries", entries).join(",") });
  }
  /** Whether the text of the person's prompts is kept, for how long, since when and how many entries still hold
   * some; never a prompt's text (the switch itself is `settings.set({ recordPromptText })`). */
  promptText(): Promise<m.PromptTextState> { return this.fetchOne(op("agents.prompt_text")); }
  /** Delete every kept prompt text now; it can not be undone (the entries, findings and audit trail stay). The
   * answer says only how many entries lost their text: read the state after with `promptText`. */
  deletePromptText(): Promise<m.PromptTextDeleted> { return this.post(op("settings.delete_prompt_text"), {}); }
}

/** An agent's `bb.agents`: only its sessions (the part `sessions`; the engine scopes every answer). The person's
 * programs get every agent and every session, through `Agents`. */
export class OwnAgents extends Namespace {
  readonly sessions: AgentSessions;
  /** @internal `sessions`: the person's client passes the owner's part (`Agents`). */
  constructor(c: Requester, sessions: AgentSessions = new AgentSessions(c)) { super(c); this.sessions = sessions; }
}

/** The agents on this machine (the person's programs): their protection, hooks, config profiles and processes; every
 * session is the part `sessions`. */
export class Agents extends OwnAgents {
  declare readonly sessions: Sessions;
  constructor(c: Requester) { super(c, new Sessions(c)); }
  list(): Promise<Page<m.Agent>> { return this.fetchPage(op("agents.list")); }
  protect(id: string, options: { on?: boolean } = {}): Promise<Change<m.Agent>> {
    return this.change(op("agents.protect", id), { on: options.on ?? true });
  }
  /** Protect every agent, now and later (never one the person switched off): how many, and every error. A half that
   * failed is still an answer, not a thrown error: read `errors`. */
  protectAll(): Promise<m.AgentProtectAll> { return this.post(op("agents.protect_all"), {}); }
  /** Re-trust a developer's own agent (`custom:<name>`): the next use from your own program binds it again; waits for the person. */
  forget(id: string): Promise<Change<m.Agent>> { return this.change(op("agents.forget", id), {}); }
  rescan(): Promise<m.Job> { return this.post(op("agents.rescan"), {}); }
  /** The Connected agents strip: one card per protected agent, whether it is active and its findings. */
  connected(): Promise<Page<m.ConnectedAgent>> { return this.fetchPage(op("agents.connected")); }
  /** Whether new agents are protected automatically, the agents not protected, and the recent automatic ones. */
  autoProtection(): Promise<m.AgentAttachCoverage> { return this.fetchOne(op("agents.attach_coverage")); }
  /** What Blackbox protects, per coding agent: the platform map and test registry, what is installed here and the
   * newer-than-tested notice. */
  map(): Promise<m.AgentMap> { return this.fetchOne(op("agents.map")); }
  /** Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no session. */
  coverage(): Promise<Page<m.AgentCoverage>> { return this.fetchPage(op("agents.coverage")); }
  /** Install a coding agent's hooks (`agent` as `coverage()` names it), or remove them: removing waits for the person. */
  setHooks(agent: string, options: { on?: boolean } = {}): Promise<Change<m.AgentHooksChanged>> {
    return this.change(op("agents.set_hooks", agent), { on: options.on ?? true });
  }
  /** Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running. */
  profiles(): Promise<Page<m.AgentProfile>> { return this.fetchPage(op("agents.profiles")); }
  /** What one profile (an agent and its config home, as `profiles()` lists it) runs under, from the real files. */
  profile(agent: string, home: string, options: { project?: string } = {}): Promise<m.AgentProfileDetail> {
    return this.fetchOne(op("agents.profile"), { agent, home, project: options.project });
  }
  /** One process: whose agent session it is, its program, its code signer and its sandbox. */
  process(pid: number): Promise<m.AgentProcess> { return this.fetchOne(op("agents.process", Math.trunc(pid))); }
  /** Each agent process running now with no Blackbox session: its agent, how it was started, its folder and why. */
  unprotected(): Promise<Page<m.AgentUnprotectedRun>> { return this.fetchPage(op("agents.unprotected")); }
}
