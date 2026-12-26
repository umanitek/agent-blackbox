// The TypeScript client's decoders: one per record, from a v1 answer's JSON to the record (`models.ts`).
//
// GENERATED from the engine's public records (plugins/blackbox/engine) by `python -m plugins.blackbox.engine.contract`.
// Do not edit: change the source and regenerate.

import { EngineError } from "../errors.ts";
import type * as m from "./models.ts";

type Json = Record<string, unknown>;

function fields(body: unknown): Json {
  return body !== null && typeof body === "object" && !Array.isArray(body) ? body as Json : {};
}

function need(d: Json, name: string, record: string): unknown {
  if (!(name in d)) throw new EngineError(`the engine's ${record} has no ${name}`);
  return d[name];
}

function nested(value: unknown, decode: (body: unknown) => unknown): unknown {
  if (Array.isArray(value)) return value.map(decode);
  return value !== null && typeof value === "object" ? decode(value) : value;
}

/** One field: its name, its default when missing (null: the record must carry it), and its record's decoder. */
type Field = readonly [name: string, fallback: (() => unknown) | null, decode?: (body: unknown) => unknown];

/** *body* as the record named *record* with these *spec* fields, the rest of its fields kept (Table: one reader). */
function decodeWith(body: unknown, record: string, spec: readonly Field[]): Json {
  const d = fields(body);
  const out: Json = { ...d };
  for (const [name, fallback, decode] of spec) {
    if (name in d) out[name] = decode ? nested(d[name], decode) : d[name];
    else out[name] = fallback === null ? need(d, name, record) : fallback();
  }
  return out;
}

const HEALTH_FIELDS: readonly Field[] = [
  ["state", null],
  ["api", () => ""],
  ["engine_version", () => ""],
  ["home", () => ""],
  ["instance_id", () => ""],
  ["proof", () => null],
];

export function decodeHealth(body: unknown): m.Health {
  return decodeWith(body, "Health", HEALTH_FIELDS) as unknown as m.Health;
}

const FINDING_FIELDS: readonly Field[] = [
  ["id", null],
  ["category", null],
  ["severity", null],
  ["title", () => ""],
  ["tier", () => "custom"],
  ["confirmed", () => false],
  ["tool", () => ""],
  ["kind", () => null],
  ["rule", () => ""],
  ["advice", () => ""],
  ["at", () => null],
  ["agent", () => ""],
  ["project", () => ""],
  ["matched", () => ""],
  ["evidence", () => ""],
  ["fields", () => ({})],
  ["key", () => ""],
  ["blocking", () => false],
  ["rank", () => 0],
  ["event", () => ""],
  ["decision", () => ""],
  ["found_in", () => ""],
  ["session", () => ""],
  ["folder", () => ""],
  ["after_install", () => false],
  ["occurrence", () => ""],
  ["source", () => "heuristic"],
  ["host_agent", () => ""],
  ["tool_call_id", () => ""],
];

export function decodeFinding(body: unknown): m.Finding {
  return decodeWith(body, "Finding", FINDING_FIELDS) as unknown as m.Finding;
}

const VERDICT_FIELDS: readonly Field[] = [
  ["decision", null],
  ["checked", () => true],
  ["reason", () => ""],
  ["message", () => ""],
  ["findings", () => [], decodeFinding],
  ["overridden", () => false],
  ["ask_id", () => null],
  ["doc_url", () => ""],
];

export function decodeVerdict(body: unknown): m.Verdict {
  return decodeWith(body, "Verdict", VERDICT_FIELDS) as unknown as m.Verdict;
}

const CHECKREQUEST_FIELDS: readonly Field[] = [
  ["tool", null],
  ["args", () => ({})],
  ["cwd", () => ""],
  ["agent", () => null],
];

export function decodeCheckRequest(body: unknown): m.CheckRequest {
  return decodeWith(body, "CheckRequest", CHECKREQUEST_FIELDS) as unknown as m.CheckRequest;
}

const ASKCHOICE_FIELDS: readonly Field[] = [
  ["choice", null],
  ["label", () => ""],
];

export function decodeAskChoice(body: unknown): m.AskChoice {
  return decodeWith(body, "AskChoice", ASKCHOICE_FIELDS) as unknown as m.AskChoice;
}

const ASK_FIELDS: readonly Field[] = [
  ["id", null],
  ["agent", null],
  ["capability", null],
  ["what", () => ""],
  ["state", () => "waiting"],
  ["asked_at", () => 0.0],
  ["detail", () => ""],
  ["answers", () => [], decodeAskChoice],
  ["default", () => ""],
  ["project_choice", () => ""],
  ["name", () => ""],
  ["cost", () => ""],
  ["agent_name", () => ""],
  ["project", () => ""],
  ["text", () => ""],
];

export function decodeAsk(body: unknown): m.Ask {
  return decodeWith(body, "Ask", ASK_FIELDS) as unknown as m.Ask;
}

const ASKREQUEST_FIELDS: readonly Field[] = [
  ["capability", null],
  ["what", () => ""],
  ["reason", () => ""],
];

export function decodeAskRequest(body: unknown): m.AskRequest {
  return decodeWith(body, "AskRequest", ASKREQUEST_FIELDS) as unknown as m.AskRequest;
}

const ASKANSWER_FIELDS: readonly Field[] = [
  ["answer", null],
  ["project", () => false],
];

export function decodeAskAnswer(body: unknown): m.AskAnswer {
  return decodeWith(body, "AskAnswer", ASKANSWER_FIELDS) as unknown as m.AskAnswer;
}

const APPROVAL_FIELDS: readonly Field[] = [
  ["id", null],
  ["summary", () => ""],
  ["state", () => "waiting"],
  ["expires_at", () => 0.0],
  ["reasons", () => []],
  ["route", () => ""],
  ["body_sha256", () => ""],
];

export function decodeApproval(body: unknown): m.Approval {
  return decodeWith(body, "Approval", APPROVAL_FIELDS) as unknown as m.Approval;
}

const APPROVALANSWER_FIELDS: readonly Field[] = [
  ["approve", null],
  ["proof", null],
];

export function decodeApprovalAnswer(body: unknown): m.ApprovalAnswer {
  return decodeWith(body, "ApprovalAnswer", APPROVALANSWER_FIELDS) as unknown as m.ApprovalAnswer;
}

const APPROVALCHALLENGE_FIELDS: readonly Field[] = [
  ["nonce", null],
  ["folder", null],
];

export function decodeApprovalChallenge(body: unknown): m.ApprovalChallenge {
  return decodeWith(body, "ApprovalChallenge", APPROVALCHALLENGE_FIELDS) as unknown as m.ApprovalChallenge;
}

const PAIRING_FIELDS: readonly Field[] = [
  ["paired", null],
  ["confirm_here", () => false],
  ["confirm_in_terminal", () => false],
];

export function decodePairing(body: unknown): m.Pairing {
  return decodeWith(body, "Pairing", PAIRING_FIELDS) as unknown as m.Pairing;
}

const PAIRINGREQUEST_FIELDS: readonly Field[] = [
  ["key", null],
  ["proof", () => ""],
];

export function decodePairingRequest(body: unknown): m.PairingRequest {
  return decodeWith(body, "PairingRequest", PAIRINGREQUEST_FIELDS) as unknown as m.PairingRequest;
}

const SHIELDROW_FIELDS: readonly Field[] = [
  ["icon", () => ""],
  ["state", () => ""],
  ["text", () => ""],
  ["sub", () => ""],
  ["logo", () => ""],
];

export function decodeShieldRow(body: unknown): m.ShieldRow {
  return decodeWith(body, "ShieldRow", SHIELDROW_FIELDS) as unknown as m.ShieldRow;
}

const SHIELDSECTION_FIELDS: readonly Field[] = [
  ["title", () => ""],
  ["help", () => ""],
  ["rows", () => [], decodeShieldRow],
];

export function decodeShieldSection(body: unknown): m.ShieldSection {
  return decodeWith(body, "ShieldSection", SHIELDSECTION_FIELDS) as unknown as m.ShieldSection;
}

const SHIELDOPTION_FIELDS: readonly Field[] = [
  ["name", null],
  ["values", () => []],
];

export function decodeShieldOption(body: unknown): m.ShieldOption {
  return decodeWith(body, "ShieldOption", SHIELDOPTION_FIELDS) as unknown as m.ShieldOption;
}

const SHIELDSTATUS_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", () => ""],
  ["enabled", () => false],
  ["blocking", () => false],
  ["tagline", () => ""],
  ["beta", () => false],
  ["claims", () => []],
  ["options", () => [], decodeShieldOption],
  ["problems", () => []],
  ["sections", () => [], decodeShieldSection],
  ["page", () => ""],
];

export function decodeShieldStatus(body: unknown): m.ShieldStatus {
  return decodeWith(body, "ShieldStatus", SHIELDSTATUS_FIELDS) as unknown as m.ShieldStatus;
}

const SSHKEY_FIELDS: readonly Field[] = [
  ["user", null],
  ["fingerprint", null],
  ["key_type", () => ""],
  ["comment", () => ""],
  ["approved", () => false],
  ["cert_authority", () => false],
  ["file", () => ""],
];

export function decodeSshKey(body: unknown): m.SshKey {
  return decodeWith(body, "SshKey", SSHKEY_FIELDS) as unknown as m.SshKey;
}

const SSHLOGIN_FIELDS: readonly Field[] = [
  ["direction", () => "in"],
  ["remote_ip", () => ""],
  ["user", () => ""],
  ["program", () => ""],
  ["method", () => ""],
  ["approved", () => null],
  ["remote_port", () => 0],
  ["local_port", () => 0],
  ["pid", () => 0],
  ["started", () => 0.0],
  ["fingerprint", () => ""],
];

export function decodeSshLogin(body: unknown): m.SshLogin {
  return decodeWith(body, "SshLogin", SSHLOGIN_FIELDS) as unknown as m.SshLogin;
}

const SSHUNREADABLE_FIELDS: readonly Field[] = [
  ["shown", null],
  ["why", () => ""],
  ["text", () => ""],
];

export function decodeSshUnreadable(body: unknown): m.SshUnreadable {
  return decodeWith(body, "SshUnreadable", SSHUNREADABLE_FIELDS) as unknown as m.SshUnreadable;
}

const SSHNOTE_FIELDS: readonly Field[] = [
  ["at", null],
  ["text", () => ""],
  ["kind", () => ""],
];

export function decodeSshNote(body: unknown): m.SshNote {
  return decodeWith(body, "SshNote", SSHNOTE_FIELDS) as unknown as m.SshNote;
}

const SSHCONTROL_FIELDS: readonly Field[] = [
  ["supported", () => false],
  ["error", () => ""],
  ["in_effect", () => null],
  ["fresh", () => false],
];

export function decodeSshControl(body: unknown): m.SshControl {
  return decodeWith(body, "SshControl", SSHCONTROL_FIELDS) as unknown as m.SshControl;
}

const SSHORGANISATION_FIELDS: readonly Field[] = [
  ["name", null],
  ["level", () => null],
  ["local_entries_allowed", () => false],
];

export function decodeSshOrganisation(body: unknown): m.SshOrganisation {
  return decodeWith(body, "SshOrganisation", SSHORGANISATION_FIELDS) as unknown as m.SshOrganisation;
}

const SSHAPPROVAL_FIELDS: readonly Field[] = [
  ["fingerprint", null],
  ["kind", () => "key"],
  ["users", () => []],
  ["label", () => ""],
  ["origin", () => "local"],
];

export function decodeSshApproval(body: unknown): m.SshApproval {
  return decodeWith(body, "SshApproval", SSHAPPROVAL_FIELDS) as unknown as m.SshApproval;
}

const FREEZESTATUS_FIELDS: readonly Field[] = [
  ["frozen", () => false],
  ["since", () => null],
  ["reason", () => ""],
  ["level", () => ""],
  ["organisation", () => ""],
  ["in_effect", () => false],
  ["auto_release_at", () => null],
  ["agents_paused", () => false],
  ["network", () => ""],
  ["detail", () => ""],
];

export function decodeFreezeStatus(body: unknown): m.FreezeStatus {
  return decodeWith(body, "FreezeStatus", FREEZESTATUS_FIELDS) as unknown as m.FreezeStatus;
}

const SSHACCESSSTATUS_FIELDS: readonly Field[] = [
  ["enabled", () => false],
  ["sessions", () => 0],
  ["keys_waiting", () => 0],
  ["level", () => ""],
  ["effective_level", () => ""],
  ["levels", () => []],
  ["organisation", () => null, decodeSshOrganisation],
  ["refused", () => ""],
  ["control", () => decodeSshControl({}), decodeSshControl],
  ["keys_complete", () => true],
  ["keys_reason", () => ""],
  ["keys_read_at", () => null],
  ["keys", () => [], decodeSshKey],
  ["approved", () => [], decodeSshApproval],
  ["own_approvals", () => []],
  ["unreadable", () => [], decodeSshUnreadable],
  ["logins", () => [], decodeSshLogin],
  ["recent", () => [], decodeSshNote],
  ["freeze", () => null, decodeFreezeStatus],
];

export function decodeSshAccessStatus(body: unknown): m.SshAccessStatus {
  return decodeWith(body, "SshAccessStatus", SSHACCESSSTATUS_FIELDS) as unknown as m.SshAccessStatus;
}

const PROTECTIONSTATE_FIELDS: readonly Field[] = [
  ["stopped", () => false],
  ["since", () => null],
];

export function decodeProtectionState(body: unknown): m.ProtectionState {
  return decodeWith(body, "ProtectionState", PROTECTIONSTATE_FIELDS) as unknown as m.ProtectionState;
}

const PROTECTIONCHANGE_FIELDS: readonly Field[] = [
  ["stopped", null],
];

export function decodeProtectionChange(body: unknown): m.ProtectionChange {
  return decodeWith(body, "ProtectionChange", PROTECTIONCHANGE_FIELDS) as unknown as m.ProtectionChange;
}

const LISTINGACCEPTED_FIELDS: readonly Field[] = [
  ["accepted", () => 0],
  ["still_listed", () => 0],
];

export function decodeListingAccepted(body: unknown): m.ListingAccepted {
  return decodeWith(body, "ListingAccepted", LISTINGACCEPTED_FIELDS) as unknown as m.ListingAccepted;
}

const NOTIFICATIONPOLICY_FIELDS: readonly Field[] = [
  ["enabled", () => true],
  ["security", () => true],
  ["lifecycle", () => false],
  ["digest", () => false],
  ["watched", () => true],
  ["details", () => false],
  ["quiet_hours", () => ""],
  ["per_minute", () => 6],
  ["muted_agents", () => []],
  ["digest_minutes", () => 0],
];

export function decodeNotificationPolicy(body: unknown): m.NotificationPolicy {
  return decodeWith(body, "NotificationPolicy", NOTIFICATIONPOLICY_FIELDS) as unknown as m.NotificationPolicy;
}

const EVENT_FIELDS: readonly Field[] = [
  ["cursor", null],
  ["kind", null],
  ["at", () => 0.0],
  ["ref", () => ""],
  ["summary", () => ""],
  ["gap_from", () => null],
  ["gap_to", () => null],
  ["outcome", () => ""],
];

export function decodeEvent(body: unknown): m.Event {
  return decodeWith(body, "Event", EVENT_FIELDS) as unknown as m.Event;
}

const JOB_FIELDS: readonly Field[] = [
  ["id", null],
  ["kind", () => ""],
  ["state", () => "running"],
  ["started_at", () => 0.0],
  ["finished_at", () => null],
  ["error_code", () => null],
  ["progress", () => null],
  ["message", () => ""],
];

export function decodeJob(body: unknown): m.Job {
  return decodeWith(body, "Job", JOB_FIELDS) as unknown as m.Job;
}

const HOOKANSWER_FIELDS: readonly Field[] = [
  ["decision", () => ""],
  ["message", () => ""],
  ["note", () => ""],
  ["recorded", () => false],
];

export function decodeHookAnswer(body: unknown): m.HookAnswer {
  return decodeWith(body, "HookAnswer", HOOKANSWER_FIELDS) as unknown as m.HookAnswer;
}

const ERRORBODY_FIELDS: readonly Field[] = [
  ["code", null],
  ["message", () => ""],
  ["doc_url", () => ""],
  ["request_id", () => ""],
  ["retryable", () => false],
  ["details", () => ({})],
  ["param", () => ""],
];

export function decodeErrorBody(body: unknown): m.ErrorBody {
  return decodeWith(body, "ErrorBody", ERRORBODY_FIELDS) as unknown as m.ErrorBody;
}

const CATEGORYSETTING_FIELDS: readonly Field[] = [
  ["key", null],
  ["enabled", () => true],
  ["min_severity", () => "info"],
];

export function decodeCategorySetting(body: unknown): m.CategorySetting {
  return decodeWith(body, "CategorySetting", CATEGORYSETTING_FIELDS) as unknown as m.CategorySetting;
}

const CATEGORYCHANGE_FIELDS: readonly Field[] = [
  ["key", null],
  ["enabled", () => null],
  ["min_severity", () => null],
];

export function decodeCategoryChange(body: unknown): m.CategoryChange {
  return decodeWith(body, "CategoryChange", CATEGORYCHANGE_FIELDS) as unknown as m.CategoryChange;
}

const SETTINGS_FIELDS: readonly Field[] = [
  ["mode", null],
  ["block_severity", () => "critical"],
  ["notifications", () => decodeNotificationPolicy({}), decodeNotificationPolicy],
  ["conversation_text", () => "off"],
  ["conversation_text_until", () => null],
  ["auto_attach", () => null],
  ["record_prompt_text", () => false],
  ["history_days", () => 30],
  ["categories", () => [], decodeCategorySetting],
  ["category_labels", () => ({})],
  ["protected_paths", () => []],
  ["default_protected_paths", () => []],
  ["discover", () => true],
  ["osv_lookup", () => true],
  ["community_sandbox", () => false],
  ["report_min_severity", () => "high"],
  ["sharing_on", () => null],
];

export function decodeSettings(body: unknown): m.Settings {
  return decodeWith(body, "Settings", SETTINGS_FIELDS) as unknown as m.Settings;
}

const SETTINGSCHANGE_FIELDS: readonly Field[] = [
  ["mode", () => null],
  ["block_severity", () => null],
  ["notifications", () => null, decodeNotificationPolicyChange],
  ["conversation_text", () => null],
  ["auto_attach", () => null],
  ["record_prompt_text", () => null],
  ["history_days", () => null],
  ["categories", () => [], decodeCategoryChange],
  ["protected_paths", () => null],
  ["discover", () => null],
  ["osv_lookup", () => null],
  ["community_sandbox", () => null],
  ["report_min_severity", () => null],
];

export function decodeSettingsChange(body: unknown): m.SettingsChange {
  return decodeWith(body, "SettingsChange", SETTINGSCHANGE_FIELDS) as unknown as m.SettingsChange;
}

const PROMPTTEXTDELETED_FIELDS: readonly Field[] = [
  ["deleted", () => 0],
];

export function decodePromptTextDeleted(body: unknown): m.PromptTextDeleted {
  return decodeWith(body, "PromptTextDeleted", PROMPTTEXTDELETED_FIELDS) as unknown as m.PromptTextDeleted;
}

const AGENT_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", () => ""],
  ["installed", () => false],
  ["protected", () => false],
  ["custom", () => false],
  ["kind", () => ""],
  ["folder", () => ""],
  ["reason", () => ""],
];

export function decodeAgent(body: unknown): m.Agent {
  return decodeWith(body, "Agent", AGENT_FIELDS) as unknown as m.Agent;
}

const AGENTPROTECTION_FIELDS: readonly Field[] = [
  ["on", null],
];

export function decodeAgentProtection(body: unknown): m.AgentProtection {
  return decodeWith(body, "AgentProtection", AGENTPROTECTION_FIELDS) as unknown as m.AgentProtection;
}

const AGENTACTION_FIELDS: readonly Field[] = [
  ["at", null],
  ["kind", () => ""],
  ["tool", () => ""],
  ["what", () => ""],
  ["verdict", () => ""],
  ["reason", () => ""],
  ["late", () => false],
  ["entry_id", () => ""],
];

export function decodeAgentAction(body: unknown): m.AgentAction {
  return decodeWith(body, "AgentAction", AGENTACTION_FIELDS) as unknown as m.AgentAction;
}

const AGENTINSTANCE_FIELDS: readonly Field[] = [
  ["id", null],
  ["agent", null],
  ["kind", null],
  ["status", null],
  ["started", () => 0.0],
  ["last", () => 0.0],
  ["ended", () => null],
  ["end_reason", () => ""],
  ["parent", () => ""],
  ["sub_agents", () => []],
  ["project", () => ""],
  ["task", () => ""],
  ["model", () => ""],
  ["launch", () => ""],
  ["protection", () => "hooks"],
  ["protection_label", () => ""],
  ["waiting_for", () => ""],
  ["checked", () => 0],
  ["refused", () => 0],
  ["flagged", () => 0],
  ["too_late", () => 0],
  ["last_action", () => ""],
  ["root_note", () => ""],
  ["type", () => ""],
  ["prompts", () => 0],
  ["latest_action", () => null, decodeAgentAction],
  ["cwd", () => ""],
  ["profile", () => ""],
  ["agent_name", () => ""],
  ["pid", () => 0],
  ["root", () => false],
  ["events", () => 0],
  ["waiting", () => ""],
];

export function decodeAgentInstance(body: unknown): m.AgentInstance {
  return decodeWith(body, "AgentInstance", AGENTINSTANCE_FIELDS) as unknown as m.AgentInstance;
}

const AGENTHOOKSESSION_FIELDS: readonly Field[] = [
  ["id", null],
  ["first", () => 0.0],
  ["last", () => 0.0],
  ["events", () => 0],
  ["tools", () => 0],
  ["blocked", () => 0],
  ["too_late", () => 0],
  ["folder", () => ""],
  ["ended", () => false],
  ["sandboxed", () => false],
];

export function decodeAgentHookSession(body: unknown): m.AgentHookSession {
  return decodeWith(body, "AgentHookSession", AGENTHOOKSESSION_FIELDS) as unknown as m.AgentHookSession;
}

const AGENTCOVERAGE_FIELDS: readonly Field[] = [
  ["agent", null],
  ["name", () => ""],
  ["state", () => ""],
  ["detail", () => ""],
  ["last_event", () => null],
  ["events", () => 0],
  ["unprotected_runs", () => 0],
  ["config", () => ""],
  ["sessions", () => [], decodeAgentHookSession],
  ["trust_note", () => ""],
  ["sandboxed", () => false],
];

export function decodeAgentCoverage(body: unknown): m.AgentCoverage {
  return decodeWith(body, "AgentCoverage", AGENTCOVERAGE_FIELDS) as unknown as m.AgentCoverage;
}

const AGENTHOOKSCHANGED_FIELDS: readonly Field[] = [
  ["agent", null],
  ["enabled", () => false],
  ["target", () => ""],
  ["note", () => ""],
  ["trust_required", () => false],
];

export function decodeAgentHooksChanged(body: unknown): m.AgentHooksChanged {
  return decodeWith(body, "AgentHooksChanged", AGENTHOOKSCHANGED_FIELDS) as unknown as m.AgentHooksChanged;
}

const AGENTPROBLEM_FIELDS: readonly Field[] = [
  ["kind", null],
  ["file", () => ""],
  ["detail", () => ""],
  ["fixable", () => false],
];

export function decodeAgentProblem(body: unknown): m.AgentProblem {
  return decodeWith(body, "AgentProblem", AGENTPROBLEM_FIELDS) as unknown as m.AgentProblem;
}

const AGENTPROFILE_FIELDS: readonly Field[] = [
  ["agent", null],
  ["home", null],
  ["config", () => ""],
  ["default", () => true],
  ["hooked", () => false],
  ["problems", () => [], decodeAgentProblem],
];

export function decodeAgentProfile(body: unknown): m.AgentProfile {
  return decodeWith(body, "AgentProfile", AGENTPROFILE_FIELDS) as unknown as m.AgentProfile;
}

const AGENTPROCESS_FIELDS: readonly Field[] = [
  ["pid", null],
  ["found", () => false],
  ["exists", () => false],
  ["owned", () => false],
  ["agent", () => ""],
  ["instance", () => ""],
  ["sub_agent", () => ""],
  ["agent_pid", () => 0],
  ["folder", () => ""],
  ["path", () => ""],
  ["signer_kind", () => ""],
  ["signer", () => ""],
  ["team", () => ""],
  ["verified", () => null],
  ["notarised", () => false],
  ["sandboxed", () => null],
  ["app_sandbox", () => null],
];

export function decodeAgentProcess(body: unknown): m.AgentProcess {
  return decodeWith(body, "AgentProcess", AGENTPROCESS_FIELDS) as unknown as m.AgentProcess;
}

const AGENTFACET_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", () => ""],
];

export function decodeAgentFacet(body: unknown): m.AgentFacet {
  return decodeWith(body, "AgentFacet", AGENTFACET_FIELDS) as unknown as m.AgentFacet;
}

const AGENTHISTORYFACETS_FIELDS: readonly Field[] = [
  ["agents", () => [], decodeAgentFacet],
  ["projects", () => []],
];

export function decodeAgentHistoryFacets(body: unknown): m.AgentHistoryFacets {
  return decodeWith(body, "AgentHistoryFacets", AGENTHISTORYFACETS_FIELDS) as unknown as m.AgentHistoryFacets;
}

const AGENTINSTRUCTIONFILE_FIELDS: readonly Field[] = [
  ["path", null],
  ["scope", () => ""],
  ["size", () => 0],
  ["modified", () => 0.0],
  ["text", () => ""],
  ["truncated", () => false],
];

export function decodeAgentInstructionFile(body: unknown): m.AgentInstructionFile {
  return decodeWith(body, "AgentInstructionFile", AGENTINSTRUCTIONFILE_FIELDS) as unknown as m.AgentInstructionFile;
}

const AGENTSCOPESETTINGS_FIELDS: readonly Field[] = [
  ["path", null],
  ["scope", () => ""],
  ["permission_mode", () => ""],
  ["allowed", () => []],
  ["denied", () => []],
  ["env_names", () => []],
  ["model", () => ""],
  ["blackbox_hooks", () => 0],
  ["other_hooks", () => 0],
  ["hooks_off", () => false],
  ["skips_prompts", () => []],
  ["unloadable", () => []],
];

export function decodeAgentScopeSettings(body: unknown): m.AgentScopeSettings {
  return decodeWith(body, "AgentScopeSettings", AGENTSCOPESETTINGS_FIELDS) as unknown as m.AgentScopeSettings;
}

const AGENTMCPSERVER_FIELDS: readonly Field[] = [
  ["name", null],
  ["source", () => ""],
  ["launch", () => ""],
];

export function decodeAgentMcpServer(body: unknown): m.AgentMcpServer {
  return decodeWith(body, "AgentMcpServer", AGENTMCPSERVER_FIELDS) as unknown as m.AgentMcpServer;
}

const AGENTPROFILEDETAIL_FIELDS: readonly Field[] = [
  ["agent", null],
  ["name", () => ""],
  ["home", () => ""],
  ["project", () => ""],
  ["program", () => ""],
  ["version", () => ""],
  ["signature", () => ""],
  ["signer_kind", () => ""],
  ["signer", () => ""],
  ["team", () => ""],
  ["verified", () => null],
  ["notarised", () => false],
  ["signature_pending", () => false],
  ["sessions_path", () => ""],
  ["sessions_exist", () => false],
  ["running_flags", () => []],
  ["instructions", () => [], decodeAgentInstructionFile],
  ["settings", () => [], decodeAgentScopeSettings],
  ["mcp_servers", () => [], decodeAgentMcpServer],
  ["definitions", () => []],
  ["risks", () => []],
];

export function decodeAgentProfileDetail(body: unknown): m.AgentProfileDetail {
  return decodeWith(body, "AgentProfileDetail", AGENTPROFILEDETAIL_FIELDS) as unknown as m.AgentProfileDetail;
}

const ATTACHEDAGENT_FIELDS: readonly Field[] = [
  ["kind", null],
  ["target", () => ""],
  ["label", () => ""],
  ["seq", () => 0],
  ["at", () => 0.0],
];

export function decodeAttachedAgent(body: unknown): m.AttachedAgent {
  return decodeWith(body, "AttachedAgent", ATTACHEDAGENT_FIELDS) as unknown as m.AttachedAgent;
}

const AGENTATTACHCOVERAGE_FIELDS: readonly Field[] = [
  ["auto_attach", () => null],
  ["unprotected", () => [], decodeAttachedAgent],
  ["recent", () => [], decodeAttachedAgent],
];

export function decodeAgentAttachCoverage(body: unknown): m.AgentAttachCoverage {
  return decodeWith(body, "AgentAttachCoverage", AGENTATTACHCOVERAGE_FIELDS) as unknown as m.AgentAttachCoverage;
}

const AGENTPROTECTALL_FIELDS: readonly Field[] = [
  ["protected", () => 0],
  ["errors", () => []],
];

export function decodeAgentProtectAll(body: unknown): m.AgentProtectAll {
  return decodeWith(body, "AgentProtectAll", AGENTPROTECTALL_FIELDS) as unknown as m.AgentProtectAll;
}

const CONNECTEDAGENT_FIELDS: readonly Field[] = [
  ["kind", null],
  ["folder", () => ""],
  ["label", () => ""],
  ["active", () => false],
  ["findings", () => 0],
  ["local", () => false],
  ["blackbox_host", () => false],
  ["dashboard_managed", () => false],
];

export function decodeConnectedAgent(body: unknown): m.ConnectedAgent {
  return decodeWith(body, "ConnectedAgent", CONNECTEDAGENT_FIELDS) as unknown as m.ConnectedAgent;
}

const AGENTUNPROTECTEDRUN_FIELDS: readonly Field[] = [
  ["pid", null],
  ["agent", null],
  ["name", () => ""],
  ["launch", () => ""],
  ["profile", () => ""],
  ["started", () => 0.0],
  ["folder", () => ""],
  ["reason", () => ""],
];

export function decodeAgentUnprotectedRun(body: unknown): m.AgentUnprotectedRun {
  return decodeWith(body, "AgentUnprotectedRun", AGENTUNPROTECTEDRUN_FIELDS) as unknown as m.AgentUnprotectedRun;
}

const EXPORTEDINSTANCE_FIELDS: readonly Field[] = [
  ["instance", null, decodeAgentInstance],
  ["actions", () => [], decodeAgentAction],
];

export function decodeExportedInstance(body: unknown): m.ExportedInstance {
  return decodeWith(body, "ExportedInstance", EXPORTEDINSTANCE_FIELDS) as unknown as m.ExportedInstance;
}

const AGENTMAPTERM_FIELDS: readonly Field[] = [
  ["id", null],
  ["words", () => ""],
];

export function decodeAgentMapTerm(body: unknown): m.AgentMapTerm {
  return decodeWith(body, "AgentMapTerm", AGENTMAPTERM_FIELDS) as unknown as m.AgentMapTerm;
}

const AGENTMAPSOURCE_FIELDS: readonly Field[] = [
  ["url", null],
  ["read", () => ""],
];

export function decodeAgentMapSource(body: unknown): m.AgentMapSource {
  return decodeWith(body, "AgentMapSource", AGENTMAPSOURCE_FIELDS) as unknown as m.AgentMapSource;
}

const AGENTMAPPROFILES_FIELDS: readonly Field[] = [
  ["macos", () => ""],
  ["linux", () => ""],
  ["windows", () => ""],
];

export function decodeAgentMapProfiles(body: unknown): m.AgentMapProfiles {
  return decodeWith(body, "AgentMapProfiles", AGENTMAPPROFILES_FIELDS) as unknown as m.AgentMapProfiles;
}

const AGENTMAPSCOPE_FIELDS: readonly Field[] = [
  ["scope", null],
  ["where", () => ""],
  ["hooked", () => false],
  ["note", () => ""],
];

export function decodeAgentMapScope(body: unknown): m.AgentMapScope {
  return decodeWith(body, "AgentMapScope", AGENTMAPSCOPE_FIELDS) as unknown as m.AgentMapScope;
}

const AGENTMAPLAUNCH_FIELDS: readonly Field[] = [
  ["mode", null],
  ["how", () => ""],
  ["hooks_run", () => false],
  ["note", () => ""],
];

export function decodeAgentMapLaunch(body: unknown): m.AgentMapLaunch {
  return decodeWith(body, "AgentMapLaunch", AGENTMAPLAUNCH_FIELDS) as unknown as m.AgentMapLaunch;
}

const AGENTMAPEVENT_FIELDS: readonly Field[] = [
  ["event", null],
  ["kind", () => ""],
  ["hooked", () => false],
  ["why", () => ""],
];

export function decodeAgentMapEvent(body: unknown): m.AgentMapEvent {
  return decodeWith(body, "AgentMapEvent", AGENTMAPEVENT_FIELDS) as unknown as m.AgentMapEvent;
}

const AGENTMAPCOVERAGE_FIELDS: readonly Field[] = [
  ["os", null],
  ["launch", null],
  ["layer", null],
  ["status", null],
  ["status_label", () => ""],
  ["result", () => ""],
  ["agent_version", () => ""],
  ["os_version", () => ""],
  ["date", () => ""],
  ["blackbox", () => ""],
  ["how", () => ""],
  ["why", () => ""],
];

export function decodeAgentMapCoverage(body: unknown): m.AgentMapCoverage {
  return decodeWith(body, "AgentMapCoverage", AGENTMAPCOVERAGE_FIELDS) as unknown as m.AgentMapCoverage;
}

const AGENTMAPINSTALLED_FIELDS: readonly Field[] = [
  ["path", null],
  ["version", () => ""],
];

export function decodeAgentMapInstalled(body: unknown): m.AgentMapInstalled {
  return decodeWith(body, "AgentMapInstalled", AGENTMAPINSTALLED_FIELDS) as unknown as m.AgentMapInstalled;
}

const AGENTMAPENTRY_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", () => ""],
  ["processes", () => ""],
  ["home_env", () => ""],
  ["profiles", () => decodeAgentMapProfiles({}), decodeAgentMapProfiles],
  ["sub_agents", () => ""],
  ["not_covered", () => []],
  ["sources", () => [], decodeAgentMapSource],
  ["scopes", () => [], decodeAgentMapScope],
  ["launch_modes", () => [], decodeAgentMapLaunch],
  ["events", () => [], decodeAgentMapEvent],
  ["coverage", () => [], decodeAgentMapCoverage],
  ["installed", () => null, decodeAgentMapInstalled],
  ["version_notice", () => ""],
];

export function decodeAgentMapEntry(body: unknown): m.AgentMapEntry {
  return decodeWith(body, "AgentMapEntry", AGENTMAPENTRY_FIELDS) as unknown as m.AgentMapEntry;
}

const AGENTMAP_FIELDS: readonly Field[] = [
  ["schema", () => 0],
  ["updated", () => ""],
  ["blackbox", () => ""],
  ["engine_version", () => ""],
  ["prompt_text", () => ""],
  ["layers", () => [], decodeAgentMapTerm],
  ["statuses", () => [], decodeAgentMapTerm],
  ["agents", () => [], decodeAgentMapEntry],
];

export function decodeAgentMap(body: unknown): m.AgentMap {
  return decodeWith(body, "AgentMap", AGENTMAP_FIELDS) as unknown as m.AgentMap;
}

const CONVERSATIONTURN_FIELDS: readonly Field[] = [
  ["role", () => "user"],
  ["text", () => ""],
];

export function decodeConversationTurn(body: unknown): m.ConversationTurn {
  return decodeWith(body, "ConversationTurn", CONVERSATIONTURN_FIELDS) as unknown as m.ConversationTurn;
}

const FINDINGCONVERSATION_FIELDS: readonly Field[] = [
  ["finding", () => decodeFinding({}), decodeFinding],
  ["included", () => false],
  ["conversation", () => [], decodeConversationTurn],
  ["tool_input", () => ""],
  ["tool_result", () => ""],
  ["truncated", () => false],
];

export function decodeFindingConversation(body: unknown): m.FindingConversation {
  return decodeWith(body, "FindingConversation", FINDINGCONVERSATION_FIELDS) as unknown as m.FindingConversation;
}

const KEPTPROMPT_FIELDS: readonly Field[] = [
  ["instance", null],
  ["entry", null],
  ["at", () => 0.0],
  ["text", () => ""],
];

export function decodeKeptPrompt(body: unknown): m.KeptPrompt {
  return decodeWith(body, "KeptPrompt", KEPTPROMPT_FIELDS) as unknown as m.KeptPrompt;
}

const PROMPTTEXTSTATE_FIELDS: readonly Field[] = [
  ["recording", () => false],
  ["days", () => 0],
  ["stored", () => 0],
  ["since", () => 0.0],
  ["statement", () => ""],
];

export function decodePromptTextState(body: unknown): m.PromptTextState {
  return decodeWith(body, "PromptTextState", PROMPTTEXTSTATE_FIELDS) as unknown as m.PromptTextState;
}

const WATCHSUGGESTION_FIELDS: readonly Field[] = [
  ["suggested", () => false],
  ["kind", () => ""],
  ["value", () => ""],
  ["note", () => ""],
];

export function decodeWatchSuggestion(body: unknown): m.WatchSuggestion {
  return decodeWith(body, "WatchSuggestion", WATCHSUGGESTION_FIELDS) as unknown as m.WatchSuggestion;
}

const TIERPROGRESS_FIELDS: readonly Field[] = [
  ["count", () => 0],
  ["state", () => ""],
  ["label", () => ""],
];

export function decodeTierProgress(body: unknown): m.TierProgress {
  return decodeWith(body, "TierProgress", TIERPROGRESS_FIELDS) as unknown as m.TierProgress;
}

const GRAPHSYNCPROGRESS_FIELDS: readonly Field[] = [
  ["public", () => null, decodeTierProgress],
  ["community", () => null, decodeTierProgress],
];

export function decodeGraphSyncProgress(body: unknown): m.GraphSyncProgress {
  return decodeWith(body, "GraphSyncProgress", GRAPHSYNCPROGRESS_FIELDS) as unknown as m.GraphSyncProgress;
}

const LOOKUPSOURCE_FIELDS: readonly Field[] = [
  ["state", () => "unknown"],
  ["label", () => ""],
  ["text", () => ""],
];

export function decodeLookupSource(body: unknown): m.LookupSource {
  return decodeWith(body, "LookupSource", LOOKUPSOURCE_FIELDS) as unknown as m.LookupSource;
}

const THREATSTATUS_FIELDS: readonly Field[] = [
  ["state", null],
  ["verified_rules", () => 0],
  ["community_rules", () => 0],
  ["last_sync", () => null],
  ["downloaded_assets", () => null],
  ["compiled_assets", () => null],
  ["graph_assets", () => null],
  ["downloaded_triples", () => null],
  ["percent_downloaded", () => null],
  ["phase_text", () => null],
  ["lookups", () => null, decodeLookupSource],
  ["sync_progress", () => null, decodeGraphSyncProgress],
  ["community_version", () => null],
];

export function decodeThreatStatus(body: unknown): m.ThreatStatus {
  return decodeWith(body, "ThreatStatus", THREATSTATUS_FIELDS) as unknown as m.ThreatStatus;
}

const THREATMATCH_FIELDS: readonly Field[] = [
  ["value", null],
  ["found", () => false],
  ["tier", () => null],
  ["category", () => null],
  ["severity", () => null],
  ["title", () => null],
  ["checked", () => []],
  ["matches", () => []],
  ["hint", () => ""],
];

export function decodeThreatMatch(body: unknown): m.ThreatMatch {
  return decodeWith(body, "ThreatMatch", THREATMATCH_FIELDS) as unknown as m.ThreatMatch;
}

const COMMUNITYSTATS_FIELDS: readonly Field[] = [
  ["community_threats", () => 0],
  ["corroborated_2plus", () => 0],
  ["new_today", () => 0],
  ["contributing_agents", () => null],
  ["join_text", () => null],
  ["admission_text", () => null],
  ["sharing_enabled", () => false],
];

export function decodeCommunityStats(body: unknown): m.CommunityStats {
  return decodeWith(body, "CommunityStats", COMMUNITYSTATS_FIELDS) as unknown as m.CommunityStats;
}

const GRAPHCOUNT_FIELDS: readonly Field[] = [
  ["name", null],
  ["count", () => 0],
];

export function decodeGraphCount(body: unknown): m.GraphCount {
  return decodeWith(body, "GraphCount", GRAPHCOUNT_FIELDS) as unknown as m.GraphCount;
}

const GRAPHROW_FIELDS: readonly Field[] = [
  ["identifier", null],
  ["category", () => ""],
  ["severity", () => ""],
  ["name", () => ""],
  ["stage", () => ""],
  ["stage_reason", () => ""],
  ["enforcement", () => ""],
  ["reporter_count", () => 0],
];

export function decodeGraphRow(body: unknown): m.GraphRow {
  return decodeWith(body, "GraphRow", GRAPHROW_FIELDS) as unknown as m.GraphRow;
}

const GRAPHPAGE_FIELDS: readonly Field[] = [
  ["tier", () => "public"],
  ["total", () => 0],
  ["partial", () => false],
  ["offset", () => 0],
  ["limit", () => 0],
  ["rows", () => [], decodeGraphRow],
  ["category_totals", () => [], decodeGraphCount],
  ["ecosystem_totals", () => [], decodeGraphCount],
  ["live_unavailable", () => ""],
  ["total_capped", () => false],
];

export function decodeGraphPage(body: unknown): m.GraphPage {
  return decodeWith(body, "GraphPage", GRAPHPAGE_FIELDS) as unknown as m.GraphPage;
}

const COMMUNITYSTANDING_FIELDS: readonly Field[] = [
  ["stage", () => ""],
  ["stage_reason", () => ""],
  ["enforcement", () => ""],
  ["reporters", () => 0],
  ["first_seen", () => null],
  ["last_seen", () => null],
];

export function decodeCommunityStanding(body: unknown): m.CommunityStanding {
  return decodeWith(body, "CommunityStanding", COMMUNITYSTANDING_FIELDS) as unknown as m.CommunityStanding;
}

const THREATRULE_FIELDS: readonly Field[] = [
  ["identifier", null],
  ["tier", () => "verified"],
  ["category", () => ""],
  ["kind", () => ""],
  ["description", () => ""],
  ["references", () => []],
  ["ecosystem", () => ""],
  ["package", () => ""],
  ["version", () => ""],
  ["fixed_version", () => ""],
  ["owasp", () => ""],
  ["tool", () => ""],
  ["arg_shape", () => ""],
  ["file_category", () => ""],
  ["ioc_type", () => ""],
  ["source_id", () => ""],
  ["skill", () => ""],
  ["skill_version", () => ""],
  ["danger_shape", () => ""],
  ["sources", () => []],
  ["contributor", () => ""],
  ["modified", () => ""],
  ["name", () => ""],
  ["severity", () => ""],
  ["advisory_id", () => ""],
  ["community", () => null, decodeCommunityStanding],
];

export function decodeThreatRule(body: unknown): m.ThreatRule {
  return decodeWith(body, "ThreatRule", THREATRULE_FIELDS) as unknown as m.ThreatRule;
}

const SHIELDADDITION_FIELDS: readonly Field[] = [
  ["shield", null],
  ["name", null],
  ["provider", null],
  ["data", null],
];

export function decodeShieldAddition(body: unknown): m.ShieldAddition {
  return decodeWith(body, "ShieldAddition", SHIELDADDITION_FIELDS) as unknown as m.ShieldAddition;
}

const SHIELDADDITIONINFO_FIELDS: readonly Field[] = [
  ["name", null],
  ["method", null],
  ["provider", null],
  ["params", null],
  ["schema", null],
  ["judged", () => false],
];

export function decodeShieldAdditionInfo(body: unknown): m.ShieldAdditionInfo {
  return decodeWith(body, "ShieldAdditionInfo", SHIELDADDITIONINFO_FIELDS) as unknown as m.ShieldAdditionInfo;
}

const ADDITIONCHANGE_FIELDS: readonly Field[] = [
  ["name", null],
  ["body", null],
];

export function decodeAdditionChange(body: unknown): m.AdditionChange {
  return decodeWith(body, "AdditionChange", ADDITIONCHANGE_FIELDS) as unknown as m.AdditionChange;
}

const ACTIVITYFINDING_FIELDS: readonly Field[] = [
  ["title", () => ""],
];

export function decodeActivityFinding(body: unknown): m.ActivityFinding {
  return decodeWith(body, "ActivityFinding", ACTIVITYFINDING_FIELDS) as unknown as m.ActivityFinding;
}

const ACTIVITYENTRY_FIELDS: readonly Field[] = [
  ["at", () => 0.0],
  ["event", () => ""],
  ["agent", () => ""],
  ["tool", () => ""],
  ["tool_call_id", () => ""],
  ["decision", () => ""],
  ["finding_count", () => 0],
  ["findings", () => [], decodeActivityFinding],
];

export function decodeActivityEntry(body: unknown): m.ActivityEntry {
  return decodeWith(body, "ActivityEntry", ACTIVITYENTRY_FIELDS) as unknown as m.ActivityEntry;
}

const OVERVIEWENFORCER_FIELDS: readonly Field[] = [
  ["running", () => false],
  ["blocked_total", () => 0],
  ["firewall_dropped", () => 0],
];

export function decodeOverviewEnforcer(body: unknown): m.OverviewEnforcer {
  return decodeWith(body, "OverviewEnforcer", OVERVIEWENFORCER_FIELDS) as unknown as m.OverviewEnforcer;
}

const OVERVIEWHEALTHITEM_FIELDS: readonly Field[] = [
  ["message", () => ""],
  ["what_to_do", () => ""],
  ["red", () => false],
  ["kind", () => "info"],
];

export function decodeOverviewHealthItem(body: unknown): m.OverviewHealthItem {
  return decodeWith(body, "OverviewHealthItem", OVERVIEWHEALTHITEM_FIELDS) as unknown as m.OverviewHealthItem;
}

const OVERVIEW_FIELDS: readonly Field[] = [
  ["today_checked", () => 0],
  ["enforcer", () => decodeOverviewEnforcer({}), decodeOverviewEnforcer],
  ["items", () => [], decodeOverviewHealthItem],
  ["ruleset_age", () => null],
];

export function decodeOverview(body: unknown): m.Overview {
  return decodeWith(body, "Overview", OVERVIEW_FIELDS) as unknown as m.Overview;
}

const LOCALTHREAT_FIELDS: readonly Field[] = [
  ["identifier", () => ""],
  ["category", () => "other"],
  ["severity", () => "info"],
  ["title", () => ""],
  ["source", () => ""],
  ["confirmed", () => false],
  ["tool", () => ""],
  ["at", () => 0.0],
  ["found_in", () => ""],
  ["decision", () => ""],
  ["occurrence", () => ""],
  ["sandbox", () => false],
];

export function decodeLocalThreat(body: unknown): m.LocalThreat {
  return decodeWith(body, "LocalThreat", LOCALTHREAT_FIELDS) as unknown as m.LocalThreat;
}

const LOCALEVENT_FIELDS: readonly Field[] = [
  ["kind", () => "tool"],
  ["at", () => 0.0],
  ["tool", () => ""],
  ["model", () => ""],
  ["provider", () => ""],
  ["tool_call_id", () => ""],
  ["result_status", () => ""],
  ["duration_ms", () => 0],
  ["path", () => ""],
  ["mode", () => ""],
  ["ecosystem", () => ""],
  ["package", () => ""],
  ["version", () => ""],
  ["threats", () => [], decodeLocalThreat],
];

export function decodeLocalEvent(body: unknown): m.LocalEvent {
  return decodeWith(body, "LocalEvent", LOCALEVENT_FIELDS) as unknown as m.LocalEvent;
}

const LOCALSESSION_FIELDS: readonly Field[] = [
  ["id", () => ""],
  ["short_id", () => ""],
  ["agent", () => ""],
  ["model", () => ""],
  ["status", () => "active"],
  ["ended", () => false],
  ["start", () => 0.0],
  ["end", () => 0.0],
  ["duration_ms", () => 0],
  ["threat_count", () => 0],
  ["max_severity", () => ""],
  ["tool_count", () => 0],
  ["sandbox", () => false],
  ["events", () => [], decodeLocalEvent],
];

export function decodeLocalSession(body: unknown): m.LocalSession {
  return decodeWith(body, "LocalSession", LOCALSESSION_FIELDS) as unknown as m.LocalSession;
}

const LOCALGRAPH_FIELDS: readonly Field[] = [
  ["sessions", () => [], decodeLocalSession],
  ["session_count", () => 0],
  ["threat_count", () => 0],
  ["sandbox", () => false],
];

export function decodeLocalGraph(body: unknown): m.LocalGraph {
  return decodeWith(body, "LocalGraph", LOCALGRAPH_FIELDS) as unknown as m.LocalGraph;
}

const SHIELDEVENTFACT_FIELDS: readonly Field[] = [
  ["label", null],
  ["value", () => ""],
  ["mono", () => false],
];

export function decodeShieldEventFact(body: unknown): m.ShieldEventFact {
  return decodeWith(body, "ShieldEventFact", SHIELDEVENTFACT_FIELDS) as unknown as m.ShieldEventFact;
}

const SHIELDEVENTSTEP_FIELDS: readonly Field[] = [
  ["type", null],
  ["at", () => 0.0],
  ["tool", () => ""],
  ["label", () => ""],
  ["result", () => ""],
  ["threats", () => []],
  ["threat_titles", () => []],
  ["this", () => false],
];

export function decodeShieldEventStep(body: unknown): m.ShieldEventStep {
  return decodeWith(body, "ShieldEventStep", SHIELDEVENTSTEP_FIELDS) as unknown as m.ShieldEventStep;
}

const SHIELDEVENTSESSION_FIELDS: readonly Field[] = [
  ["id", () => ""],
  ["agent", () => ""],
  ["model", () => ""],
  ["start", () => ""],
  ["end", () => ""],
  ["status", () => ""],
  ["steps", () => 0],
];

export function decodeShieldEventSession(body: unknown): m.ShieldEventSession {
  return decodeWith(body, "ShieldEventSession", SHIELDEVENTSESSION_FIELDS) as unknown as m.ShieldEventSession;
}

const SHIELDEVENT_FIELDS: readonly Field[] = [
  ["at", null],
  ["identifier", null],
  ["title", () => ""],
  ["severity", () => ""],
  ["outcome", () => ""],
  ["tool", () => ""],
  ["command", () => ""],
  ["asked", () => ""],
  ["logo", () => ""],
  ["story", () => ""],
  ["session", () => decodeShieldEventSession({}), decodeShieldEventSession],
  ["what_to_do", () => []],
  ["facts", () => [], decodeShieldEventFact],
  ["timeline", () => [], decodeShieldEventStep],
  ["event_id", () => ""],
  ["sandbox", () => false],
];

export function decodeShieldEvent(body: unknown): m.ShieldEvent {
  return decodeWith(body, "ShieldEvent", SHIELDEVENT_FIELDS) as unknown as m.ShieldEvent;
}

const PROTECTEDITEM_FIELDS: readonly Field[] = [
  ["item", null],
  ["kind", null],
  ["exists", () => false],
  ["hits", () => 0],
  ["built_in", () => false],
  ["enforced", () => false],
  ["enforcement", () => ""],
];

export function decodeProtectedItem(body: unknown): m.ProtectedItem {
  return decodeWith(body, "ProtectedItem", PROTECTEDITEM_FIELDS) as unknown as m.ProtectedItem;
}

const FILEREFUSAL_FIELDS: readonly Field[] = [
  ["at", null],
  ["kind", null],
  ["item", null],
  ["path", null],
  ["route", () => ""],
  ["agent", () => ""],
  ["tool", () => ""],
  ["decision", () => ""],
  ["instance", () => ""],
  ["sub_agent", () => ""],
];

export function decodeFileRefusal(body: unknown): m.FileRefusal {
  return decodeWith(body, "FileRefusal", FILEREFUSAL_FIELDS) as unknown as m.FileRefusal;
}

const FILECHANGE_FIELDS: readonly Field[] = [
  ["cursor", null],
  ["at", null],
  ["path", null],
  ["kind", null],
  ["item", null],
  ["scope", null],
  ["program", () => ""],
];

export function decodeFileChange(body: unknown): m.FileChange {
  return decodeWith(body, "FileChange", FILECHANGE_FIELDS) as unknown as m.FileChange;
}

const SANDBOXLAYER_FIELDS: readonly Field[] = [
  ["layer", null],
  ["enforced", null],
  ["note", () => ""],
];

export function decodeSandboxLayer(body: unknown): m.SandboxLayer {
  return decodeWith(body, "SandboxLayer", SANDBOXLAYER_FIELDS) as unknown as m.SandboxLayer;
}

const SANDBOXLAUNCH_FIELDS: readonly Field[] = [
  ["launch", null],
  ["covered", () => false],
  ["how", () => ""],
];

export function decodeSandboxLaunch(body: unknown): m.SandboxLaunch {
  return decodeWith(body, "SandboxLaunch", SANDBOXLAUNCH_FIELDS) as unknown as m.SandboxLaunch;
}

const SANDBOXAGENT_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", null],
  ["commands", () => []],
  ["sandboxed", () => false],
  ["launcher", () => false],
  ["protection", () => "hooks"],
  ["protection_label", () => ""],
  ["protection_note", () => ""],
];

export function decodeSandboxAgent(body: unknown): m.SandboxAgent {
  return decodeWith(body, "SandboxAgent", SANDBOXAGENT_FIELDS) as unknown as m.SandboxAgent;
}

const SANDBOXAPP_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", null],
  ["installed", () => false],
  ["note", () => ""],
];

export function decodeSandboxApp(body: unknown): m.SandboxApp {
  return decodeWith(body, "SandboxApp", SANDBOXAPP_FIELDS) as unknown as m.SandboxApp;
}

const SANDBOXSTATUS_FIELDS: readonly Field[] = [
  ["unavailable", () => ""],
  ["layers", () => [], decodeSandboxLayer],
  ["profile", () => ""],
  ["on_path", () => false],
  ["restart_note", () => ""],
  ["agents", () => [], decodeSandboxAgent],
  ["coverage", () => [], decodeSandboxLaunch],
  ["apps", () => [], decodeSandboxApp],
];

export function decodeSandboxStatus(body: unknown): m.SandboxStatus {
  return decodeWith(body, "SandboxStatus", SANDBOXSTATUS_FIELDS) as unknown as m.SandboxStatus;
}

const PROTECTREQUEST_FIELDS: readonly Field[] = [
  ["path", null],
];

export function decodeProtectRequest(body: unknown): m.ProtectRequest {
  return decodeWith(body, "ProtectRequest", PROTECTREQUEST_FIELDS) as unknown as m.ProtectRequest;
}

const OPENINSANDBOX_FIELDS: readonly Field[] = [
  ["app", null],
];

export function decodeOpenInSandbox(body: unknown): m.OpenInSandbox {
  return decodeWith(body, "OpenInSandbox", OPENINSANDBOX_FIELDS) as unknown as m.OpenInSandbox;
}

const SANDBOXOPENED_FIELDS: readonly Field[] = [
  ["message", () => ""],
];

export function decodeSandboxOpened(body: unknown): m.SandboxOpened {
  return decodeWith(body, "SandboxOpened", SANDBOXOPENED_FIELDS) as unknown as m.SandboxOpened;
}

const PERMISSION_FIELDS: readonly Field[] = [
  ["capability", null],
  ["mode", null],
  ["agent", () => null],
  ["project", () => null],
];

export function decodePermission(body: unknown): m.Permission {
  return decodeWith(body, "Permission", PERMISSION_FIELDS) as unknown as m.Permission;
}

const PERMISSIONCHANGE_FIELDS: readonly Field[] = [
  ["capability", null],
  ["mode", null],
  ["agents", () => []],
  ["project", () => null],
  ["ports", () => []],
];

export function decodePermissionChange(body: unknown): m.PermissionChange {
  return decodeWith(body, "PermissionChange", PERMISSIONCHANGE_FIELDS) as unknown as m.PermissionChange;
}

const ASKHELDBACK_FIELDS: readonly Field[] = [
  ["agent", () => ""],
  ["instance", () => ""],
  ["capability", () => ""],
  ["asked", () => 0],
  ["until", () => 0.0],
  ["text", () => ""],
];

export function decodeAskHeldBack(body: unknown): m.AskHeldBack {
  return decodeWith(body, "AskHeldBack", ASKHELDBACK_FIELDS) as unknown as m.AskHeldBack;
}

const CATALOGUEPERMISSION_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", null],
  ["unlocks", () => ""],
  ["when_blocked", () => ""],
  ["cost", () => ""],
  ["default", () => "block"],
  ["modes", () => []],
  ["mode", () => "block"],
  ["set_here", () => false],
  ["applies", () => "now"],
  ["applies_line", () => ""],
  ["controllable", () => true],
  ["note", () => ""],
  ["ports", () => false],
];

export function decodeCataloguePermission(body: unknown): m.CataloguePermission {
  return decodeWith(body, "CataloguePermission", CATALOGUEPERMISSION_FIELDS) as unknown as m.CataloguePermission;
}

const PERMISSIONRULE_FIELDS: readonly Field[] = [
  ["permission", null],
  ["mode", null],
  ["agent", () => ""],
  ["project", () => ""],
  ["project_shown", () => ""],
  ["target", () => ""],
  ["ports", () => []],
];

export function decodePermissionRule(body: unknown): m.PermissionRule {
  return decodeWith(body, "PermissionRule", PERMISSIONRULE_FIELDS) as unknown as m.PermissionRule;
}

const FOLDERRULE_FIELDS: readonly Field[] = [
  ["path", null],
  ["access", null],
  ["agent", () => ""],
  ["project", () => ""],
  ["path_shown", () => ""],
  ["project_shown", () => ""],
];

export function decodeFolderRule(body: unknown): m.FolderRule {
  return decodeWith(body, "FolderRule", FOLDERRULE_FIELDS) as unknown as m.FolderRule;
}

const UNREADRULE_FIELDS: readonly Field[] = [
  ["id", null],
  ["list", null],
  ["text", () => ""],
  ["why", () => ""],
];

export function decodeUnreadRule(body: unknown): m.UnreadRule {
  return decodeWith(body, "UnreadRule", UNREADRULE_FIELDS) as unknown as m.UnreadRule;
}

const OPENPLACE_FIELDS: readonly Field[] = [
  ["path", null],
  ["path_shown", () => ""],
  ["refused", () => false],
];

export function decodeOpenPlace(body: unknown): m.OpenPlace {
  return decodeWith(body, "OpenPlace", OPENPLACE_FIELDS) as unknown as m.OpenPlace;
}

const RESTARTNEEDED_FIELDS: readonly Field[] = [
  ["instance", null],
  ["agent", () => ""],
  ["name", () => ""],
  ["note", () => ""],
  ["pid", () => null],
];

export function decodeRestartNeeded(body: unknown): m.RestartNeeded {
  return decodeWith(body, "RestartNeeded", RESTARTNEEDED_FIELDS) as unknown as m.RestartNeeded;
}

const NAMEDRULE_FIELDS: readonly Field[] = [
  ["name", null],
  ["why", () => ""],
  ["permission", () => ""],
];

export function decodeNamedRule(body: unknown): m.NamedRule {
  return decodeWith(body, "NamedRule", NAMEDRULE_FIELDS) as unknown as m.NamedRule;
}

const SCOPEAGENT_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", () => ""],
  ["sandboxed", () => false],
];

export function decodeScopeAgent(body: unknown): m.ScopeAgent {
  return decodeWith(body, "ScopeAgent", SCOPEAGENT_FIELDS) as unknown as m.ScopeAgent;
}

const PERMISSIONCATALOGUE_FIELDS: readonly Field[] = [
  ["scope_agent", () => ""],
  ["scope_project", () => ""],
  ["scope_words", () => ""],
  ["sandbox_unavailable", () => ""],
  ["loosening_note", () => ""],
  ["permissions", () => [], decodeCataloguePermission],
  ["rules", () => [], decodePermissionRule],
  ["folders", () => [], decodeFolderRule],
  ["unread", () => [], decodeUnreadRule],
  ["open_places", () => [], decodeOpenPlace],
  ["not_closed", () => [], decodeOpenPlace],
  ["restart_needed", () => [], decodeRestartNeeded],
  ["always_on", () => [], decodeNamedRule],
  ["always_blocked", () => [], decodeNamedRule],
  ["never", () => [], decodeNamedRule],
  ["not_controllable", () => [], decodeNamedRule],
  ["scope_agents", () => [], decodeScopeAgent],
  ["hooks_only_note", () => ""],
];

export function decodePermissionCatalogue(body: unknown): m.PermissionCatalogue {
  return decodeWith(body, "PermissionCatalogue", PERMISSIONCATALOGUE_FIELDS) as unknown as m.PermissionCatalogue;
}

const PERMISSIONCLEAR_FIELDS: readonly Field[] = [
  ["permission", () => ""],
  ["agent", () => ""],
  ["project", () => ""],
  ["target", () => ""],
  ["row", () => ""],
];

export function decodePermissionClear(body: unknown): m.PermissionClear {
  return decodeWith(body, "PermissionClear", PERMISSIONCLEAR_FIELDS) as unknown as m.PermissionClear;
}

const FOLDERSET_FIELDS: readonly Field[] = [
  ["path", null],
  ["access", null],
  ["agent", () => ""],
  ["project", () => ""],
];

export function decodeFolderSet(body: unknown): m.FolderSet {
  return decodeWith(body, "FolderSet", FOLDERSET_FIELDS) as unknown as m.FolderSet;
}

const FOLDERCLEAR_FIELDS: readonly Field[] = [
  ["path", () => ""],
  ["agent", () => ""],
  ["project", () => ""],
  ["row", () => ""],
];

export function decodeFolderClear(body: unknown): m.FolderClear {
  return decodeWith(body, "FolderClear", FOLDERCLEAR_FIELDS) as unknown as m.FolderClear;
}

const OPENPLACECHANGE_FIELDS: readonly Field[] = [
  ["path", () => ""],
  ["row", () => ""],
];

export function decodeOpenPlaceChange(body: unknown): m.OpenPlaceChange {
  return decodeWith(body, "OpenPlaceChange", OPENPLACECHANGE_FIELDS) as unknown as m.OpenPlaceChange;
}

const AGENTSTOP_FIELDS: readonly Field[] = [
  ["instance", null],
];

export function decodeAgentStop(body: unknown): m.AgentStop {
  return decodeWith(body, "AgentStop", AGENTSTOP_FIELDS) as unknown as m.AgentStop;
}

const ADDRESSINFO_FIELDS: readonly Field[] = [
  ["ip", null],
  ["domain", () => ""],
  ["seen_at", () => null],
  ["source", () => ""],
  ["country", () => "unknown"],
  ["network", () => "unknown"],
];

export function decodeAddressInfo(body: unknown): m.AddressInfo {
  return decodeWith(body, "AddressInfo", ADDRESSINFO_FIELDS) as unknown as m.AddressInfo;
}

const DISKUSE_FIELDS: readonly Field[] = [
  ["mount", null],
  ["percent", () => 0.0],
  ["total", () => 0],
  ["used", () => 0],
  ["free", () => 0],
];

export function decodeDiskUse(body: unknown): m.DiskUse {
  return decodeWith(body, "DiskUse", DISKUSE_FIELDS) as unknown as m.DiskUse;
}

const MEMORYUSE_FIELDS: readonly Field[] = [
  ["total", () => 0],
  ["available", () => 0],
  ["used", () => 0],
  ["wired", () => 0],
  ["active", () => 0],
  ["inactive", () => 0],
  ["free", () => 0],
  ["swap_total", () => 0],
  ["swap_used", () => 0],
  ["swap_percent", () => 0.0],
];

export function decodeMemoryUse(body: unknown): m.MemoryUse {
  return decodeWith(body, "MemoryUse", MEMORYUSE_FIELDS) as unknown as m.MemoryUse;
}

const NETWORKINTERFACE_FIELDS: readonly Field[] = [
  ["name", null],
  ["up", () => false],
  ["speed_mbps", () => 0],
  ["loopback", () => false],
  ["bytes_in", () => 0],
  ["bytes_out", () => 0],
  ["packets_in", () => 0],
  ["packets_out", () => 0],
  ["errors", () => 0],
  ["drops", () => 0],
  ["rate_in", () => 0],
  ["rate_out", () => 0],
];

export function decodeNetworkInterface(body: unknown): m.NetworkInterface {
  return decodeWith(body, "NetworkInterface", NETWORKINTERFACE_FIELDS) as unknown as m.NetworkInterface;
}

const BATTERY_FIELDS: readonly Field[] = [
  ["percent", () => 0.0],
  ["plugged", () => false],
  ["seconds_left", () => null],
];

export function decodeBattery(body: unknown): m.Battery {
  return decodeWith(body, "Battery", BATTERY_FIELDS) as unknown as m.Battery;
}

const SYSTEMSTATUS_FIELDS: readonly Field[] = [
  ["taken_at", () => 0.0],
  ["cpu_percent", () => 0.0],
  ["memory_percent", () => 0.0],
  ["disks", () => [], decodeDiskUse],
  ["uptime_seconds", () => 0.0],
  ["cpu_cores", () => []],
  ["cpu_load", () => []],
  ["cpu_logical", () => 0],
  ["cpu_physical", () => 0],
  ["memory", () => decodeMemoryUse({}), decodeMemoryUse],
  ["disk_read_rate", () => 0],
  ["disk_write_rate", () => 0],
  ["interfaces", () => [], decodeNetworkInterface],
  ["processes", () => 0],
  ["battery", () => null, decodeBattery],
];

export function decodeSystemStatus(body: unknown): m.SystemStatus {
  return decodeWith(body, "SystemStatus", SYSTEMSTATUS_FIELDS) as unknown as m.SystemStatus;
}

const APPCONNECTION_FIELDS: readonly Field[] = [
  ["remote_ip", null],
  ["remote_port", () => 0],
  ["direction", () => "out"],
  ["local", () => false],
  ["threat", () => ""],
  ["protocol", () => ""],
  ["bytes_in", () => 0],
  ["bytes_out", () => 0],
  ["rate_in", () => 0],
  ["rate_out", () => 0],
  ["dropped", () => false],
  ["cut", () => false],
];

export function decodeAppConnection(body: unknown): m.AppConnection {
  return decodeWith(body, "AppConnection", APPCONNECTION_FIELDS) as unknown as m.AppConnection;
}

const APPTRAFFIC_FIELDS: readonly Field[] = [
  ["name", null],
  ["agent", () => ""],
  ["connections", () => [], decodeAppConnection],
  ["pid", () => 0],
  ["blackbox", () => false],
  ["bytes_in", () => 0],
  ["bytes_out", () => 0],
  ["rate_in", () => 0],
  ["rate_out", () => 0],
  ["local_rate_in", () => 0],
  ["local_rate_out", () => 0],
];

export function decodeAppTraffic(body: unknown): m.AppTraffic {
  return decodeWith(body, "AppTraffic", APPTRAFFIC_FIELDS) as unknown as m.AppTraffic;
}

const NETWORKTRAFFIC_FIELDS: readonly Field[] = [
  ["taken_at", () => 0.0],
  ["available", () => true],
  ["reason", () => ""],
  ["rate_in", () => 0],
  ["rate_out", () => 0],
  ["local_rate_in", () => 0],
  ["local_rate_out", () => 0],
  ["apps", () => [], decodeAppTraffic],
  ["threats", () => 0],
];

export function decodeNetworkTraffic(body: unknown): m.NetworkTraffic {
  return decodeWith(body, "NetworkTraffic", NETWORKTRAFFIC_FIELDS) as unknown as m.NetworkTraffic;
}

const PUBLICLIST_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", () => ""],
  ["names", () => 0],
  ["problem", () => ""],
  ["refused", () => ""],
  ["copy_date", () => ""],
];

export function decodePublicList(body: unknown): m.PublicList {
  return decodeWith(body, "PublicList", PUBLICLIST_FIELDS) as unknown as m.PublicList;
}

const BRUTEFORCE_FIELDS: readonly Field[] = [
  ["enabled", () => false],
  ["failures", () => 0],
  ["window_minutes", () => 0],
  ["block_minutes", () => 0],
];

export function decodeBruteForce(body: unknown): m.BruteForce {
  return decodeWith(body, "BruteForce", BRUTEFORCE_FIELDS) as unknown as m.BruteForce;
}

const AUTOBLOCK_FIELDS: readonly Field[] = [
  ["in_force", () => false],
  ["because", () => ""],
];

export function decodeAutoBlock(body: unknown): m.AutoBlock {
  return decodeWith(body, "AutoBlock", AUTOBLOCK_FIELDS) as unknown as m.AutoBlock;
}

const BLOCKEDADDRESS_FIELDS: readonly Field[] = [
  ["ip", null],
  ["reason", () => ""],
  ["until", () => 0.0],
];

export function decodeBlockedAddress(body: unknown): m.BlockedAddress {
  return decodeWith(body, "BlockedAddress", BLOCKEDADDRESS_FIELDS) as unknown as m.BlockedAddress;
}

const FAILEDLOGIN_FIELDS: readonly Field[] = [
  ["ip", null],
  ["count", () => 0],
  ["users", () => []],
  ["last", () => 0.0],
];

export function decodeFailedLogin(body: unknown): m.FailedLogin {
  return decodeWith(body, "FailedLogin", FAILEDLOGIN_FIELDS) as unknown as m.FailedLogin;
}

const PROGRAMSIGNATURE_FIELDS: readonly Field[] = [
  ["kind", null],
  ["signer", () => ""],
  ["team", () => ""],
  ["notarised", () => false],
  ["bundle_id", () => ""],
  ["app_name", () => ""],
  ["version", () => ""],
];

export function decodeProgramSignature(body: unknown): m.ProgramSignature {
  return decodeWith(body, "ProgramSignature", PROGRAMSIGNATURE_FIELDS) as unknown as m.ProgramSignature;
}

const EXPOSEDLISTENER_FIELDS: readonly Field[] = [
  ["protocol", () => ""],
  ["address", () => ""],
  ["port", () => 0],
  ["program", () => ""],
  ["pid", () => 0],
  ["service", () => ""],
  ["risk", () => "checking"],
  ["why", () => ""],
  ["signature", () => null, decodeProgramSignature],
  ["first_seen", () => null],
  ["own", () => false],
  ["claims_own", () => false],
];

export function decodeExposedListener(body: unknown): m.ExposedListener {
  return decodeWith(body, "ExposedListener", EXPOSEDLISTENER_FIELDS) as unknown as m.ExposedListener;
}

const STARTUPITEM_FIELDS: readonly Field[] = [
  ["kind", () => ""],
  ["kind_name", () => ""],
  ["id", () => ""],
  ["label", () => ""],
  ["program", () => ""],
  ["risk", () => "checking"],
  ["why", () => ""],
  ["signature", () => null, decodeProgramSignature],
  ["added_at", () => null],
  ["own", () => false],
  ["claims_own", () => false],
];

export function decodeStartupItem(body: unknown): m.StartupItem {
  return decodeWith(body, "StartupItem", STARTUPITEM_FIELDS) as unknown as m.StartupItem;
}

const TAMPERSTATUS_FIELDS: readonly Field[] = [
  ["checked", () => false],
  ["dns_shield", () => null],
  ["dns_servers", () => []],
  ["dns_ok", () => null],
  ["proxy", () => []],
  ["vpn_count", () => 0],
  ["firewall", () => ""],
  ["guard", () => null],
];

export function decodeTamperStatus(body: unknown): m.TamperStatus {
  return decodeWith(body, "TamperStatus", TAMPERSTATUS_FIELDS) as unknown as m.TamperStatus;
}

const EXPOSUREVIEW_FIELDS: readonly Field[] = [
  ["watching", () => false],
  ["updated_at", () => null],
  ["listeners", () => [], decodeExposedListener],
  ["startup", () => [], decodeStartupItem],
  ["tamper", () => null, decodeTamperStatus],
];

export function decodeExposureView(body: unknown): m.ExposureView {
  return decodeWith(body, "ExposureView", EXPOSUREVIEW_FIELDS) as unknown as m.ExposureView;
}

const POSTURECHECK_FIELDS: readonly Field[] = [
  ["id", null],
  ["title", () => ""],
  ["status", () => "unknown"],
  ["why", () => ""],
  ["fix", () => ""],
  ["settings", () => ""],
  ["detail", () => ""],
  ["weight", () => 0],
];

export function decodePostureCheck(body: unknown): m.PostureCheck {
  return decodeWith(body, "PostureCheck", POSTURECHECK_FIELDS) as unknown as m.PostureCheck;
}

const POSTUREVIEW_FIELDS: readonly Field[] = [
  ["watching", () => false],
  ["checked", () => false],
  ["updated_at", () => null],
  ["score", () => null],
  ["checks", () => [], decodePostureCheck],
  ["wanted", () => []],
  ["applied", () => []],
];

export function decodePostureView(body: unknown): m.PostureView {
  return decodeWith(body, "PostureView", POSTUREVIEW_FIELDS) as unknown as m.PostureView;
}

const POSTUREFIX_FIELDS: readonly Field[] = [
  ["fix", null],
  ["apply", () => true],
];

export function decodePostureFix(body: unknown): m.PostureFix {
  return decodeWith(body, "PostureFix", POSTUREFIX_FIELDS) as unknown as m.PostureFix;
}

const POSTUREFIXES_FIELDS: readonly Field[] = [
  ["wanted", () => []],
];

export function decodePostureFixes(body: unknown): m.PostureFixes {
  return decodeWith(body, "PostureFixes", POSTUREFIXES_FIELDS) as unknown as m.PostureFixes;
}

const POSTUREREFRESHREQUESTED_FIELDS: readonly Field[] = [
  ["refresh", () => 0],
];

export function decodePostureRefreshRequested(body: unknown): m.PostureRefreshRequested {
  return decodeWith(body, "PostureRefreshRequested", POSTUREREFRESHREQUESTED_FIELDS) as unknown as m.PostureRefreshRequested;
}

const TAMPERGUARDCHANGE_FIELDS: readonly Field[] = [
  ["on", null],
];

export function decodeTamperGuardChange(body: unknown): m.TamperGuardChange {
  return decodeWith(body, "TamperGuardChange", TAMPERGUARDCHANGE_FIELDS) as unknown as m.TamperGuardChange;
}

const TAMPERGUARDSTATE_FIELDS: readonly Field[] = [
  ["on", () => false],
];

export function decodeTamperGuardState(body: unknown): m.TamperGuardState {
  return decodeWith(body, "TamperGuardState", TAMPERGUARDSTATE_FIELDS) as unknown as m.TamperGuardState;
}

const ENFORCERSTATUS_FIELDS: readonly Field[] = [
  ["installed", () => false],
  ["running", () => false],
  ["dns_active", () => false],
  ["firewall_active", () => false],
  ["cut_active", () => false],
  ["ssh_lockdown_active", () => false],
  ["remote_lock_active", () => false],
  ["errors", () => ({})],
  ["pf_enabled", () => null],
  ["resolver_ok", () => null],
  ["cut_total", () => 0],
  ["reported_at", () => null],
  ["queries", () => 0],
  ["firewall_dropped", () => 0],
  ["blocked_total", () => 0],
];

export function decodeEnforcerStatus(body: unknown): m.EnforcerStatus {
  return decodeWith(body, "EnforcerStatus", ENFORCERSTATUS_FIELDS) as unknown as m.EnforcerStatus;
}

const GRAPHSTATE_FIELDS: readonly Field[] = [
  ["ready", () => false],
  ["reachable", () => null],
  ["loading", () => false],
  ["keeping_last_lists", () => false],
  ["syncing", () => false],
  ["complete", () => false],
  ["domains", () => 0],
  ["ips", () => 0],
];

export function decodeGraphState(body: unknown): m.GraphState {
  return decodeWith(body, "GraphState", GRAPHSTATE_FIELDS) as unknown as m.GraphState;
}

const BLOCKEDNAME_FIELDS: readonly Field[] = [
  ["domain", null],
  ["list", () => ""],
  ["count", () => 0],
  ["at", () => 0.0],
];

export function decodeBlockedName(body: unknown): m.BlockedName {
  return decodeWith(body, "BlockedName", BLOCKEDNAME_FIELDS) as unknown as m.BlockedName;
}

const NETWORKALERT_FIELDS: readonly Field[] = [
  ["kind", null],
  ["at", () => 0.0],
  ["severity", () => "info"],
  ["text", () => ""],
  ["title", () => ""],
];

export function decodeNetworkAlert(body: unknown): m.NetworkAlert {
  return decodeWith(body, "NetworkAlert", NETWORKALERT_FIELDS) as unknown as m.NetworkAlert;
}

const NETWORKOVERVIEW_FIELDS: readonly Field[] = [
  ["protections", () => []],
  ["blocking", () => false],
  ["helper", () => false],
  ["addons", () => false],
  ["enforcer", () => decodeEnforcerStatus({}), decodeEnforcerStatus],
  ["graph", () => decodeGraphState({}), decodeGraphState],
  ["top_blocked", () => [], decodeBlockedName],
  ["alerts", () => [], decodeNetworkAlert],
];

export function decodeNetworkOverview(body: unknown): m.NetworkOverview {
  return decodeWith(body, "NetworkOverview", NETWORKOVERVIEW_FIELDS) as unknown as m.NetworkOverview;
}

const REMOTEWHO_FIELDS: readonly Field[] = [
  ["ip", null],
  ["tailscale_name", () => ""],
  ["host", () => ""],
];

export function decodeRemoteWho(body: unknown): m.RemoteWho {
  return decodeWith(body, "RemoteWho", REMOTEWHO_FIELDS) as unknown as m.RemoteWho;
}

const REMOTEPROCESS_FIELDS: readonly Field[] = [
  ["pid", null],
  ["name", () => ""],
  ["path", () => ""],
];

export function decodeRemoteProcess(body: unknown): m.RemoteProcess {
  return decodeWith(body, "RemoteProcess", REMOTEPROCESS_FIELDS) as unknown as m.RemoteProcess;
}

const REMOTESESSION_FIELDS: readonly Field[] = [
  ["id", null],
  ["how", () => ""],
  ["how_label", () => ""],
  ["method", () => ""],
  ["fingerprint", () => ""],
  ["user", () => ""],
  ["remote_ip", () => ""],
  ["remote_port", () => 0],
  ["local_port", () => 0],
  ["pid", () => 0],
  ["started", () => 0.0],
  ["duration", () => 0],
  ["who", () => null, decodeRemoteWho],
  ["processes", () => [], decodeRemoteProcess],
];

export function decodeRemoteSession(body: unknown): m.RemoteSession {
  return decodeWith(body, "RemoteSession", REMOTESESSION_FIELDS) as unknown as m.RemoteSession;
}

const REMOTEALERT_FIELDS: readonly Field[] = [
  ["kind", null],
  ["at", () => 0.0],
  ["severity", () => "info"],
  ["text", () => ""],
  ["remote_ip", () => ""],
];

export function decodeRemoteAlert(body: unknown): m.RemoteAlert {
  return decodeWith(body, "RemoteAlert", REMOTEALERT_FIELDS) as unknown as m.RemoteAlert;
}

const REMOTESERVICE_FIELDS: readonly Field[] = [
  ["id", null],
  ["label", () => ""],
  ["on", () => false],
];

export function decodeRemoteService(body: unknown): m.RemoteService {
  return decodeWith(body, "RemoteService", REMOTESERVICE_FIELDS) as unknown as m.RemoteService;
}

const REMOTETOOL_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", () => ""],
  ["kind", () => "app"],
  ["pids", () => []],
  ["active", () => false],
  ["ports", () => []],
];

export function decodeRemoteTool(body: unknown): m.RemoteTool {
  return decodeWith(body, "RemoteTool", REMOTETOOL_FIELDS) as unknown as m.RemoteTool;
}

const REMOTEACCESS_FIELDS: readonly Field[] = [
  ["watching", () => false],
  ["lock", () => false],
  ["lock_active", () => false],
  ["brute_force", () => decodeBruteForce({}), decodeBruteForce],
  ["auto_block", () => decodeAutoBlock({}), decodeAutoBlock],
  ["blocked", () => [], decodeBlockedAddress],
  ["failed_logins", () => [], decodeFailedLogin],
  ["sessions", () => [], decodeRemoteSession],
  ["recent", () => [], decodeRemoteAlert],
  ["failed_timeline", () => []],
  ["services", () => [], decodeRemoteService],
  ["apps", () => [], decodeRemoteTool],
  ["tunnels", () => [], decodeRemoteTool],
  ["listed_kinds", () => []],
  ["endable_kinds", () => []],
  ["lock_error", () => ""],
];

export function decodeRemoteAccess(body: unknown): m.RemoteAccess {
  return decodeWith(body, "RemoteAccess", REMOTEACCESS_FIELDS) as unknown as m.RemoteAccess;
}

const REMOTELOCK_FIELDS: readonly Field[] = [
  ["lock", () => false],
  ["brute_force", () => decodeBruteForce({}), decodeBruteForce],
  ["blocked", () => [], decodeBlockedAddress],
];

export function decodeRemoteLock(body: unknown): m.RemoteLock {
  return decodeWith(body, "RemoteLock", REMOTELOCK_FIELDS) as unknown as m.RemoteLock;
}

const SESSIONEND_FIELDS: readonly Field[] = [
  ["session_id", null],
];

export function decodeSessionEnd(body: unknown): m.SessionEnd {
  return decodeWith(body, "SessionEnd", SESSIONEND_FIELDS) as unknown as m.SessionEnd;
}

const SESSIONENDREQUESTED_FIELDS: readonly Field[] = [
  ["requested", () => true],
  ["session_id", () => ""],
];

export function decodeSessionEndRequested(body: unknown): m.SessionEndRequested {
  return decodeWith(body, "SessionEndRequested", SESSIONENDREQUESTED_FIELDS) as unknown as m.SessionEndRequested;
}

const ADDRESSBLOCK_FIELDS: readonly Field[] = [
  ["ip", null],
  ["minutes", () => 60],
];

export function decodeAddressBlock(body: unknown): m.AddressBlock {
  return decodeWith(body, "AddressBlock", ADDRESSBLOCK_FIELDS) as unknown as m.AddressBlock;
}

const SSHSETTINGSCHANGE_FIELDS: readonly Field[] = [
  ["level", () => null],
  ["remove_unreadable", () => []],
];

export function decodeSshSettingsChange(body: unknown): m.SshSettingsChange {
  return decodeWith(body, "SshSettingsChange", SSHSETTINGSCHANGE_FIELDS) as unknown as m.SshSettingsChange;
}

const SSHKEYAPPROVAL_FIELDS: readonly Field[] = [
  ["fingerprint", null],
  ["users", () => []],
  ["label", () => ""],
];

export function decodeSshKeyApproval(body: unknown): m.SshKeyApproval {
  return decodeWith(body, "SshKeyApproval", SSHKEYAPPROVAL_FIELDS) as unknown as m.SshKeyApproval;
}

const SSHKEYCHOICE_FIELDS: readonly Field[] = [
  ["fingerprint", null],
];

export function decodeSshKeyChoice(body: unknown): m.SshKeyChoice {
  return decodeWith(body, "SshKeyChoice", SSHKEYCHOICE_FIELDS) as unknown as m.SshKeyChoice;
}

const SSHKEYREMOVAL_FIELDS: readonly Field[] = [
  ["user", null],
  ["fingerprint", null],
];

export function decodeSshKeyRemoval(body: unknown): m.SshKeyRemoval {
  return decodeWith(body, "SshKeyRemoval", SSHKEYREMOVAL_FIELDS) as unknown as m.SshKeyRemoval;
}

const SSHKEYREMOVALREQUESTED_FIELDS: readonly Field[] = [
  ["requested", () => true],
];

export function decodeSshKeyRemovalRequested(body: unknown): m.SshKeyRemovalRequested {
  return decodeWith(body, "SshKeyRemovalRequested", SSHKEYREMOVALREQUESTED_FIELDS) as unknown as m.SshKeyRemovalRequested;
}

const LISTSIZEACCEPTANCE_FIELDS: readonly Field[] = [
  ["list", null],
];

export function decodeListSizeAcceptance(body: unknown): m.ListSizeAcceptance {
  return decodeWith(body, "ListSizeAcceptance", LISTSIZEACCEPTANCE_FIELDS) as unknown as m.ListSizeAcceptance;
}

const REMOTESETTINGSCHANGE_FIELDS: readonly Field[] = [
  ["lock", () => null],
  ["brute_force_enabled", () => null],
  ["brute_force_failures", () => null],
  ["brute_force_window_minutes", () => null],
  ["brute_force_block_minutes", () => null],
];

export function decodeRemoteSettingsChange(body: unknown): m.RemoteSettingsChange {
  return decodeWith(body, "RemoteSettingsChange", REMOTESETTINGSCHANGE_FIELDS) as unknown as m.RemoteSettingsChange;
}

const ADDRESSUNBLOCK_FIELDS: readonly Field[] = [
  ["ip", null],
];

export function decodeAddressUnblock(body: unknown): m.AddressUnblock {
  return decodeWith(body, "AddressUnblock", ADDRESSUNBLOCK_FIELDS) as unknown as m.AddressUnblock;
}

const FREEZE_FIELDS: readonly Field[] = [
  ["reason", () => ""],
  ["auto_release_seconds", () => 0],
];

export function decodeFreeze(body: unknown): m.Freeze {
  return decodeWith(body, "Freeze", FREEZE_FIELDS) as unknown as m.Freeze;
}

const UNFREEZE_FIELDS: readonly Field[] = [
  ["by", () => "local"],
  ["release_code", () => ""],
  ["signature_hex", () => ""],
  ["command_id", () => ""],
  ["expires_at", () => 0],
  ["machine_id", () => ""],
];

export function decodeUnfreeze(body: unknown): m.Unfreeze {
  return decodeWith(body, "Unfreeze", UNFREEZE_FIELDS) as unknown as m.Unfreeze;
}

const SHIELDSETTINGOPTION_FIELDS: readonly Field[] = [
  ["id", null],
  ["name", () => ""],
  ["status", () => ""],
  ["logo", () => ""],
  ["note", () => ""],
];

export function decodeShieldSettingOption(body: unknown): m.ShieldSettingOption {
  return decodeWith(body, "ShieldSettingOption", SHIELDSETTINGOPTION_FIELDS) as unknown as m.ShieldSettingOption;
}

const SHIELDSETTINGFIELD_FIELDS: readonly Field[] = [
  ["key", null],
  ["kind", null],
  ["label", () => ""],
  ["help", () => ""],
  ["options", () => [], decodeShieldSettingOption],
  ["pattern", () => ""],
  ["guards_key_places", () => false],
];

export function decodeShieldSettingField(body: unknown): m.ShieldSettingField {
  return decodeWith(body, "ShieldSettingField", SHIELDSETTINGFIELD_FIELDS) as unknown as m.ShieldSettingField;
}

const SHIELDSETTINGVALUES_FIELDS: readonly Field[] = [
  ["key", null],
  ["values", () => []],
];

export function decodeShieldSettingValues(body: unknown): m.ShieldSettingValues {
  return decodeWith(body, "ShieldSettingValues", SHIELDSETTINGVALUES_FIELDS) as unknown as m.ShieldSettingValues;
}

const SHIELDSETTINGUNREAD_FIELDS: readonly Field[] = [
  ["option", null],
  ["text", () => ""],
  ["shown", () => ""],
  ["why", () => ""],
];

export function decodeShieldSettingUnread(body: unknown): m.ShieldSettingUnread {
  return decodeWith(body, "ShieldSettingUnread", SHIELDSETTINGUNREAD_FIELDS) as unknown as m.ShieldSettingUnread;
}

const SHIELDSETTINGSFORM_FIELDS: readonly Field[] = [
  ["id", null],
  ["enabled", () => false],
  ["fields", () => [], decodeShieldSettingField],
  ["values", () => [], decodeShieldSettingValues],
  ["problems", () => []],
  ["unreadable", () => [], decodeShieldSettingUnread],
];

export function decodeShieldSettingsForm(body: unknown): m.ShieldSettingsForm {
  return decodeWith(body, "ShieldSettingsForm", SHIELDSETTINGSFORM_FIELDS) as unknown as m.ShieldSettingsForm;
}

const SHIELDSETTINGSCHANGE_FIELDS: readonly Field[] = [
  ["enabled", () => null],
  ["values", () => [], decodeShieldSettingValues],
  ["remove_unreadable", () => [], decodeShieldSettingValues],
];

export function decodeShieldSettingsChange(body: unknown): m.ShieldSettingsChange {
  return decodeWith(body, "ShieldSettingsChange", SHIELDSETTINGSCHANGE_FIELDS) as unknown as m.ShieldSettingsChange;
}

const NOTIFICATIONPOLICYCHANGE_FIELDS: readonly Field[] = [
  ["enabled", () => null],
  ["security", () => null],
  ["lifecycle", () => null],
  ["digest", () => null],
  ["watched", () => null],
  ["details", () => null],
  ["quiet_hours", () => null],
  ["per_minute", () => null],
  ["muted_agents", () => null],
  ["digest_minutes", () => null],
];

export function decodeNotificationPolicyChange(body: unknown): m.NotificationPolicyChange {
  return decodeWith(body, "NotificationPolicyChange", NOTIFICATIONPOLICYCHANGE_FIELDS) as unknown as m.NotificationPolicyChange;
}

const NOTICE_FIELDS: readonly Field[] = [
  ["id", null],
  ["seq", () => 0],
  ["at", () => 0.0],
  ["category", () => ""],
  ["kind", () => ""],
  ["level", () => ""],
  ["title", () => ""],
  ["body", () => ""],
  ["detail", () => ""],
  ["agent", () => ""],
  ["agent_name", () => ""],
  ["instance", () => ""],
  ["project", () => ""],
  ["deliver", () => true],
  ["held", () => ""],
  ["delivery", () => ""],
];

export function decodeNotice(body: unknown): m.Notice {
  return decodeWith(body, "Notice", NOTICE_FIELDS) as unknown as m.Notice;
}

const NOTIFICATIONFEED_FIELDS: readonly Field[] = [
  ["top", () => 0],
  ["delivered", () => 0],
  ["holder", () => ""],
  ["notices", () => [], decodeNotice],
];

export function decodeNotificationFeed(body: unknown): m.NotificationFeed {
  return decodeWith(body, "NotificationFeed", NOTIFICATIONFEED_FIELDS) as unknown as m.NotificationFeed;
}

const LEASEREQUEST_FIELDS: readonly Field[] = [
  ["holder", null],
  ["seconds", () => 0.0],
];

export function decodeLeaseRequest(body: unknown): m.LeaseRequest {
  return decodeWith(body, "LeaseRequest", LEASEREQUEST_FIELDS) as unknown as m.LeaseRequest;
}

const NOTIFICATIONLEASE_FIELDS: readonly Field[] = [
  ["holder", () => ""],
  ["seconds", () => 0.0],
  ["until", () => null],
  ["delivered", () => 0],
];

export function decodeNotificationLease(body: unknown): m.NotificationLease {
  return decodeWith(body, "NotificationLease", NOTIFICATIONLEASE_FIELDS) as unknown as m.NotificationLease;
}

const DELIVEREDMARK_FIELDS: readonly Field[] = [
  ["seq", null],
];

export function decodeDeliveredMark(body: unknown): m.DeliveredMark {
  return decodeWith(body, "DeliveredMark", DELIVEREDMARK_FIELDS) as unknown as m.DeliveredMark;
}

const DELIVEREDCURSOR_FIELDS: readonly Field[] = [
  ["delivered", () => 0],
];

export function decodeDeliveredCursor(body: unknown): m.DeliveredCursor {
  return decodeWith(body, "DeliveredCursor", DELIVEREDCURSOR_FIELDS) as unknown as m.DeliveredCursor;
}

const NOTIFIERSTATE_FIELDS: readonly Field[] = [
  ["kind", () => "none"],
  ["available", () => false],
  ["permission", () => "unknown"],
  ["detail", () => ""],
  ["settings", () => ""],
  ["settings_label", () => ""],
  ["can_ask", () => false],
  ["screen_hidden", () => false],
];

export function decodeNotifierState(body: unknown): m.NotifierState {
  return decodeWith(body, "NotifierState", NOTIFIERSTATE_FIELDS) as unknown as m.NotifierState;
}

const NOTIFICATIONDELIVERY_FIELDS: readonly Field[] = [
  ["outcome", () => "not-shown"],
  ["detail", () => ""],
];

export function decodeNotificationDelivery(body: unknown): m.NotificationDelivery {
  return decodeWith(body, "NotificationDelivery", NOTIFICATIONDELIVERY_FIELDS) as unknown as m.NotificationDelivery;
}

const NOTIFICATIONTEST_FIELDS: readonly Field[] = [
  ["sent", () => false],
  ["delivery", () => decodeNotificationDelivery({}), decodeNotificationDelivery],
  ["notifier", () => decodeNotifierState({}), decodeNotifierState],
];

export function decodeNotificationTest(body: unknown): m.NotificationTest {
  return decodeWith(body, "NotificationTest", NOTIFICATIONTEST_FIELDS) as unknown as m.NotificationTest;
}

/** Each record's decoder, by the record's name (a route's `response`). */
export const DECODERS: Record<string, (body: unknown) => unknown> = {
  Health: decodeHealth,
  Finding: decodeFinding,
  Verdict: decodeVerdict,
  CheckRequest: decodeCheckRequest,
  AskChoice: decodeAskChoice,
  Ask: decodeAsk,
  AskRequest: decodeAskRequest,
  AskAnswer: decodeAskAnswer,
  Approval: decodeApproval,
  ApprovalAnswer: decodeApprovalAnswer,
  ApprovalChallenge: decodeApprovalChallenge,
  Pairing: decodePairing,
  PairingRequest: decodePairingRequest,
  ShieldRow: decodeShieldRow,
  ShieldSection: decodeShieldSection,
  ShieldOption: decodeShieldOption,
  ShieldStatus: decodeShieldStatus,
  SshKey: decodeSshKey,
  SshLogin: decodeSshLogin,
  SshUnreadable: decodeSshUnreadable,
  SshNote: decodeSshNote,
  SshControl: decodeSshControl,
  SshOrganisation: decodeSshOrganisation,
  SshApproval: decodeSshApproval,
  FreezeStatus: decodeFreezeStatus,
  SshAccessStatus: decodeSshAccessStatus,
  ProtectionState: decodeProtectionState,
  ProtectionChange: decodeProtectionChange,
  ListingAccepted: decodeListingAccepted,
  NotificationPolicy: decodeNotificationPolicy,
  Event: decodeEvent,
  Job: decodeJob,
  HookAnswer: decodeHookAnswer,
  ErrorBody: decodeErrorBody,
  CategorySetting: decodeCategorySetting,
  CategoryChange: decodeCategoryChange,
  Settings: decodeSettings,
  SettingsChange: decodeSettingsChange,
  PromptTextDeleted: decodePromptTextDeleted,
  Agent: decodeAgent,
  AgentProtection: decodeAgentProtection,
  AgentAction: decodeAgentAction,
  AgentInstance: decodeAgentInstance,
  AgentHookSession: decodeAgentHookSession,
  AgentCoverage: decodeAgentCoverage,
  AgentHooksChanged: decodeAgentHooksChanged,
  AgentProblem: decodeAgentProblem,
  AgentProfile: decodeAgentProfile,
  AgentProcess: decodeAgentProcess,
  AgentFacet: decodeAgentFacet,
  AgentHistoryFacets: decodeAgentHistoryFacets,
  AgentInstructionFile: decodeAgentInstructionFile,
  AgentScopeSettings: decodeAgentScopeSettings,
  AgentMcpServer: decodeAgentMcpServer,
  AgentProfileDetail: decodeAgentProfileDetail,
  AttachedAgent: decodeAttachedAgent,
  AgentAttachCoverage: decodeAgentAttachCoverage,
  AgentProtectAll: decodeAgentProtectAll,
  ConnectedAgent: decodeConnectedAgent,
  AgentUnprotectedRun: decodeAgentUnprotectedRun,
  ExportedInstance: decodeExportedInstance,
  AgentMapTerm: decodeAgentMapTerm,
  AgentMapSource: decodeAgentMapSource,
  AgentMapProfiles: decodeAgentMapProfiles,
  AgentMapScope: decodeAgentMapScope,
  AgentMapLaunch: decodeAgentMapLaunch,
  AgentMapEvent: decodeAgentMapEvent,
  AgentMapCoverage: decodeAgentMapCoverage,
  AgentMapInstalled: decodeAgentMapInstalled,
  AgentMapEntry: decodeAgentMapEntry,
  AgentMap: decodeAgentMap,
  ConversationTurn: decodeConversationTurn,
  FindingConversation: decodeFindingConversation,
  KeptPrompt: decodeKeptPrompt,
  PromptTextState: decodePromptTextState,
  WatchSuggestion: decodeWatchSuggestion,
  TierProgress: decodeTierProgress,
  GraphSyncProgress: decodeGraphSyncProgress,
  LookupSource: decodeLookupSource,
  ThreatStatus: decodeThreatStatus,
  ThreatMatch: decodeThreatMatch,
  CommunityStats: decodeCommunityStats,
  GraphCount: decodeGraphCount,
  GraphRow: decodeGraphRow,
  GraphPage: decodeGraphPage,
  CommunityStanding: decodeCommunityStanding,
  ThreatRule: decodeThreatRule,
  ShieldAddition: decodeShieldAddition,
  ShieldAdditionInfo: decodeShieldAdditionInfo,
  AdditionChange: decodeAdditionChange,
  ActivityFinding: decodeActivityFinding,
  ActivityEntry: decodeActivityEntry,
  OverviewEnforcer: decodeOverviewEnforcer,
  OverviewHealthItem: decodeOverviewHealthItem,
  Overview: decodeOverview,
  LocalThreat: decodeLocalThreat,
  LocalEvent: decodeLocalEvent,
  LocalSession: decodeLocalSession,
  LocalGraph: decodeLocalGraph,
  ShieldEventFact: decodeShieldEventFact,
  ShieldEventStep: decodeShieldEventStep,
  ShieldEventSession: decodeShieldEventSession,
  ShieldEvent: decodeShieldEvent,
  ProtectedItem: decodeProtectedItem,
  FileRefusal: decodeFileRefusal,
  FileChange: decodeFileChange,
  SandboxLayer: decodeSandboxLayer,
  SandboxLaunch: decodeSandboxLaunch,
  SandboxAgent: decodeSandboxAgent,
  SandboxApp: decodeSandboxApp,
  SandboxStatus: decodeSandboxStatus,
  ProtectRequest: decodeProtectRequest,
  OpenInSandbox: decodeOpenInSandbox,
  SandboxOpened: decodeSandboxOpened,
  Permission: decodePermission,
  PermissionChange: decodePermissionChange,
  AskHeldBack: decodeAskHeldBack,
  CataloguePermission: decodeCataloguePermission,
  PermissionRule: decodePermissionRule,
  FolderRule: decodeFolderRule,
  UnreadRule: decodeUnreadRule,
  OpenPlace: decodeOpenPlace,
  RestartNeeded: decodeRestartNeeded,
  NamedRule: decodeNamedRule,
  ScopeAgent: decodeScopeAgent,
  PermissionCatalogue: decodePermissionCatalogue,
  PermissionClear: decodePermissionClear,
  FolderSet: decodeFolderSet,
  FolderClear: decodeFolderClear,
  OpenPlaceChange: decodeOpenPlaceChange,
  AgentStop: decodeAgentStop,
  AddressInfo: decodeAddressInfo,
  DiskUse: decodeDiskUse,
  MemoryUse: decodeMemoryUse,
  NetworkInterface: decodeNetworkInterface,
  Battery: decodeBattery,
  SystemStatus: decodeSystemStatus,
  AppConnection: decodeAppConnection,
  AppTraffic: decodeAppTraffic,
  NetworkTraffic: decodeNetworkTraffic,
  PublicList: decodePublicList,
  BruteForce: decodeBruteForce,
  AutoBlock: decodeAutoBlock,
  BlockedAddress: decodeBlockedAddress,
  FailedLogin: decodeFailedLogin,
  ProgramSignature: decodeProgramSignature,
  ExposedListener: decodeExposedListener,
  StartupItem: decodeStartupItem,
  TamperStatus: decodeTamperStatus,
  ExposureView: decodeExposureView,
  PostureCheck: decodePostureCheck,
  PostureView: decodePostureView,
  PostureFix: decodePostureFix,
  PostureFixes: decodePostureFixes,
  PostureRefreshRequested: decodePostureRefreshRequested,
  TamperGuardChange: decodeTamperGuardChange,
  TamperGuardState: decodeTamperGuardState,
  EnforcerStatus: decodeEnforcerStatus,
  GraphState: decodeGraphState,
  BlockedName: decodeBlockedName,
  NetworkAlert: decodeNetworkAlert,
  NetworkOverview: decodeNetworkOverview,
  RemoteWho: decodeRemoteWho,
  RemoteProcess: decodeRemoteProcess,
  RemoteSession: decodeRemoteSession,
  RemoteAlert: decodeRemoteAlert,
  RemoteService: decodeRemoteService,
  RemoteTool: decodeRemoteTool,
  RemoteAccess: decodeRemoteAccess,
  RemoteLock: decodeRemoteLock,
  SessionEnd: decodeSessionEnd,
  SessionEndRequested: decodeSessionEndRequested,
  AddressBlock: decodeAddressBlock,
  SshSettingsChange: decodeSshSettingsChange,
  SshKeyApproval: decodeSshKeyApproval,
  SshKeyChoice: decodeSshKeyChoice,
  SshKeyRemoval: decodeSshKeyRemoval,
  SshKeyRemovalRequested: decodeSshKeyRemovalRequested,
  ListSizeAcceptance: decodeListSizeAcceptance,
  RemoteSettingsChange: decodeRemoteSettingsChange,
  AddressUnblock: decodeAddressUnblock,
  Freeze: decodeFreeze,
  Unfreeze: decodeUnfreeze,
  ShieldSettingOption: decodeShieldSettingOption,
  ShieldSettingField: decodeShieldSettingField,
  ShieldSettingValues: decodeShieldSettingValues,
  ShieldSettingUnread: decodeShieldSettingUnread,
  ShieldSettingsForm: decodeShieldSettingsForm,
  ShieldSettingsChange: decodeShieldSettingsChange,
  NotificationPolicyChange: decodeNotificationPolicyChange,
  Notice: decodeNotice,
  NotificationFeed: decodeNotificationFeed,
  LeaseRequest: decodeLeaseRequest,
  NotificationLease: decodeNotificationLease,
  DeliveredMark: decodeDeliveredMark,
  DeliveredCursor: decodeDeliveredCursor,
  NotifierState: decodeNotifierState,
  NotificationDelivery: decodeNotificationDelivery,
  NotificationTest: decodeNotificationTest,
};
