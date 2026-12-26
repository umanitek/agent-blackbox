// The TypeScript client's decoders: one per record, from a v1 answer's JSON to the record (`models.ts`).
//
// GENERATED from the engine's public records (plugins/blackbox/engine) by `python -m plugins.blackbox.engine.contract`.
// Do not edit: change the source and regenerate.
import { EngineError } from "../errors.js";
function fields(body) {
    return body !== null && typeof body === "object" && !Array.isArray(body) ? body : {};
}
function need(d, name, record) {
    if (!(name in d))
        throw new EngineError(`the engine's ${record} has no ${name}`);
    return d[name];
}
function nested(value, decode) {
    if (Array.isArray(value))
        return value.map(decode);
    return value !== null && typeof value === "object" ? decode(value) : value;
}
/** *body* as the record named *record* with these *spec* fields, the rest of its fields kept (Table: one reader). */
function decodeWith(body, record, spec) {
    const d = fields(body);
    const out = { ...d };
    for (const [name, fallback, decode] of spec) {
        if (name in d)
            out[name] = decode ? nested(d[name], decode) : d[name];
        else
            out[name] = fallback === null ? need(d, name, record) : fallback();
    }
    return out;
}
const HEALTH_FIELDS = [
    ["state", null],
    ["api", () => ""],
    ["engine_version", () => ""],
    ["home", () => ""],
    ["instance_id", () => ""],
    ["proof", () => null],
];
export function decodeHealth(body) {
    return decodeWith(body, "Health", HEALTH_FIELDS);
}
const FINDING_FIELDS = [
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
export function decodeFinding(body) {
    return decodeWith(body, "Finding", FINDING_FIELDS);
}
const VERDICT_FIELDS = [
    ["decision", null],
    ["checked", () => true],
    ["reason", () => ""],
    ["message", () => ""],
    ["findings", () => [], decodeFinding],
    ["overridden", () => false],
    ["ask_id", () => null],
    ["doc_url", () => ""],
];
export function decodeVerdict(body) {
    return decodeWith(body, "Verdict", VERDICT_FIELDS);
}
const CHECKREQUEST_FIELDS = [
    ["tool", null],
    ["args", () => ({})],
    ["cwd", () => ""],
    ["agent", () => null],
];
export function decodeCheckRequest(body) {
    return decodeWith(body, "CheckRequest", CHECKREQUEST_FIELDS);
}
const ASKCHOICE_FIELDS = [
    ["choice", null],
    ["label", () => ""],
];
export function decodeAskChoice(body) {
    return decodeWith(body, "AskChoice", ASKCHOICE_FIELDS);
}
const ASK_FIELDS = [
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
export function decodeAsk(body) {
    return decodeWith(body, "Ask", ASK_FIELDS);
}
const ASKREQUEST_FIELDS = [
    ["capability", null],
    ["what", () => ""],
    ["reason", () => ""],
];
export function decodeAskRequest(body) {
    return decodeWith(body, "AskRequest", ASKREQUEST_FIELDS);
}
const ASKANSWER_FIELDS = [
    ["answer", null],
    ["project", () => false],
];
export function decodeAskAnswer(body) {
    return decodeWith(body, "AskAnswer", ASKANSWER_FIELDS);
}
const APPROVAL_FIELDS = [
    ["id", null],
    ["summary", () => ""],
    ["state", () => "waiting"],
    ["expires_at", () => 0.0],
    ["reasons", () => []],
    ["route", () => ""],
    ["body_sha256", () => ""],
];
export function decodeApproval(body) {
    return decodeWith(body, "Approval", APPROVAL_FIELDS);
}
const APPROVALANSWER_FIELDS = [
    ["approve", null],
    ["proof", null],
];
export function decodeApprovalAnswer(body) {
    return decodeWith(body, "ApprovalAnswer", APPROVALANSWER_FIELDS);
}
const APPROVALCHALLENGE_FIELDS = [
    ["nonce", null],
    ["folder", null],
];
export function decodeApprovalChallenge(body) {
    return decodeWith(body, "ApprovalChallenge", APPROVALCHALLENGE_FIELDS);
}
const PAIRING_FIELDS = [
    ["paired", null],
    ["confirm_here", () => false],
    ["confirm_in_terminal", () => false],
];
export function decodePairing(body) {
    return decodeWith(body, "Pairing", PAIRING_FIELDS);
}
const PAIRINGREQUEST_FIELDS = [
    ["key", null],
    ["proof", () => ""],
];
export function decodePairingRequest(body) {
    return decodeWith(body, "PairingRequest", PAIRINGREQUEST_FIELDS);
}
const SHIELDROW_FIELDS = [
    ["icon", () => ""],
    ["state", () => ""],
    ["text", () => ""],
    ["sub", () => ""],
    ["logo", () => ""],
];
export function decodeShieldRow(body) {
    return decodeWith(body, "ShieldRow", SHIELDROW_FIELDS);
}
const SHIELDSECTION_FIELDS = [
    ["title", () => ""],
    ["help", () => ""],
    ["rows", () => [], decodeShieldRow],
];
export function decodeShieldSection(body) {
    return decodeWith(body, "ShieldSection", SHIELDSECTION_FIELDS);
}
const SHIELDOPTION_FIELDS = [
    ["name", null],
    ["values", () => []],
];
export function decodeShieldOption(body) {
    return decodeWith(body, "ShieldOption", SHIELDOPTION_FIELDS);
}
const SHIELDSTATUS_FIELDS = [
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
export function decodeShieldStatus(body) {
    return decodeWith(body, "ShieldStatus", SHIELDSTATUS_FIELDS);
}
const SSHKEY_FIELDS = [
    ["user", null],
    ["fingerprint", null],
    ["key_type", () => ""],
    ["comment", () => ""],
    ["approved", () => false],
    ["cert_authority", () => false],
    ["file", () => ""],
];
export function decodeSshKey(body) {
    return decodeWith(body, "SshKey", SSHKEY_FIELDS);
}
const SSHLOGIN_FIELDS = [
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
export function decodeSshLogin(body) {
    return decodeWith(body, "SshLogin", SSHLOGIN_FIELDS);
}
const SSHUNREADABLE_FIELDS = [
    ["shown", null],
    ["why", () => ""],
    ["text", () => ""],
];
export function decodeSshUnreadable(body) {
    return decodeWith(body, "SshUnreadable", SSHUNREADABLE_FIELDS);
}
const SSHNOTE_FIELDS = [
    ["at", null],
    ["text", () => ""],
    ["kind", () => ""],
];
export function decodeSshNote(body) {
    return decodeWith(body, "SshNote", SSHNOTE_FIELDS);
}
const SSHCONTROL_FIELDS = [
    ["supported", () => false],
    ["error", () => ""],
    ["in_effect", () => null],
    ["fresh", () => false],
];
export function decodeSshControl(body) {
    return decodeWith(body, "SshControl", SSHCONTROL_FIELDS);
}
const SSHORGANISATION_FIELDS = [
    ["name", null],
    ["level", () => null],
    ["local_entries_allowed", () => false],
];
export function decodeSshOrganisation(body) {
    return decodeWith(body, "SshOrganisation", SSHORGANISATION_FIELDS);
}
const SSHAPPROVAL_FIELDS = [
    ["fingerprint", null],
    ["kind", () => "key"],
    ["users", () => []],
    ["label", () => ""],
    ["origin", () => "local"],
];
export function decodeSshApproval(body) {
    return decodeWith(body, "SshApproval", SSHAPPROVAL_FIELDS);
}
const FREEZESTATUS_FIELDS = [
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
export function decodeFreezeStatus(body) {
    return decodeWith(body, "FreezeStatus", FREEZESTATUS_FIELDS);
}
const SSHACCESSSTATUS_FIELDS = [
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
export function decodeSshAccessStatus(body) {
    return decodeWith(body, "SshAccessStatus", SSHACCESSSTATUS_FIELDS);
}
const PROTECTIONSTATE_FIELDS = [
    ["stopped", () => false],
    ["since", () => null],
];
export function decodeProtectionState(body) {
    return decodeWith(body, "ProtectionState", PROTECTIONSTATE_FIELDS);
}
const PROTECTIONCHANGE_FIELDS = [
    ["stopped", null],
];
export function decodeProtectionChange(body) {
    return decodeWith(body, "ProtectionChange", PROTECTIONCHANGE_FIELDS);
}
const LISTINGACCEPTED_FIELDS = [
    ["accepted", () => 0],
    ["still_listed", () => 0],
];
export function decodeListingAccepted(body) {
    return decodeWith(body, "ListingAccepted", LISTINGACCEPTED_FIELDS);
}
const NOTIFICATIONPOLICY_FIELDS = [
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
export function decodeNotificationPolicy(body) {
    return decodeWith(body, "NotificationPolicy", NOTIFICATIONPOLICY_FIELDS);
}
const EVENT_FIELDS = [
    ["cursor", null],
    ["kind", null],
    ["at", () => 0.0],
    ["ref", () => ""],
    ["summary", () => ""],
    ["gap_from", () => null],
    ["gap_to", () => null],
    ["outcome", () => ""],
];
export function decodeEvent(body) {
    return decodeWith(body, "Event", EVENT_FIELDS);
}
const JOB_FIELDS = [
    ["id", null],
    ["kind", () => ""],
    ["state", () => "running"],
    ["started_at", () => 0.0],
    ["finished_at", () => null],
    ["error_code", () => null],
    ["progress", () => null],
    ["message", () => ""],
];
export function decodeJob(body) {
    return decodeWith(body, "Job", JOB_FIELDS);
}
const HOOKANSWER_FIELDS = [
    ["decision", () => ""],
    ["message", () => ""],
    ["note", () => ""],
    ["recorded", () => false],
];
export function decodeHookAnswer(body) {
    return decodeWith(body, "HookAnswer", HOOKANSWER_FIELDS);
}
const ERRORBODY_FIELDS = [
    ["code", null],
    ["message", () => ""],
    ["doc_url", () => ""],
    ["request_id", () => ""],
    ["retryable", () => false],
    ["details", () => ({})],
    ["param", () => ""],
];
export function decodeErrorBody(body) {
    return decodeWith(body, "ErrorBody", ERRORBODY_FIELDS);
}
const CATEGORYSETTING_FIELDS = [
    ["key", null],
    ["enabled", () => true],
    ["min_severity", () => "info"],
];
export function decodeCategorySetting(body) {
    return decodeWith(body, "CategorySetting", CATEGORYSETTING_FIELDS);
}
const CATEGORYCHANGE_FIELDS = [
    ["key", null],
    ["enabled", () => null],
    ["min_severity", () => null],
];
export function decodeCategoryChange(body) {
    return decodeWith(body, "CategoryChange", CATEGORYCHANGE_FIELDS);
}
const SETTINGS_FIELDS = [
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
export function decodeSettings(body) {
    return decodeWith(body, "Settings", SETTINGS_FIELDS);
}
const SETTINGSCHANGE_FIELDS = [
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
export function decodeSettingsChange(body) {
    return decodeWith(body, "SettingsChange", SETTINGSCHANGE_FIELDS);
}
const PROMPTTEXTDELETED_FIELDS = [
    ["deleted", () => 0],
];
export function decodePromptTextDeleted(body) {
    return decodeWith(body, "PromptTextDeleted", PROMPTTEXTDELETED_FIELDS);
}
const AGENT_FIELDS = [
    ["id", null],
    ["name", () => ""],
    ["installed", () => false],
    ["protected", () => false],
    ["custom", () => false],
    ["kind", () => ""],
    ["folder", () => ""],
    ["reason", () => ""],
];
export function decodeAgent(body) {
    return decodeWith(body, "Agent", AGENT_FIELDS);
}
const AGENTPROTECTION_FIELDS = [
    ["on", null],
];
export function decodeAgentProtection(body) {
    return decodeWith(body, "AgentProtection", AGENTPROTECTION_FIELDS);
}
const AGENTACTION_FIELDS = [
    ["at", null],
    ["kind", () => ""],
    ["tool", () => ""],
    ["what", () => ""],
    ["verdict", () => ""],
    ["reason", () => ""],
    ["late", () => false],
    ["entry_id", () => ""],
];
export function decodeAgentAction(body) {
    return decodeWith(body, "AgentAction", AGENTACTION_FIELDS);
}
const AGENTINSTANCE_FIELDS = [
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
export function decodeAgentInstance(body) {
    return decodeWith(body, "AgentInstance", AGENTINSTANCE_FIELDS);
}
const AGENTHOOKSESSION_FIELDS = [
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
export function decodeAgentHookSession(body) {
    return decodeWith(body, "AgentHookSession", AGENTHOOKSESSION_FIELDS);
}
const AGENTCOVERAGE_FIELDS = [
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
export function decodeAgentCoverage(body) {
    return decodeWith(body, "AgentCoverage", AGENTCOVERAGE_FIELDS);
}
const AGENTHOOKSCHANGED_FIELDS = [
    ["agent", null],
    ["enabled", () => false],
    ["target", () => ""],
    ["note", () => ""],
    ["trust_required", () => false],
];
export function decodeAgentHooksChanged(body) {
    return decodeWith(body, "AgentHooksChanged", AGENTHOOKSCHANGED_FIELDS);
}
const AGENTPROBLEM_FIELDS = [
    ["kind", null],
    ["file", () => ""],
    ["detail", () => ""],
    ["fixable", () => false],
];
export function decodeAgentProblem(body) {
    return decodeWith(body, "AgentProblem", AGENTPROBLEM_FIELDS);
}
const AGENTPROFILE_FIELDS = [
    ["agent", null],
    ["home", null],
    ["config", () => ""],
    ["default", () => true],
    ["hooked", () => false],
    ["problems", () => [], decodeAgentProblem],
];
export function decodeAgentProfile(body) {
    return decodeWith(body, "AgentProfile", AGENTPROFILE_FIELDS);
}
const AGENTPROCESS_FIELDS = [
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
export function decodeAgentProcess(body) {
    return decodeWith(body, "AgentProcess", AGENTPROCESS_FIELDS);
}
const AGENTFACET_FIELDS = [
    ["id", null],
    ["name", () => ""],
];
export function decodeAgentFacet(body) {
    return decodeWith(body, "AgentFacet", AGENTFACET_FIELDS);
}
const AGENTHISTORYFACETS_FIELDS = [
    ["agents", () => [], decodeAgentFacet],
    ["projects", () => []],
];
export function decodeAgentHistoryFacets(body) {
    return decodeWith(body, "AgentHistoryFacets", AGENTHISTORYFACETS_FIELDS);
}
const AGENTINSTRUCTIONFILE_FIELDS = [
    ["path", null],
    ["scope", () => ""],
    ["size", () => 0],
    ["modified", () => 0.0],
    ["text", () => ""],
    ["truncated", () => false],
];
export function decodeAgentInstructionFile(body) {
    return decodeWith(body, "AgentInstructionFile", AGENTINSTRUCTIONFILE_FIELDS);
}
const AGENTSCOPESETTINGS_FIELDS = [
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
export function decodeAgentScopeSettings(body) {
    return decodeWith(body, "AgentScopeSettings", AGENTSCOPESETTINGS_FIELDS);
}
const AGENTMCPSERVER_FIELDS = [
    ["name", null],
    ["source", () => ""],
    ["launch", () => ""],
];
export function decodeAgentMcpServer(body) {
    return decodeWith(body, "AgentMcpServer", AGENTMCPSERVER_FIELDS);
}
const AGENTPROFILEDETAIL_FIELDS = [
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
export function decodeAgentProfileDetail(body) {
    return decodeWith(body, "AgentProfileDetail", AGENTPROFILEDETAIL_FIELDS);
}
const ATTACHEDAGENT_FIELDS = [
    ["kind", null],
    ["target", () => ""],
    ["label", () => ""],
    ["seq", () => 0],
    ["at", () => 0.0],
];
export function decodeAttachedAgent(body) {
    return decodeWith(body, "AttachedAgent", ATTACHEDAGENT_FIELDS);
}
const AGENTATTACHCOVERAGE_FIELDS = [
    ["auto_attach", () => null],
    ["unprotected", () => [], decodeAttachedAgent],
    ["recent", () => [], decodeAttachedAgent],
];
export function decodeAgentAttachCoverage(body) {
    return decodeWith(body, "AgentAttachCoverage", AGENTATTACHCOVERAGE_FIELDS);
}
const AGENTPROTECTALL_FIELDS = [
    ["protected", () => 0],
    ["errors", () => []],
];
export function decodeAgentProtectAll(body) {
    return decodeWith(body, "AgentProtectAll", AGENTPROTECTALL_FIELDS);
}
const CONNECTEDAGENT_FIELDS = [
    ["kind", null],
    ["folder", () => ""],
    ["label", () => ""],
    ["active", () => false],
    ["findings", () => 0],
    ["local", () => false],
    ["blackbox_host", () => false],
    ["dashboard_managed", () => false],
];
export function decodeConnectedAgent(body) {
    return decodeWith(body, "ConnectedAgent", CONNECTEDAGENT_FIELDS);
}
const AGENTUNPROTECTEDRUN_FIELDS = [
    ["pid", null],
    ["agent", null],
    ["name", () => ""],
    ["launch", () => ""],
    ["profile", () => ""],
    ["started", () => 0.0],
    ["folder", () => ""],
    ["reason", () => ""],
];
export function decodeAgentUnprotectedRun(body) {
    return decodeWith(body, "AgentUnprotectedRun", AGENTUNPROTECTEDRUN_FIELDS);
}
const EXPORTEDINSTANCE_FIELDS = [
    ["instance", null, decodeAgentInstance],
    ["actions", () => [], decodeAgentAction],
];
export function decodeExportedInstance(body) {
    return decodeWith(body, "ExportedInstance", EXPORTEDINSTANCE_FIELDS);
}
const AGENTMAPTERM_FIELDS = [
    ["id", null],
    ["words", () => ""],
];
export function decodeAgentMapTerm(body) {
    return decodeWith(body, "AgentMapTerm", AGENTMAPTERM_FIELDS);
}
const AGENTMAPSOURCE_FIELDS = [
    ["url", null],
    ["read", () => ""],
];
export function decodeAgentMapSource(body) {
    return decodeWith(body, "AgentMapSource", AGENTMAPSOURCE_FIELDS);
}
const AGENTMAPPROFILES_FIELDS = [
    ["macos", () => ""],
    ["linux", () => ""],
    ["windows", () => ""],
];
export function decodeAgentMapProfiles(body) {
    return decodeWith(body, "AgentMapProfiles", AGENTMAPPROFILES_FIELDS);
}
const AGENTMAPSCOPE_FIELDS = [
    ["scope", null],
    ["where", () => ""],
    ["hooked", () => false],
    ["note", () => ""],
];
export function decodeAgentMapScope(body) {
    return decodeWith(body, "AgentMapScope", AGENTMAPSCOPE_FIELDS);
}
const AGENTMAPLAUNCH_FIELDS = [
    ["mode", null],
    ["how", () => ""],
    ["hooks_run", () => false],
    ["note", () => ""],
];
export function decodeAgentMapLaunch(body) {
    return decodeWith(body, "AgentMapLaunch", AGENTMAPLAUNCH_FIELDS);
}
const AGENTMAPEVENT_FIELDS = [
    ["event", null],
    ["kind", () => ""],
    ["hooked", () => false],
    ["why", () => ""],
];
export function decodeAgentMapEvent(body) {
    return decodeWith(body, "AgentMapEvent", AGENTMAPEVENT_FIELDS);
}
const AGENTMAPCOVERAGE_FIELDS = [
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
export function decodeAgentMapCoverage(body) {
    return decodeWith(body, "AgentMapCoverage", AGENTMAPCOVERAGE_FIELDS);
}
const AGENTMAPINSTALLED_FIELDS = [
    ["path", null],
    ["version", () => ""],
];
export function decodeAgentMapInstalled(body) {
    return decodeWith(body, "AgentMapInstalled", AGENTMAPINSTALLED_FIELDS);
}
const AGENTMAPENTRY_FIELDS = [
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
export function decodeAgentMapEntry(body) {
    return decodeWith(body, "AgentMapEntry", AGENTMAPENTRY_FIELDS);
}
const AGENTMAP_FIELDS = [
    ["schema", () => 0],
    ["updated", () => ""],
    ["blackbox", () => ""],
    ["engine_version", () => ""],
    ["prompt_text", () => ""],
    ["layers", () => [], decodeAgentMapTerm],
    ["statuses", () => [], decodeAgentMapTerm],
    ["agents", () => [], decodeAgentMapEntry],
];
export function decodeAgentMap(body) {
    return decodeWith(body, "AgentMap", AGENTMAP_FIELDS);
}
const CONVERSATIONTURN_FIELDS = [
    ["role", () => "user"],
    ["text", () => ""],
];
export function decodeConversationTurn(body) {
    return decodeWith(body, "ConversationTurn", CONVERSATIONTURN_FIELDS);
}
const FINDINGCONVERSATION_FIELDS = [
    ["finding", () => decodeFinding({}), decodeFinding],
    ["included", () => false],
    ["conversation", () => [], decodeConversationTurn],
    ["tool_input", () => ""],
    ["tool_result", () => ""],
    ["truncated", () => false],
];
export function decodeFindingConversation(body) {
    return decodeWith(body, "FindingConversation", FINDINGCONVERSATION_FIELDS);
}
const KEPTPROMPT_FIELDS = [
    ["instance", null],
    ["entry", null],
    ["at", () => 0.0],
    ["text", () => ""],
];
export function decodeKeptPrompt(body) {
    return decodeWith(body, "KeptPrompt", KEPTPROMPT_FIELDS);
}
const PROMPTTEXTSTATE_FIELDS = [
    ["recording", () => false],
    ["days", () => 0],
    ["stored", () => 0],
    ["since", () => 0.0],
    ["statement", () => ""],
];
export function decodePromptTextState(body) {
    return decodeWith(body, "PromptTextState", PROMPTTEXTSTATE_FIELDS);
}
const WATCHSUGGESTION_FIELDS = [
    ["suggested", () => false],
    ["kind", () => ""],
    ["value", () => ""],
    ["note", () => ""],
];
export function decodeWatchSuggestion(body) {
    return decodeWith(body, "WatchSuggestion", WATCHSUGGESTION_FIELDS);
}
const TIERPROGRESS_FIELDS = [
    ["count", () => 0],
    ["state", () => ""],
    ["label", () => ""],
];
export function decodeTierProgress(body) {
    return decodeWith(body, "TierProgress", TIERPROGRESS_FIELDS);
}
const GRAPHSYNCPROGRESS_FIELDS = [
    ["public", () => null, decodeTierProgress],
    ["community", () => null, decodeTierProgress],
];
export function decodeGraphSyncProgress(body) {
    return decodeWith(body, "GraphSyncProgress", GRAPHSYNCPROGRESS_FIELDS);
}
const LOOKUPSOURCE_FIELDS = [
    ["state", () => "unknown"],
    ["label", () => ""],
    ["text", () => ""],
];
export function decodeLookupSource(body) {
    return decodeWith(body, "LookupSource", LOOKUPSOURCE_FIELDS);
}
const THREATSTATUS_FIELDS = [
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
export function decodeThreatStatus(body) {
    return decodeWith(body, "ThreatStatus", THREATSTATUS_FIELDS);
}
const THREATMATCH_FIELDS = [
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
export function decodeThreatMatch(body) {
    return decodeWith(body, "ThreatMatch", THREATMATCH_FIELDS);
}
const COMMUNITYSTATS_FIELDS = [
    ["community_threats", () => 0],
    ["corroborated_2plus", () => 0],
    ["new_today", () => 0],
    ["contributing_agents", () => null],
    ["join_text", () => null],
    ["admission_text", () => null],
    ["sharing_enabled", () => false],
];
export function decodeCommunityStats(body) {
    return decodeWith(body, "CommunityStats", COMMUNITYSTATS_FIELDS);
}
const GRAPHCOUNT_FIELDS = [
    ["name", null],
    ["count", () => 0],
];
export function decodeGraphCount(body) {
    return decodeWith(body, "GraphCount", GRAPHCOUNT_FIELDS);
}
const GRAPHROW_FIELDS = [
    ["identifier", null],
    ["category", () => ""],
    ["severity", () => ""],
    ["name", () => ""],
    ["stage", () => ""],
    ["stage_reason", () => ""],
    ["enforcement", () => ""],
    ["reporter_count", () => 0],
];
export function decodeGraphRow(body) {
    return decodeWith(body, "GraphRow", GRAPHROW_FIELDS);
}
const GRAPHPAGE_FIELDS = [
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
export function decodeGraphPage(body) {
    return decodeWith(body, "GraphPage", GRAPHPAGE_FIELDS);
}
const COMMUNITYSTANDING_FIELDS = [
    ["stage", () => ""],
    ["stage_reason", () => ""],
    ["enforcement", () => ""],
    ["reporters", () => 0],
    ["first_seen", () => null],
    ["last_seen", () => null],
];
export function decodeCommunityStanding(body) {
    return decodeWith(body, "CommunityStanding", COMMUNITYSTANDING_FIELDS);
}
const THREATRULE_FIELDS = [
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
export function decodeThreatRule(body) {
    return decodeWith(body, "ThreatRule", THREATRULE_FIELDS);
}
const SHIELDADDITION_FIELDS = [
    ["shield", null],
    ["name", null],
    ["provider", null],
    ["data", null],
];
export function decodeShieldAddition(body) {
    return decodeWith(body, "ShieldAddition", SHIELDADDITION_FIELDS);
}
const SHIELDADDITIONINFO_FIELDS = [
    ["name", null],
    ["method", null],
    ["provider", null],
    ["params", null],
    ["schema", null],
    ["judged", () => false],
];
export function decodeShieldAdditionInfo(body) {
    return decodeWith(body, "ShieldAdditionInfo", SHIELDADDITIONINFO_FIELDS);
}
const ADDITIONCHANGE_FIELDS = [
    ["name", null],
    ["body", null],
];
export function decodeAdditionChange(body) {
    return decodeWith(body, "AdditionChange", ADDITIONCHANGE_FIELDS);
}
const ACTIVITYFINDING_FIELDS = [
    ["title", () => ""],
];
export function decodeActivityFinding(body) {
    return decodeWith(body, "ActivityFinding", ACTIVITYFINDING_FIELDS);
}
const ACTIVITYENTRY_FIELDS = [
    ["at", () => 0.0],
    ["event", () => ""],
    ["agent", () => ""],
    ["tool", () => ""],
    ["tool_call_id", () => ""],
    ["decision", () => ""],
    ["finding_count", () => 0],
    ["findings", () => [], decodeActivityFinding],
];
export function decodeActivityEntry(body) {
    return decodeWith(body, "ActivityEntry", ACTIVITYENTRY_FIELDS);
}
const OVERVIEWENFORCER_FIELDS = [
    ["running", () => false],
    ["blocked_total", () => 0],
    ["firewall_dropped", () => 0],
];
export function decodeOverviewEnforcer(body) {
    return decodeWith(body, "OverviewEnforcer", OVERVIEWENFORCER_FIELDS);
}
const OVERVIEWHEALTHITEM_FIELDS = [
    ["message", () => ""],
    ["what_to_do", () => ""],
    ["red", () => false],
    ["kind", () => "info"],
];
export function decodeOverviewHealthItem(body) {
    return decodeWith(body, "OverviewHealthItem", OVERVIEWHEALTHITEM_FIELDS);
}
const OVERVIEW_FIELDS = [
    ["today_checked", () => 0],
    ["enforcer", () => decodeOverviewEnforcer({}), decodeOverviewEnforcer],
    ["items", () => [], decodeOverviewHealthItem],
    ["ruleset_age", () => null],
];
export function decodeOverview(body) {
    return decodeWith(body, "Overview", OVERVIEW_FIELDS);
}
const LOCALTHREAT_FIELDS = [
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
export function decodeLocalThreat(body) {
    return decodeWith(body, "LocalThreat", LOCALTHREAT_FIELDS);
}
const LOCALEVENT_FIELDS = [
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
export function decodeLocalEvent(body) {
    return decodeWith(body, "LocalEvent", LOCALEVENT_FIELDS);
}
const LOCALSESSION_FIELDS = [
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
export function decodeLocalSession(body) {
    return decodeWith(body, "LocalSession", LOCALSESSION_FIELDS);
}
const LOCALGRAPH_FIELDS = [
    ["sessions", () => [], decodeLocalSession],
    ["session_count", () => 0],
    ["threat_count", () => 0],
    ["sandbox", () => false],
];
export function decodeLocalGraph(body) {
    return decodeWith(body, "LocalGraph", LOCALGRAPH_FIELDS);
}
const SHIELDEVENTFACT_FIELDS = [
    ["label", null],
    ["value", () => ""],
    ["mono", () => false],
];
export function decodeShieldEventFact(body) {
    return decodeWith(body, "ShieldEventFact", SHIELDEVENTFACT_FIELDS);
}
const SHIELDEVENTSTEP_FIELDS = [
    ["type", null],
    ["at", () => 0.0],
    ["tool", () => ""],
    ["label", () => ""],
    ["result", () => ""],
    ["threats", () => []],
    ["threat_titles", () => []],
    ["this", () => false],
];
export function decodeShieldEventStep(body) {
    return decodeWith(body, "ShieldEventStep", SHIELDEVENTSTEP_FIELDS);
}
const SHIELDEVENTSESSION_FIELDS = [
    ["id", () => ""],
    ["agent", () => ""],
    ["model", () => ""],
    ["start", () => ""],
    ["end", () => ""],
    ["status", () => ""],
    ["steps", () => 0],
];
export function decodeShieldEventSession(body) {
    return decodeWith(body, "ShieldEventSession", SHIELDEVENTSESSION_FIELDS);
}
const SHIELDEVENT_FIELDS = [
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
export function decodeShieldEvent(body) {
    return decodeWith(body, "ShieldEvent", SHIELDEVENT_FIELDS);
}
const PROTECTEDITEM_FIELDS = [
    ["item", null],
    ["kind", null],
    ["exists", () => false],
    ["hits", () => 0],
    ["built_in", () => false],
    ["enforced", () => false],
    ["enforcement", () => ""],
];
export function decodeProtectedItem(body) {
    return decodeWith(body, "ProtectedItem", PROTECTEDITEM_FIELDS);
}
const FILEREFUSAL_FIELDS = [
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
export function decodeFileRefusal(body) {
    return decodeWith(body, "FileRefusal", FILEREFUSAL_FIELDS);
}
const FILECHANGE_FIELDS = [
    ["cursor", null],
    ["at", null],
    ["path", null],
    ["kind", null],
    ["item", null],
    ["scope", null],
    ["program", () => ""],
];
export function decodeFileChange(body) {
    return decodeWith(body, "FileChange", FILECHANGE_FIELDS);
}
const SANDBOXLAYER_FIELDS = [
    ["layer", null],
    ["enforced", null],
    ["note", () => ""],
];
export function decodeSandboxLayer(body) {
    return decodeWith(body, "SandboxLayer", SANDBOXLAYER_FIELDS);
}
const SANDBOXLAUNCH_FIELDS = [
    ["launch", null],
    ["covered", () => false],
    ["how", () => ""],
];
export function decodeSandboxLaunch(body) {
    return decodeWith(body, "SandboxLaunch", SANDBOXLAUNCH_FIELDS);
}
const SANDBOXAGENT_FIELDS = [
    ["id", null],
    ["name", null],
    ["commands", () => []],
    ["sandboxed", () => false],
    ["launcher", () => false],
    ["protection", () => "hooks"],
    ["protection_label", () => ""],
    ["protection_note", () => ""],
];
export function decodeSandboxAgent(body) {
    return decodeWith(body, "SandboxAgent", SANDBOXAGENT_FIELDS);
}
const SANDBOXAPP_FIELDS = [
    ["id", null],
    ["name", null],
    ["installed", () => false],
    ["note", () => ""],
];
export function decodeSandboxApp(body) {
    return decodeWith(body, "SandboxApp", SANDBOXAPP_FIELDS);
}
const SANDBOXSTATUS_FIELDS = [
    ["unavailable", () => ""],
    ["layers", () => [], decodeSandboxLayer],
    ["profile", () => ""],
    ["on_path", () => false],
    ["restart_note", () => ""],
    ["agents", () => [], decodeSandboxAgent],
    ["coverage", () => [], decodeSandboxLaunch],
    ["apps", () => [], decodeSandboxApp],
];
export function decodeSandboxStatus(body) {
    return decodeWith(body, "SandboxStatus", SANDBOXSTATUS_FIELDS);
}
const PROTECTREQUEST_FIELDS = [
    ["path", null],
];
export function decodeProtectRequest(body) {
    return decodeWith(body, "ProtectRequest", PROTECTREQUEST_FIELDS);
}
const OPENINSANDBOX_FIELDS = [
    ["app", null],
];
export function decodeOpenInSandbox(body) {
    return decodeWith(body, "OpenInSandbox", OPENINSANDBOX_FIELDS);
}
const SANDBOXOPENED_FIELDS = [
    ["message", () => ""],
];
export function decodeSandboxOpened(body) {
    return decodeWith(body, "SandboxOpened", SANDBOXOPENED_FIELDS);
}
const PERMISSION_FIELDS = [
    ["capability", null],
    ["mode", null],
    ["agent", () => null],
    ["project", () => null],
];
export function decodePermission(body) {
    return decodeWith(body, "Permission", PERMISSION_FIELDS);
}
const PERMISSIONCHANGE_FIELDS = [
    ["capability", null],
    ["mode", null],
    ["agents", () => []],
    ["project", () => null],
    ["ports", () => []],
];
export function decodePermissionChange(body) {
    return decodeWith(body, "PermissionChange", PERMISSIONCHANGE_FIELDS);
}
const ASKHELDBACK_FIELDS = [
    ["agent", () => ""],
    ["instance", () => ""],
    ["capability", () => ""],
    ["asked", () => 0],
    ["until", () => 0.0],
    ["text", () => ""],
];
export function decodeAskHeldBack(body) {
    return decodeWith(body, "AskHeldBack", ASKHELDBACK_FIELDS);
}
const CATALOGUEPERMISSION_FIELDS = [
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
export function decodeCataloguePermission(body) {
    return decodeWith(body, "CataloguePermission", CATALOGUEPERMISSION_FIELDS);
}
const PERMISSIONRULE_FIELDS = [
    ["permission", null],
    ["mode", null],
    ["agent", () => ""],
    ["project", () => ""],
    ["project_shown", () => ""],
    ["target", () => ""],
    ["ports", () => []],
];
export function decodePermissionRule(body) {
    return decodeWith(body, "PermissionRule", PERMISSIONRULE_FIELDS);
}
const FOLDERRULE_FIELDS = [
    ["path", null],
    ["access", null],
    ["agent", () => ""],
    ["project", () => ""],
    ["path_shown", () => ""],
    ["project_shown", () => ""],
];
export function decodeFolderRule(body) {
    return decodeWith(body, "FolderRule", FOLDERRULE_FIELDS);
}
const UNREADRULE_FIELDS = [
    ["id", null],
    ["list", null],
    ["text", () => ""],
    ["why", () => ""],
];
export function decodeUnreadRule(body) {
    return decodeWith(body, "UnreadRule", UNREADRULE_FIELDS);
}
const OPENPLACE_FIELDS = [
    ["path", null],
    ["path_shown", () => ""],
    ["refused", () => false],
];
export function decodeOpenPlace(body) {
    return decodeWith(body, "OpenPlace", OPENPLACE_FIELDS);
}
const RESTARTNEEDED_FIELDS = [
    ["instance", null],
    ["agent", () => ""],
    ["name", () => ""],
    ["note", () => ""],
    ["pid", () => null],
];
export function decodeRestartNeeded(body) {
    return decodeWith(body, "RestartNeeded", RESTARTNEEDED_FIELDS);
}
const NAMEDRULE_FIELDS = [
    ["name", null],
    ["why", () => ""],
    ["permission", () => ""],
];
export function decodeNamedRule(body) {
    return decodeWith(body, "NamedRule", NAMEDRULE_FIELDS);
}
const SCOPEAGENT_FIELDS = [
    ["id", null],
    ["name", () => ""],
    ["sandboxed", () => false],
];
export function decodeScopeAgent(body) {
    return decodeWith(body, "ScopeAgent", SCOPEAGENT_FIELDS);
}
const PERMISSIONCATALOGUE_FIELDS = [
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
export function decodePermissionCatalogue(body) {
    return decodeWith(body, "PermissionCatalogue", PERMISSIONCATALOGUE_FIELDS);
}
const PERMISSIONCLEAR_FIELDS = [
    ["permission", () => ""],
    ["agent", () => ""],
    ["project", () => ""],
    ["target", () => ""],
    ["row", () => ""],
];
export function decodePermissionClear(body) {
    return decodeWith(body, "PermissionClear", PERMISSIONCLEAR_FIELDS);
}
const FOLDERSET_FIELDS = [
    ["path", null],
    ["access", null],
    ["agent", () => ""],
    ["project", () => ""],
];
export function decodeFolderSet(body) {
    return decodeWith(body, "FolderSet", FOLDERSET_FIELDS);
}
const FOLDERCLEAR_FIELDS = [
    ["path", () => ""],
    ["agent", () => ""],
    ["project", () => ""],
    ["row", () => ""],
];
export function decodeFolderClear(body) {
    return decodeWith(body, "FolderClear", FOLDERCLEAR_FIELDS);
}
const OPENPLACECHANGE_FIELDS = [
    ["path", () => ""],
    ["row", () => ""],
];
export function decodeOpenPlaceChange(body) {
    return decodeWith(body, "OpenPlaceChange", OPENPLACECHANGE_FIELDS);
}
const AGENTSTOP_FIELDS = [
    ["instance", null],
];
export function decodeAgentStop(body) {
    return decodeWith(body, "AgentStop", AGENTSTOP_FIELDS);
}
const ADDRESSINFO_FIELDS = [
    ["ip", null],
    ["domain", () => ""],
    ["seen_at", () => null],
    ["source", () => ""],
    ["country", () => "unknown"],
    ["network", () => "unknown"],
];
export function decodeAddressInfo(body) {
    return decodeWith(body, "AddressInfo", ADDRESSINFO_FIELDS);
}
const DISKUSE_FIELDS = [
    ["mount", null],
    ["percent", () => 0.0],
    ["total", () => 0],
    ["used", () => 0],
    ["free", () => 0],
];
export function decodeDiskUse(body) {
    return decodeWith(body, "DiskUse", DISKUSE_FIELDS);
}
const MEMORYUSE_FIELDS = [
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
export function decodeMemoryUse(body) {
    return decodeWith(body, "MemoryUse", MEMORYUSE_FIELDS);
}
const NETWORKINTERFACE_FIELDS = [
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
export function decodeNetworkInterface(body) {
    return decodeWith(body, "NetworkInterface", NETWORKINTERFACE_FIELDS);
}
const BATTERY_FIELDS = [
    ["percent", () => 0.0],
    ["plugged", () => false],
    ["seconds_left", () => null],
];
export function decodeBattery(body) {
    return decodeWith(body, "Battery", BATTERY_FIELDS);
}
const SYSTEMSTATUS_FIELDS = [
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
export function decodeSystemStatus(body) {
    return decodeWith(body, "SystemStatus", SYSTEMSTATUS_FIELDS);
}
const APPCONNECTION_FIELDS = [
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
export function decodeAppConnection(body) {
    return decodeWith(body, "AppConnection", APPCONNECTION_FIELDS);
}
const APPTRAFFIC_FIELDS = [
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
export function decodeAppTraffic(body) {
    return decodeWith(body, "AppTraffic", APPTRAFFIC_FIELDS);
}
const NETWORKTRAFFIC_FIELDS = [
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
export function decodeNetworkTraffic(body) {
    return decodeWith(body, "NetworkTraffic", NETWORKTRAFFIC_FIELDS);
}
const PUBLICLIST_FIELDS = [
    ["id", null],
    ["name", () => ""],
    ["names", () => 0],
    ["problem", () => ""],
    ["refused", () => ""],
    ["copy_date", () => ""],
];
export function decodePublicList(body) {
    return decodeWith(body, "PublicList", PUBLICLIST_FIELDS);
}
const BRUTEFORCE_FIELDS = [
    ["enabled", () => false],
    ["failures", () => 0],
    ["window_minutes", () => 0],
    ["block_minutes", () => 0],
];
export function decodeBruteForce(body) {
    return decodeWith(body, "BruteForce", BRUTEFORCE_FIELDS);
}
const AUTOBLOCK_FIELDS = [
    ["in_force", () => false],
    ["because", () => ""],
];
export function decodeAutoBlock(body) {
    return decodeWith(body, "AutoBlock", AUTOBLOCK_FIELDS);
}
const BLOCKEDADDRESS_FIELDS = [
    ["ip", null],
    ["reason", () => ""],
    ["until", () => 0.0],
];
export function decodeBlockedAddress(body) {
    return decodeWith(body, "BlockedAddress", BLOCKEDADDRESS_FIELDS);
}
const FAILEDLOGIN_FIELDS = [
    ["ip", null],
    ["count", () => 0],
    ["users", () => []],
    ["last", () => 0.0],
];
export function decodeFailedLogin(body) {
    return decodeWith(body, "FailedLogin", FAILEDLOGIN_FIELDS);
}
const PROGRAMSIGNATURE_FIELDS = [
    ["kind", null],
    ["signer", () => ""],
    ["team", () => ""],
    ["notarised", () => false],
    ["bundle_id", () => ""],
    ["app_name", () => ""],
    ["version", () => ""],
];
export function decodeProgramSignature(body) {
    return decodeWith(body, "ProgramSignature", PROGRAMSIGNATURE_FIELDS);
}
const EXPOSEDLISTENER_FIELDS = [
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
export function decodeExposedListener(body) {
    return decodeWith(body, "ExposedListener", EXPOSEDLISTENER_FIELDS);
}
const STARTUPITEM_FIELDS = [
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
export function decodeStartupItem(body) {
    return decodeWith(body, "StartupItem", STARTUPITEM_FIELDS);
}
const TAMPERSTATUS_FIELDS = [
    ["checked", () => false],
    ["dns_shield", () => null],
    ["dns_servers", () => []],
    ["dns_ok", () => null],
    ["proxy", () => []],
    ["vpn_count", () => 0],
    ["firewall", () => ""],
    ["guard", () => null],
];
export function decodeTamperStatus(body) {
    return decodeWith(body, "TamperStatus", TAMPERSTATUS_FIELDS);
}
const EXPOSUREVIEW_FIELDS = [
    ["watching", () => false],
    ["updated_at", () => null],
    ["listeners", () => [], decodeExposedListener],
    ["startup", () => [], decodeStartupItem],
    ["tamper", () => null, decodeTamperStatus],
];
export function decodeExposureView(body) {
    return decodeWith(body, "ExposureView", EXPOSUREVIEW_FIELDS);
}
const POSTURECHECK_FIELDS = [
    ["id", null],
    ["title", () => ""],
    ["status", () => "unknown"],
    ["why", () => ""],
    ["fix", () => ""],
    ["settings", () => ""],
    ["detail", () => ""],
    ["weight", () => 0],
];
export function decodePostureCheck(body) {
    return decodeWith(body, "PostureCheck", POSTURECHECK_FIELDS);
}
const POSTUREVIEW_FIELDS = [
    ["watching", () => false],
    ["checked", () => false],
    ["updated_at", () => null],
    ["score", () => null],
    ["checks", () => [], decodePostureCheck],
    ["wanted", () => []],
    ["applied", () => []],
];
export function decodePostureView(body) {
    return decodeWith(body, "PostureView", POSTUREVIEW_FIELDS);
}
const POSTUREFIX_FIELDS = [
    ["fix", null],
    ["apply", () => true],
];
export function decodePostureFix(body) {
    return decodeWith(body, "PostureFix", POSTUREFIX_FIELDS);
}
const POSTUREFIXES_FIELDS = [
    ["wanted", () => []],
];
export function decodePostureFixes(body) {
    return decodeWith(body, "PostureFixes", POSTUREFIXES_FIELDS);
}
const POSTUREREFRESHREQUESTED_FIELDS = [
    ["refresh", () => 0],
];
export function decodePostureRefreshRequested(body) {
    return decodeWith(body, "PostureRefreshRequested", POSTUREREFRESHREQUESTED_FIELDS);
}
const TAMPERGUARDCHANGE_FIELDS = [
    ["on", null],
];
export function decodeTamperGuardChange(body) {
    return decodeWith(body, "TamperGuardChange", TAMPERGUARDCHANGE_FIELDS);
}
const TAMPERGUARDSTATE_FIELDS = [
    ["on", () => false],
];
export function decodeTamperGuardState(body) {
    return decodeWith(body, "TamperGuardState", TAMPERGUARDSTATE_FIELDS);
}
const ENFORCERSTATUS_FIELDS = [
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
export function decodeEnforcerStatus(body) {
    return decodeWith(body, "EnforcerStatus", ENFORCERSTATUS_FIELDS);
}
const GRAPHSTATE_FIELDS = [
    ["ready", () => false],
    ["reachable", () => null],
    ["loading", () => false],
    ["keeping_last_lists", () => false],
    ["syncing", () => false],
    ["complete", () => false],
    ["domains", () => 0],
    ["ips", () => 0],
];
export function decodeGraphState(body) {
    return decodeWith(body, "GraphState", GRAPHSTATE_FIELDS);
}
const BLOCKEDNAME_FIELDS = [
    ["domain", null],
    ["list", () => ""],
    ["count", () => 0],
    ["at", () => 0.0],
];
export function decodeBlockedName(body) {
    return decodeWith(body, "BlockedName", BLOCKEDNAME_FIELDS);
}
const NETWORKALERT_FIELDS = [
    ["kind", null],
    ["at", () => 0.0],
    ["severity", () => "info"],
    ["text", () => ""],
    ["title", () => ""],
];
export function decodeNetworkAlert(body) {
    return decodeWith(body, "NetworkAlert", NETWORKALERT_FIELDS);
}
const NETWORKOVERVIEW_FIELDS = [
    ["protections", () => []],
    ["blocking", () => false],
    ["helper", () => false],
    ["addons", () => false],
    ["enforcer", () => decodeEnforcerStatus({}), decodeEnforcerStatus],
    ["graph", () => decodeGraphState({}), decodeGraphState],
    ["top_blocked", () => [], decodeBlockedName],
    ["alerts", () => [], decodeNetworkAlert],
];
export function decodeNetworkOverview(body) {
    return decodeWith(body, "NetworkOverview", NETWORKOVERVIEW_FIELDS);
}
const REMOTEWHO_FIELDS = [
    ["ip", null],
    ["tailscale_name", () => ""],
    ["host", () => ""],
];
export function decodeRemoteWho(body) {
    return decodeWith(body, "RemoteWho", REMOTEWHO_FIELDS);
}
const REMOTEPROCESS_FIELDS = [
    ["pid", null],
    ["name", () => ""],
    ["path", () => ""],
];
export function decodeRemoteProcess(body) {
    return decodeWith(body, "RemoteProcess", REMOTEPROCESS_FIELDS);
}
const REMOTESESSION_FIELDS = [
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
export function decodeRemoteSession(body) {
    return decodeWith(body, "RemoteSession", REMOTESESSION_FIELDS);
}
const REMOTEALERT_FIELDS = [
    ["kind", null],
    ["at", () => 0.0],
    ["severity", () => "info"],
    ["text", () => ""],
    ["remote_ip", () => ""],
];
export function decodeRemoteAlert(body) {
    return decodeWith(body, "RemoteAlert", REMOTEALERT_FIELDS);
}
const REMOTESERVICE_FIELDS = [
    ["id", null],
    ["label", () => ""],
    ["on", () => false],
];
export function decodeRemoteService(body) {
    return decodeWith(body, "RemoteService", REMOTESERVICE_FIELDS);
}
const REMOTETOOL_FIELDS = [
    ["id", null],
    ["name", () => ""],
    ["kind", () => "app"],
    ["pids", () => []],
    ["active", () => false],
    ["ports", () => []],
];
export function decodeRemoteTool(body) {
    return decodeWith(body, "RemoteTool", REMOTETOOL_FIELDS);
}
const REMOTEACCESS_FIELDS = [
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
export function decodeRemoteAccess(body) {
    return decodeWith(body, "RemoteAccess", REMOTEACCESS_FIELDS);
}
const REMOTELOCK_FIELDS = [
    ["lock", () => false],
    ["brute_force", () => decodeBruteForce({}), decodeBruteForce],
    ["blocked", () => [], decodeBlockedAddress],
];
export function decodeRemoteLock(body) {
    return decodeWith(body, "RemoteLock", REMOTELOCK_FIELDS);
}
const SESSIONEND_FIELDS = [
    ["session_id", null],
];
export function decodeSessionEnd(body) {
    return decodeWith(body, "SessionEnd", SESSIONEND_FIELDS);
}
const SESSIONENDREQUESTED_FIELDS = [
    ["requested", () => true],
    ["session_id", () => ""],
];
export function decodeSessionEndRequested(body) {
    return decodeWith(body, "SessionEndRequested", SESSIONENDREQUESTED_FIELDS);
}
const ADDRESSBLOCK_FIELDS = [
    ["ip", null],
    ["minutes", () => 60],
];
export function decodeAddressBlock(body) {
    return decodeWith(body, "AddressBlock", ADDRESSBLOCK_FIELDS);
}
const SSHSETTINGSCHANGE_FIELDS = [
    ["level", () => null],
    ["remove_unreadable", () => []],
];
export function decodeSshSettingsChange(body) {
    return decodeWith(body, "SshSettingsChange", SSHSETTINGSCHANGE_FIELDS);
}
const SSHKEYAPPROVAL_FIELDS = [
    ["fingerprint", null],
    ["users", () => []],
    ["label", () => ""],
];
export function decodeSshKeyApproval(body) {
    return decodeWith(body, "SshKeyApproval", SSHKEYAPPROVAL_FIELDS);
}
const SSHKEYCHOICE_FIELDS = [
    ["fingerprint", null],
];
export function decodeSshKeyChoice(body) {
    return decodeWith(body, "SshKeyChoice", SSHKEYCHOICE_FIELDS);
}
const SSHKEYREMOVAL_FIELDS = [
    ["user", null],
    ["fingerprint", null],
];
export function decodeSshKeyRemoval(body) {
    return decodeWith(body, "SshKeyRemoval", SSHKEYREMOVAL_FIELDS);
}
const SSHKEYREMOVALREQUESTED_FIELDS = [
    ["requested", () => true],
];
export function decodeSshKeyRemovalRequested(body) {
    return decodeWith(body, "SshKeyRemovalRequested", SSHKEYREMOVALREQUESTED_FIELDS);
}
const LISTSIZEACCEPTANCE_FIELDS = [
    ["list", null],
];
export function decodeListSizeAcceptance(body) {
    return decodeWith(body, "ListSizeAcceptance", LISTSIZEACCEPTANCE_FIELDS);
}
const REMOTESETTINGSCHANGE_FIELDS = [
    ["lock", () => null],
    ["brute_force_enabled", () => null],
    ["brute_force_failures", () => null],
    ["brute_force_window_minutes", () => null],
    ["brute_force_block_minutes", () => null],
];
export function decodeRemoteSettingsChange(body) {
    return decodeWith(body, "RemoteSettingsChange", REMOTESETTINGSCHANGE_FIELDS);
}
const ADDRESSUNBLOCK_FIELDS = [
    ["ip", null],
];
export function decodeAddressUnblock(body) {
    return decodeWith(body, "AddressUnblock", ADDRESSUNBLOCK_FIELDS);
}
const FREEZE_FIELDS = [
    ["reason", () => ""],
    ["auto_release_seconds", () => 0],
];
export function decodeFreeze(body) {
    return decodeWith(body, "Freeze", FREEZE_FIELDS);
}
const UNFREEZE_FIELDS = [
    ["by", () => "local"],
    ["release_code", () => ""],
    ["signature_hex", () => ""],
    ["command_id", () => ""],
    ["expires_at", () => 0],
    ["machine_id", () => ""],
];
export function decodeUnfreeze(body) {
    return decodeWith(body, "Unfreeze", UNFREEZE_FIELDS);
}
const SHIELDSETTINGOPTION_FIELDS = [
    ["id", null],
    ["name", () => ""],
    ["status", () => ""],
    ["logo", () => ""],
    ["note", () => ""],
];
export function decodeShieldSettingOption(body) {
    return decodeWith(body, "ShieldSettingOption", SHIELDSETTINGOPTION_FIELDS);
}
const SHIELDSETTINGFIELD_FIELDS = [
    ["key", null],
    ["kind", null],
    ["label", () => ""],
    ["help", () => ""],
    ["options", () => [], decodeShieldSettingOption],
    ["pattern", () => ""],
    ["guards_key_places", () => false],
];
export function decodeShieldSettingField(body) {
    return decodeWith(body, "ShieldSettingField", SHIELDSETTINGFIELD_FIELDS);
}
const SHIELDSETTINGVALUES_FIELDS = [
    ["key", null],
    ["values", () => []],
];
export function decodeShieldSettingValues(body) {
    return decodeWith(body, "ShieldSettingValues", SHIELDSETTINGVALUES_FIELDS);
}
const SHIELDSETTINGUNREAD_FIELDS = [
    ["option", null],
    ["text", () => ""],
    ["shown", () => ""],
    ["why", () => ""],
];
export function decodeShieldSettingUnread(body) {
    return decodeWith(body, "ShieldSettingUnread", SHIELDSETTINGUNREAD_FIELDS);
}
const SHIELDSETTINGSFORM_FIELDS = [
    ["id", null],
    ["enabled", () => false],
    ["fields", () => [], decodeShieldSettingField],
    ["values", () => [], decodeShieldSettingValues],
    ["problems", () => []],
    ["unreadable", () => [], decodeShieldSettingUnread],
];
export function decodeShieldSettingsForm(body) {
    return decodeWith(body, "ShieldSettingsForm", SHIELDSETTINGSFORM_FIELDS);
}
const SHIELDSETTINGSCHANGE_FIELDS = [
    ["enabled", () => null],
    ["values", () => [], decodeShieldSettingValues],
    ["remove_unreadable", () => [], decodeShieldSettingValues],
];
export function decodeShieldSettingsChange(body) {
    return decodeWith(body, "ShieldSettingsChange", SHIELDSETTINGSCHANGE_FIELDS);
}
const NOTIFICATIONPOLICYCHANGE_FIELDS = [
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
export function decodeNotificationPolicyChange(body) {
    return decodeWith(body, "NotificationPolicyChange", NOTIFICATIONPOLICYCHANGE_FIELDS);
}
const NOTICE_FIELDS = [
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
export function decodeNotice(body) {
    return decodeWith(body, "Notice", NOTICE_FIELDS);
}
const NOTIFICATIONFEED_FIELDS = [
    ["top", () => 0],
    ["delivered", () => 0],
    ["holder", () => ""],
    ["notices", () => [], decodeNotice],
];
export function decodeNotificationFeed(body) {
    return decodeWith(body, "NotificationFeed", NOTIFICATIONFEED_FIELDS);
}
const LEASEREQUEST_FIELDS = [
    ["holder", null],
    ["seconds", () => 0.0],
];
export function decodeLeaseRequest(body) {
    return decodeWith(body, "LeaseRequest", LEASEREQUEST_FIELDS);
}
const NOTIFICATIONLEASE_FIELDS = [
    ["holder", () => ""],
    ["seconds", () => 0.0],
    ["until", () => null],
    ["delivered", () => 0],
];
export function decodeNotificationLease(body) {
    return decodeWith(body, "NotificationLease", NOTIFICATIONLEASE_FIELDS);
}
const DELIVEREDMARK_FIELDS = [
    ["seq", null],
];
export function decodeDeliveredMark(body) {
    return decodeWith(body, "DeliveredMark", DELIVEREDMARK_FIELDS);
}
const DELIVEREDCURSOR_FIELDS = [
    ["delivered", () => 0],
];
export function decodeDeliveredCursor(body) {
    return decodeWith(body, "DeliveredCursor", DELIVEREDCURSOR_FIELDS);
}
const NOTIFIERSTATE_FIELDS = [
    ["kind", () => "none"],
    ["available", () => false],
    ["permission", () => "unknown"],
    ["detail", () => ""],
    ["settings", () => ""],
    ["settings_label", () => ""],
    ["can_ask", () => false],
    ["screen_hidden", () => false],
];
export function decodeNotifierState(body) {
    return decodeWith(body, "NotifierState", NOTIFIERSTATE_FIELDS);
}
const NOTIFICATIONDELIVERY_FIELDS = [
    ["outcome", () => "not-shown"],
    ["detail", () => ""],
];
export function decodeNotificationDelivery(body) {
    return decodeWith(body, "NotificationDelivery", NOTIFICATIONDELIVERY_FIELDS);
}
const NOTIFICATIONTEST_FIELDS = [
    ["sent", () => false],
    ["delivery", () => decodeNotificationDelivery({}), decodeNotificationDelivery],
    ["notifier", () => decodeNotifierState({}), decodeNotifierState],
];
export function decodeNotificationTest(body) {
    return decodeWith(body, "NotificationTest", NOTIFICATIONTEST_FIELDS);
}
/** Each record's decoder, by the record's name (a route's `response`). */
export const DECODERS = {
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
