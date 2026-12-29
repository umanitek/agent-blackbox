"""The ``blackbox`` command — argument parsing and dispatch only.

:func:`setup_cli` builds the sub-commands and wires each to its feature
package's handler (``chat``, ``sync``, ``attach``, ``community``, ``dashboard``,
``detection``); ``status`` lives here because it summarizes all of them. No
feature logic belongs in this file.

Usage (Hermes registers it): ``ctx.register_cli_command("blackbox", ..., setup_cli)``.
"""

from __future__ import annotations

import argparse
import logging
from typing import Any, Optional
import time
from . import attach, audit, community, ruleset, shields, sync
from .approvals import add_terminal_parsers, stop_new_agents
from .kernel import agent_hosts, health, node_pause, system_helper
from .kernel.config import load_blackbox_config, reads_graph_directly
from .kernel.dkg_client import DkgClient, DkgError
from .kernel.store import current_store_url
from .attach import add_attach_parsers
from .chat import add_blackbox_chat_args, add_lookup_parser, cmd_chat, rules_from_engine
from .community import add_report_parser, print_community_status
from .curate import add_curate_parser, status_health_items
from .dashboard import cmd_dashboard
from .detection import cmd_setup_llm
from .overrides import add_rules_parser
from .setup import add_setup_parser
from .semantic import add_semantic_parser

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# argparse wiring
# ---------------------------------------------------------------------------


def setup_cli(parser: argparse.ArgumentParser) -> None:
    """Build the ``hermes blackbox`` subparser tree."""
    parser.set_defaults(func=cmd_chat)
    sub = parser.add_subparsers(dest="blackbox_command")

    chat = sub.add_parser(
        "chat",
        help="Start a Blackbox-named Hermes chat in the dedicated blackbox profile",
        description=(
            "Create/update the dedicated Blackbox profile, then launch normal "
            "Hermes chat through that profile. Extra args are passed to "
            "`hermes --profile blackbox chat`; bare text becomes `--query`."
        ),
    )
    add_blackbox_chat_args(chat)
    chat.set_defaults(func=cmd_chat)

    _add_status_parser(sub)
    add_lookup_parser(sub)   # one value through the engine's threat lookup (the rule map is closed to agents)
    add_semantic_parser(sub)
    add_rules_parser(sub)   # R7b: local overrides (unblock / reblock / list)
    add_setup_parser(sub)   # the full install after a Hermes plugin-catalog install
    _add_sync_parser(sub)
    _add_attach_parsers(sub)
    add_terminal_parsers(sub)   # approve held changes (KI-659), the person's Stop and Start (FIX-0617)
    add_report_parser(sub, compiled_community=lambda cfg: ruleset.peek(cfg).community)
    add_curate_parser(sub, compiled_ruleset=lambda cfg: ruleset.peek(cfg))
    dash = sub.add_parser("dashboard", help="Start the local Blackbox dashboard")
    dash.add_argument("--port", type=int, help="Override dashboard port")
    dash.set_defaults(func=_cmd_dashboard)

    setup_llm = sub.add_parser("setup-llm", help="Configure the optional LLM reviewer (provider/model/key)")
    setup_llm.add_argument("--provider", choices=["openai", "anthropic"], help="Skip the prompt: set provider")
    setup_llm.add_argument("--model", help="Skip the prompt: set model id (default: provider's recommended)")
    setup_llm.add_argument(
        "--key-source", choices=["hermes", "new"], help="hermes: reuse the key Hermes has for its provider; new: BLACKBOX_LLM_API_KEY or ask"
    )
    setup_llm.add_argument("--api-key", help="Use this key (other programs can see it; prefer BLACKBOX_LLM_API_KEY)")
    setup_llm.add_argument("--auto", action="store_true",
                           help="Reuse the key Hermes already has for its provider (asks on a terminal; else changes nothing)")
    setup_llm.add_argument("--configure", action="store_true", help="Prompt for provider, API key, and model even when reusable config exists")
    setup_llm.add_argument("--disable", action="store_true", help="Turn the LLM reviewer off and exit")
    setup_llm.set_defaults(func=cmd_setup_llm)


def _add_attach_parsers(sub) -> None:
    add_attach_parsers(sub)
    sub.choices["attach"].set_defaults(func=_cmd_attach, stop_new_agents=stop_new_agents)
    sub.choices["detach"].set_defaults(find_coding_agents=_coding_agents, note_detached=audit.protection_log.note_detached)


def _coding_agents() -> attach.CodingAgents:
    from . import agent_hooks   # late: only status, attach and detach read the agents
    return attach.CodingAgents(agent_hooks.rows, lambda kind, on: agent_hooks.set_protection(kind, on, retrust=False))


def _cmd_attach(args: argparse.Namespace) -> int:
    """``blackbox attach`` (the installer runs it on install and upgrade), then File Shield's agent sandbox default
    (every agent found, unless the person took it out: ``shields`` ``sandbox.defaults``) and its profiles rendered again."""
    args.coding_agents = _coding_agents()   # "every agent" covers them too (BB-171)
    code = attach.cmd_attach(args)
    try:
        agent_hosts.agent_installs.record(agent_hosts.HOSTS)   # the person-run moment each agent's install is recorded (BB-074)
    except OSError:
        logger.warning("blackbox attach: the agents' installs could not be recorded", exc_info=True)
    if added := shields.apply_sandbox_default():
        print(f"  agent sandbox: {', '.join(added)} will start inside Blackbox's sandbox (turn off per agent in Settings)")
    try:
        shields.sync_sandbox()   # the profiles rendered again from the settings as they are now (BB-074 round)
    except Exception:   # health: allow BLE001 -- attach reports its own result; the dashboard renders them on its next look
        logger.warning("blackbox attach: the agent sandbox profiles could not be rendered again", exc_info=True)
    _print_coding_agents(only_unseen=True)
    return code


def _cmd_dashboard(args: argparse.Namespace) -> int:
    """Start the dashboard, first folding the logs a profile once kept (before 2026-11-19) into the shared ones."""
    audit.fold_profile_logs()
    return cmd_dashboard(args)


def _add_sync_parser(sub) -> None:
    parser = sub.add_parser("sync", help="Force a ruleset refresh from the DKG node")
    parser.add_argument("--rebuild-store", action="store_true",
                        help="When the node's graph store is damaged (it will not open): set it aside and start the node "
                             "empty to download the graph again")
    parser.add_argument("--wait", action="store_true", help="Wait for DKG catch-up before refreshing the Blackbox cache")
    parser.add_argument("--timeout", type=int, default=3600,
                        help="Seconds to wait with --wait (default: 3600); with no engine running, a download still moving is watched on")
    parser.add_argument("--require-rules", action="store_true",
                        help="Return non-zero if the refreshed ruleset is empty (used by installers)")
    parser.add_argument("--node-profile-only", action="store_true",
                        help="Write the managed DKG node's sync profile into its config.json and exit: no transfer, "
                             "no restart (used by installers before the node's service first starts it)")
    parser.add_argument("--worker", action="store_true",
                      help="Sync in this process, never through the running engine (the engine's own sync passes it)")
    parser.set_defaults(func=sync.person_sync)   # through the running engine when there is one (DEC-295)
    sync.add_read_front_parser(sub)   # the store read front's service and proof, as the installer starts them (BBD-025)


def _add_status_parser(sub) -> None:
    status = sub.add_parser("status", help="Show config, node reachability, ruleset + findings counts")
    status.add_argument("--unprotected", action="store_true",   # the installer's last lines run it (asks no node)
                        help="Only name the coding agents found here that Blackbox does not protect yet")
    status.set_defaults(func=_cmd_status)


def _cmd_status(args: argparse.Namespace) -> int:
    if getattr(args, "unprotected", False):
        _print_coding_agents(named_only=True)
        return 0
    cfg = load_blackbox_config()
    client = DkgClient.for_config(cfg)
    reachable = client.reachable()
    try:   # WHY readable: the rule map is closed to agents; an agent's program (the assistant) asks the engine instead
        rs = ruleset.get(cfg) if (readable := ruleset.map_readable()) else ruleset.Ruleset()
        counts = rs.counts()
    except DkgError as exc:
        print(f"Graph protection unavailable: {exc}")
        return 2
    print("Agent Blackbox")
    if cfg.snapshot_sync_error:
        print(f"  WARNING:           snapshot_sync in config.yaml is invalid ({cfg.snapshot_sync_error}); "
              "sync is refused until it is corrected")
    if reads_graph_directly(cfg):
        print("  protection source: live local graph queries (no ruleset export)")
        print("  counts below:      confirmed graph entities; not a full-coverage proof")
    _print_freeze()
    settings = _engine_settings(engine := _print_engine()) or cfg   # the engine's own (and its section) when it answers
    print(f"  mode:              {settings.mode}")
    print(f"  block severity:    {settings.block_severity}")
    _print_node(cfg, reachable)
    print_community_status(cfg)
    print(f"  sync interval:     {cfg.sync_interval}s")
    synced_at = getattr(rs, "synced_at", 0)
    print(f"  ruleset age:       {health.ruleset_age_text((time.time() - synced_at) if synced_at else None)}")
    if getattr(rs, "community_paused", False):
        print("  community ingest:  PAUSED by the curator")
    if getattr(rs, "curator_manifest_state", ""):
        print(f"  curator keys:      {rs.curator_manifest_state}")
    if readable:   # the health items read the rules (and the findings log, closed to agents too)
        print(f"  verified lookups:  {_verified_lookups_text(rs)}")
        _print_health(cfg, rs, client, reachable)
    print(f"  ruleset:           {_counts_text(counts) if readable else rules_from_engine(engine)}")
    if readable and not reads_graph_directly(cfg):
        _print_verified_progress(cfg, rs)
    if readable and not any(counts.values()) and not health.node_installed(cfg, reachable):   # unread: never "empty"
        print("  !! SETUP NEEDED:   Blackbox setup has not run — no DKG node, so the verified threat graph is not loaded.")
        print(f"                     To {health.NODE_INSTALL_HINT}.")
    elif readable and not any(counts.values()):
        # KI-023: an empty ruleset is a LOUD state, never a quiet day.
        print("  !! UNPROTECTED:    threat ruleset is EMPTY — detection has no rules.")
        print("                     Run 'hermes blackbox sync --wait' to load the threat graph.")
    _print_this_machine(cfg, engine)
    attach.print_attached_targets()
    _print_coding_agents()
    return 0


def _print_freeze() -> None:
    """A freeze in force, loudly: every AI agent is refused while it holds, so status is where a person looks first."""
    if (freeze := shields.freeze_status())["frozen"]:
        print(f"  !! FROZEN:         {freeze['detail']} Lift it on the dashboard's Network Shield page.")


def _counts_text(counts: dict[str, int]) -> str:
    return ", ".join(f"{counts[kind]} {kind}" for kind in ("injection", "escalation", "dependency", "fileaccess", "skill", "ioc"))


def _print_node(cfg: Any, reachable: bool) -> None:
    """The threat graph's node: the context graph, the node's address (and whether it answers), its home and CLI."""
    print(f"  context graph:     {cfg.context_graph_id}")
    print(f"  DKG node:          {cfg.dkg_url}  [{'reachable' if reachable else 'unreachable'}]")
    print(f"  DKG home:          {cfg.dkg_home}")
    print(f"  DKG CLI:           {cfg.dkg_bin}")


def _print_engine() -> Any:
    """The engine's own state, read through the bundled engine SDK client (I4, DEC-PENDING-a8f472): running or not
    in plain words, its version, the person's Stop and the changes waiting for them. The owner client when it
    answers as the owner's, else None — the installation checks that follow read this install directly either way."""
    from .kernel import bundled_sdk
    sdk = bundled_sdk.client()
    try:
        bb = bundled_sdk.connect()
    except sdk.errors.BlackboxError as unusable:   # too old, or another program on its port (BB-201)
        print(f"  engine:            {bundled_sdk.why_unusable(unusable)}")
        return None
    if not bb.running:
        state = ("starting — run `blackbox status` again in a moment" if bb.why_not_running == "starting"   # WHY not health():
                 else "not running — start it with `blackbox dashboard`")   # no second request to an engine that did not answer
        print(f"  engine:            {state} (the checks below read this install)")
        return None
    if bb.scope != "owner":   # a Client without a key this program may use: its owner calls would be refused
        print("  engine:            running (this program does not hold Blackbox's owner key: its state is not shown)")
        return None
    try:
        health, stop, waiting = bb.health(), bb.protection.get(), bb.approvals.list().items
    except sdk.errors.BlackboxError as refused:
        print(f"  engine:            running, but it did not answer ({refused.message})")
        return None
    print(f"  engine:            running, version {health.engine_version} ({health.state})")
    print("  protection:        STOPPED — `blackbox start` turns it back on" if stop.stopped else "  protection:        on" + (", but checks against the threat graph are paused" if node_pause.reason() else ""))
    if waiting:
        print(f"  waiting for you:   {len(waiting)} change(s) that turn protection down — confirm with `blackbox approve`")
    return bb


def _engine_settings(bb: Any) -> Any:
    """The engine's settings (mode, block severity), or None when there is no engine or it can not answer yet (it
    answers 503 engine_starting while it is still reading them): status never fails on the engine it diagnoses."""
    if bb is None:
        return None
    from .kernel import bundled_sdk
    try:
        return bb.settings.get()
    except bundled_sdk.client().errors.BlackboxError:
        return None


def _print_this_machine(cfg: Any, engine: Any = None) -> None:
    """The system protection helper (where installs carry it), the findings logged and the dashboard's address."""
    helper = system_helper.status_text()
    if helper:
        print(f"  system protection: {helper}")
    count = _findings_count(engine)
    print(f"  findings logged:   {'could not tell (the findings log can not be read here)' if count is None else count}")
    print(f"  dashboard:         http://127.0.0.1:{cfg.dashboard_port}")


def _findings_count(engine: Any) -> Optional[int]:
    """The findings count: the engine's own (the owner's total, the dashboard's figure) when *engine* answers, else
    the log's when it can be read, else None. WHY (DEC-385): the log is closed to agents, and status may run inside
    an agent's sandbox, where reading it gives a 0 nobody read."""
    if engine is not None:
        from .kernel import bundled_sdk
        try:
            total = engine.findings.list(limit=1).total
        except bundled_sdk.client().errors.BlackboxError:
            total = None
        if isinstance(total, int) and not isinstance(total, bool):
            return total
    return audit.readable_findings_count()


def _verified_lookups_text(rs: Any) -> str:
    """DKG-lookup: where public rules are answered from, and whether the store answers."""
    scope = getattr(rs, "verified_scope", None)
    if paused := node_pause.reason():
        return f"PAUSED to protect the disk ({paused}): packages are not being checked against the threat graph"
    if scope is None or not scope.ready:
        return "not live yet (no verified scope — compiled rules only)"
    state, asked = ruleset.live.HEALTH.read(), current_store_url(scope.store_url)
    where = f"live against {asked} ({len(scope.assertion_graphs)} verified assets)"
    if not state.degraded and ruleset.live.first_load.still_loading(getattr(rs, "context_graph_id", "")):
        return f"NOT live yet — {ruleset.live.first_load.STATUS_TEXT}"   # BB-020
    if not state.degraded:   # that is the last lookup; whether the store answers NOW is asked (BB-249)
        return where if ruleset.live.graph_reachable(scope) is not False else f"NOT answering now ({asked}): packages are not being checked against the threat graph"
    if state.store_answers:   # BB-095: the store answers; only some assets are not believed
        answering = "verified checks still run and flag what they match, but clear no package until this ends"
    elif scope.fallback == "index":
        answering = "answering from the LOCAL INDEX"
    else:
        answering = "verified checks PAUSED: packages are not being checked against the threat graph"
    return f"{where} — DEGRADED: {state.problem()} — {answering}"


def _print_verified_progress(cfg: Any, rs: Any) -> None:
    """KI-290: rules that cover only part of the verified graph must look partial. While the verified lookups
    answer live, a count an older full read left is said with its date against what they cover
    (``ruleset.verified_older_full_read``, the meter's same decision), never as the graph's size."""
    done = ruleset.verified_progress(cfg.context_graph_id)
    if not done or not done.get("assets_total"):
        return
    scope = getattr(rs, "verified_scope", None)
    loading = ruleset.live.first_load.still_loading(getattr(rs, "context_graph_id", ""))
    live = scope is not None and scope.ready and not ruleset.live.HEALTH.read().degraded and not loading   # the meter's "live"
    older = ruleset.verified_older_full_read(done.get("assets_compiled"), len(scope.assertion_graphs) if live else None,
                                             done.get("at"), lookups_live=live)
    if older:
        print(f"  verified graph:    {older} (verified checks are answered live from the graph)")
        return
    line = f"  verified graph:    {done['assets_compiled']} of {done['assets_total']} assets{' that have arrived so far' if loading else ''} compiled into rules"
    if done.get("stopped_early"):
        line += f" ({done['stopped_early']})"
    print(line)


def _print_health(cfg: Any, rs: Any, client: DkgClient, reachable: bool) -> None:
    """R10: the shared operator health items (the dashboard banner shows the same)."""
    read = None
    if reachable and cfg.context_graph_id:
        try:
            read = community.read_verified_reports(client, cfg)
        except Exception as exc:  # pragma: no cover - status must never crash on the node
            logger.debug("blackbox status: community read skipped: %s", exc)
    from . import agent_hooks   # late: only status, attach and detach read the agents
    retries = community.share_retry_stats()
    lookups = ruleset.live.HEALTH.read()
    items = health.operator_health(health.gather(cfg, rs, reachable, read, audit.blocked_counts_by_identifier(), time.time(),
                                                 pending_shares=retries.pending, shares_given_up=retries.given_up,
                                                 sharing_consent_problem=community.consent.why_not(),
                                                 verified_lookup_problem=lookups.problem(), verified_lookup_store_answers=lookups.store_answers,
                                                 node_starting=not reachable and sync.node_starting(cfg),
                                                 store_damage="" if reachable else sync.store_damage(cfg), store_open=sync.store_open(cfg), hermes_unguarded=agent_hooks.tracking.hermes_unguarded(), hermes_may_be_unguarded=agent_hooks.tracking.hermes_may_be_unguarded(),
                                                 graph_sync_problem=sync.unfinished_reason(cfg), first_download=ruleset.live.first_load.still_loading(cfg.context_graph_id)))
    items += status_health_items(time.time())   # a curator node's own alarms: self-test suspension, halted quorum
    if cfg.context_graph_id:   # who curates, who is trusted, what is confirmed (the dashboard's trust panel shows the same)
        for line in community.trust_status_lines(community.trust_panel(read)):
            print(line)
    for line in health.render_lines(items):
        print(line)
    _print_shield_warnings()


def _print_shield_warnings() -> None:
    """Each warning an engaged shield's card shows, so a terminal never reads a shield as working when its card does not."""
    try:
        cards = shields.statuses()
    except Exception as exc:  # health: allow BLE001 -- status never crashes on a shield; the dashboard still shows it
        logger.debug("blackbox status: shield cards skipped: %s", exc)
        return
    for card in (card for card in cards if card.mode.enabled):
        for row in (row for section in card.sections for row in section.rows if row.state == "warn"):
            print(f"  !! {shields.shield_name(card.shield_id)}: {row.text}" + (f" — {row.sub}" if row.sub else ""))


#: Coding-agent states where Blackbox's hooks are installed but do NOT run (said loudly).
_UNSEEN_STATES = frozenset({"trust-required", "degraded"})


def _print_coding_agents(only_unseen: bool = False, named_only: bool = False) -> None:
    """Each coding agent on this machine with its honest state (``agent_hooks.rows``); an agent
    whose hooks do not run — Codex until the person trusts them (L7) — is said NOT protected,
    with the step. *only_unseen* (``blackbox attach``, L8 BB-LINUX-PENDING-61d736: it said "all protected" while Codex's
    hooks waited for the person's trust): just those, under a heading. Last, except for attach (an install's first
    attach would name an agent its next step protects), each agent found without Blackbox's hooks (``available``) is
    NAMED with the one command that protects it (``kernel.agent_hosts.not_protected``; LES-067: an install with no
    terminal leaves them, so it says so; one the person switched off is their choice); *named_only*: these two
    lists only. Fail-open: neither command crashes on an agent's config."""
    from . import agent_hooks   # late: only status and attach read the agents
    try:
        rows = agent_hooks.rows()
    except Exception:   # health: allow BLE001 -- status never crashes on an agent's config; logged with its traceback
        logger.debug("blackbox status: coding agents skipped", exc_info=True)
        return
    unseen = [row for row in rows if row.state in _UNSEEN_STATES]
    if (only_unseen or named_only) and unseen:   # hooked but not running is not protected (Codex before its trust)
        print("  NOT protected yet — Blackbox's hooks are in place but do not run until you act:")
        for row in unseen:
            print(f"      - !! {row.name}: {row.state} — {row.detail}")
    if not (only_unseen or named_only):
        print(f"  coding agents:     {len(rows)}")
        for row in rows:
            print(f"      - {'!! ' if row in unseen else ''}{row.name}: {row.state} — {row.detail}")
    for line in agent_hosts.not_protected.notice([] if only_unseen else [row.name for row in rows if row.state == "available"]):
        print(line)
