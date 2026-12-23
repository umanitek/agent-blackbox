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
from typing import Any
import time
from . import attach, audit, community, ruleset, shields, sync
from .approvals import add_terminal_parsers
from .kernel import agent_hosts, health, system_helper
from .kernel.config import load_blackbox_config, reads_graph_directly
from .kernel.dkg_client import DkgClient, DkgError
from .attach import add_attach_parsers
from .chat import add_blackbox_chat_args, cmd_chat
from .community import add_report_parser, print_community_status
from .curate import add_curate_parser, status_health_items
from .dashboard import cmd_dashboard
from .detection import cmd_setup_llm
from .overrides import add_rules_parser
from .setup import add_setup_parser
from .sync import cmd_sync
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

    sub.add_parser("status", help="Show config, node reachability, ruleset + findings counts").set_defaults(func=_cmd_status)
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
    setup_llm.add_argument("--configure", action="store_true",
                           help="Prompt for provider, API key, and model even when reusable config exists")
    setup_llm.add_argument("--disable", action="store_true", help="Turn the LLM reviewer off and exit")
    setup_llm.set_defaults(func=cmd_setup_llm)


def _add_attach_parsers(sub) -> None:
    add_attach_parsers(sub)
    sub.choices["attach"].set_defaults(func=_cmd_attach)


def _cmd_attach(args: argparse.Namespace) -> int:
    """``blackbox attach`` (the installer runs it on install and upgrade), then File Shield's agent
    sandbox default and its profiles rendered again — every agent found here picked unless the person took it out (gated off until
    the system-level VM test passes — ``shields`` ``sandbox.defaults``)."""
    code = attach.cmd_attach(args)
    try:
        agent_hosts.agent_installs.record(agent_hosts.HOSTS)   # the person-run moment each agent's install is recorded (BB-074)
    except OSError:
        logger.warning("blackbox attach: the agents' installs could not be recorded", exc_info=True)
    added = shields.apply_sandbox_default()
    if added:
        print(f"  agent sandbox: {', '.join(added)} will start inside Blackbox's sandbox (turn off per agent in Settings)")
    try:
        shields.sync_sandbox()   # the profiles rendered again from the settings as they are now (BB-074 round)
    except Exception:   # health: allow BLE001 -- attach reports its own result; the dashboard renders them on its next look
        logger.warning("blackbox attach: the agent sandbox profiles could not be rendered again", exc_info=True)
    _print_coding_agents(only_unseen=True)
    return code


def _cmd_dashboard(args: argparse.Namespace) -> int:
    """Start the dashboard — first folding logs a Hermes profile kept in its own folder (before one
    Blackbox served every profile, 2026-11-19) into the shared ones, so the page shows them."""
    audit.fold_profile_logs()
    return cmd_dashboard(args)


def _add_sync_parser(sub) -> None:
    sync = sub.add_parser("sync", help="Force a ruleset refresh from the DKG node")
    sync.add_argument(
        "--rebuild-store",
        action="store_true",
        help="When the node's graph store is damaged (it will not open): set it aside and start the node empty to download the graph again",
    )
    sync.add_argument(
        "--wait",
        action="store_true",
        help="Wait for DKG catch-up before refreshing the Blackbox cache",
    )
    sync.add_argument(
        "--timeout",
        type=int,
        default=3600,
        help="Seconds to wait for complete curator catch-up with --wait (default: 3600)",
    )
    sync.add_argument(
        "--require-rules",
        action="store_true",
        help="Return non-zero if the refreshed ruleset is empty (used by installers)",
    )
    sync.add_argument(
        "--node-profile-only",
        action="store_true",
        help="Write the managed DKG node's sync profile into its config.json and exit: no transfer, "
             "no restart (used by installers before the node's service first starts it)",
    )
    sync.set_defaults(func=cmd_sync)


def _cmd_status(args: argparse.Namespace) -> int:
    cfg = load_blackbox_config()
    client = DkgClient.for_config(cfg)
    reachable = client.reachable()
    try:
        rs = ruleset.get(cfg)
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
    print(f"  mode:              {cfg.mode}")
    print(f"  block severity:    {cfg.block_severity}")
    print(f"  context graph:     {cfg.context_graph_id}")
    print(f"  DKG node:          {cfg.dkg_url}  [{'reachable' if reachable else 'unreachable'}]")
    print(f"  DKG home:          {cfg.dkg_home}")
    print(f"  DKG CLI:           {cfg.dkg_bin}")
    print_community_status(cfg)
    print(f"  sync interval:     {cfg.sync_interval}s")
    synced_at = getattr(rs, "synced_at", 0)
    print(f"  ruleset age:       {health.ruleset_age_text((time.time() - synced_at) if synced_at else None)}")
    if getattr(rs, "community_paused", False):
        print("  community ingest:  PAUSED by the curator")
    if getattr(rs, "curator_manifest_state", ""):
        print(f"  curator keys:      {rs.curator_manifest_state}")
    print(f"  verified lookups:  {_verified_lookups_text(rs)}")
    _print_health(cfg, rs, client, reachable)
    print(f"  ruleset:           {counts['injection']} injection, "
          f"{counts['escalation']} escalation, {counts['dependency']} dependency, "
          f"{counts['fileaccess']} fileaccess, {counts['skill']} skill, {counts['ioc']} ioc")
    if not reads_graph_directly(cfg):
        _print_verified_progress(cfg, rs)
    if not any(counts.values()) and not health.node_installed(cfg, reachable):
        print("  !! SETUP NEEDED:   Blackbox setup has not run — no DKG node, so the verified threat graph is not loaded.")
        print(f"                     To {health.NODE_INSTALL_HINT}.")
    elif not any(counts.values()):
        # KI-023: an empty ruleset is a LOUD state, never a quiet day.
        print("  !! UNPROTECTED:    threat ruleset is EMPTY — detection has no rules.")
        print("                     Run 'hermes blackbox sync --wait' to load the threat graph.")
    _print_this_machine(cfg)
    _print_attached_targets()
    _print_coding_agents()
    return 0


def _print_this_machine(cfg: Any) -> None:
    """The system protection helper (where installs carry it), the findings logged and the dashboard's address."""
    helper = system_helper.status_text()
    if helper:
        print(f"  system protection: {helper}")
    print(f"  findings logged:   {audit.count_findings()}")
    print(f"  dashboard:         http://127.0.0.1:{cfg.dashboard_port}")


def _verified_lookups_text(rs: Any) -> str:
    """DKG-lookup: where public rules are answered from, and whether the store answers."""
    scope = getattr(rs, "verified_scope", None)
    if scope is None or not scope.ready:
        return "not live yet (no verified scope — compiled rules only)"
    state = ruleset.live.HEALTH.read()
    where = f"live against {scope.store_url} ({len(scope.assertion_graphs)} verified assets)"
    if not state.degraded and ruleset.live.first_load.still_loading(getattr(rs, "context_graph_id", "")):
        return f"NOT live yet — {ruleset.live.first_load.STATUS_TEXT}"   # BB-020
    if not state.degraded:
        return where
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
    live = scope is not None and scope.ready and not ruleset.live.HEALTH.read().degraded \
        and not ruleset.live.first_load.still_loading(getattr(rs, "context_graph_id", ""))   # the meter's "live"
    older = ruleset.verified_older_full_read(done.get("assets_compiled"), len(scope.assertion_graphs) if live else None,
                                             done.get("at"), lookups_live=live)
    if older:
        print(f"  verified graph:    {older} (verified checks are answered live from the graph)")
        return
    line = f"  verified graph:    {done['assets_compiled']} of {done['assets_total']} assets compiled into rules"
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
    retries = community.share_retry_stats()
    lookups = ruleset.live.HEALTH.read()
    items = health.operator_health(health.gather(cfg, rs, reachable, read, audit.blocked_counts_by_identifier(), time.time(),
                                                 pending_shares=retries.pending, shares_given_up=retries.given_up,
                                                 sharing_consent_problem=community.consent.why_not(),
                                                 verified_lookup_problem=lookups.problem(), verified_lookup_store_answers=lookups.store_answers,
                                                 node_starting=not reachable and sync.node_starting(cfg),
                                                 store_damage="" if reachable else sync.store_damage(cfg), store_open=sync.store_open(cfg),
                                                 graph_sync_problem=sync.unfinished_reason(cfg)))
    items += status_health_items(time.time())   # a curator node's own alarms: self-test suspension, halted quorum
    if cfg.context_graph_id:   # who curates, who is trusted, what is confirmed (the dashboard's trust panel shows the same)
        for line in community.trust_status_lines(community.trust_panel(read)):
            print(line)
    for line in health.render_lines(items):
        print(line)
    _print_shield_warnings()


def _print_shield_warnings() -> None:
    """Each warning an engaged shield's card shows (a list that blocks nothing, a protection not applied): said here
    too, so a terminal never reads a shield as working when its card does not."""
    try:
        cards = shields.statuses()
    except Exception as exc:  # health: allow BLE001 -- status never crashes on a shield; the dashboard still shows it
        logger.debug("blackbox status: shield cards skipped: %s", exc)
        return
    for card in (card for card in cards if card.mode.enabled):
        for row in (row for section in card.sections for row in section.rows if row.state == "warn"):
            print(f"  !! {shields.shield_name(card.shield_id)}: {row.text}" + (f" — {row.sub}" if row.sub else ""))


def _print_attached_targets() -> None:
    """List which local Hermes homes / OpenClaw workspaces have Blackbox attached, by
    attach's own check (``attach.is_attached``) — the one a sweep and the dashboard use."""
    attached_hermes = [str(home) for home in attach.discover_hermes_homes() if attach.is_attached("hermes", home)]
    attached_openclaw = [str(target) for target in attach.discover_openclaw_workspaces()
                         if attach.is_attached("openclaw", target)]
    print(f"  attached (hermes): {len(attached_hermes)}")
    for path in attached_hermes:
        print(f"      - {path}")
    print(f"  attached (openclaw): {len(attached_openclaw)}")
    for path in attached_openclaw:
        print(f"      - {path}")


#: Coding-agent states where Blackbox's hooks are installed but do NOT run (said loudly).
_UNSEEN_STATES = frozenset({"trust-required", "degraded"})


def _print_coding_agents(only_unseen: bool = False) -> None:
    """Each coding agent on this machine with its honest state (``agent_hooks.rows``); an agent
    whose hooks do not run — Codex until the person trusts them (L7) — is said NOT protected,
    with the step. *only_unseen* (``blackbox attach``, L8 BB-LINUX-PENDING-61d736: it said "all
    protected" while Codex's hooks waited for the person's trust): just those, under a heading.
    Fail-open: neither command crashes on an agent's config."""
    from . import agent_hooks   # late: only status and attach read the agents
    try:
        rows = agent_hooks.rows()
    except Exception:   # health: allow BLE001 -- status never crashes on an agent's config; logged with its traceback
        logger.debug("blackbox status: coding agents skipped", exc_info=True)
        return
    if only_unseen:
        rows = [row for row in rows if row.state in _UNSEEN_STATES]
        if rows:
            print("  NOT protected yet — Blackbox's hooks are in place but do not run until you act:")
            for row in rows:
                print(f"      - !! {row.name}: {row.state} — {row.detail}")
        return
    print(f"  coding agents:     {len(rows)}")
    for row in rows:
        mark = "!! " if row.state in _UNSEEN_STATES else ""
        print(f"      - {mark}{row.name}: {row.state} — {row.detail}")
