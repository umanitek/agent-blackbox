"""What the verified graph's sync is doing right now, in words the card shows (:func:`_sync_activity`): the
node's catch-up job, the durable transfer, a connection problem, or nothing. Moved out of ``dashboard/server.py``
as is (engine SDK I3).
"""

from __future__ import annotations

from typing import Any

from . import sync_timing
from .sync_labels import _is_hidden_swm_catchup_error, _is_retryable_durable_catchup_error, current_transfer_error


def _sync_activity(
    *,
    public: int,
    community: int,
    node_reachable: bool,
    catchup: dict[str, Any],
    connection: dict[str, Any],
    transfer: dict[str, Any],
) -> dict[str, Any]:
    if node_reachable and sync_timing.catchup_supersedes_failure(catchup, transfer):
        transfer = {}  # Preserve the historical record; omit only its superseded UI error.
    catchup_status = str(catchup.get("status") or "").lower()
    connection_state = str(connection.get("state") or "").lower()
    transfer_status = str(transfer.get("status") or "").lower()
    phase = str(transfer.get("phase") or "").lower()
    current = int(transfer.get("public_entries") or public or 0)
    expected = int(transfer.get("expected_public_entries") or 0)
    current_triples = int(transfer.get("current_triples") or 0)
    expected_triples = int(transfer.get("expected_triples") or 0)
    progress: dict[str, Any] = {
        "status": "idle",
        "phase": "idle",
        "label": "Waiting for graph sync",
        "detail": "No graph transfer is active.",
        "started_at": None,
        "updated_at": connection.get("updated_at"),
        "current": None,
        "expected": None,
        "percent": None,
        "indeterminate": True,
    }

    if transfer_status == "running":
        labels = {
            "recovering-verifiable-memory": "Receiving publisher VM",
            "waiting-for-verifiable-memory": "Verifying publisher VM",
            "refreshing-verifiable-memory": "Refreshing verified threats",
            "reconciling-public-memory": "Indexing verified public threats",
        }
        progress.update(
            status="running",
            phase=phase or "authoritative-catchup",
            label=labels.get(phase, "Syncing threat graph"),
            started_at=transfer.get("started_at"),
            updated_at=transfer.get("updated_at"),
        )
        if expected_triples > 0:
            bounded_triples = max(0, min(current_triples, expected_triples))
            if phase == "refreshing-verifiable-memory":
                progress.update(
                    label="Indexing verified threats",
                    detail=(
                        "The snapshot is verified and stored. Blackbox is "
                        "rebuilding the local enforcement ruleset."
                    ),
                    current=expected_triples,
                    expected=expected_triples,
                    percent=None,
                    indeterminate=True,
                )
                return progress
            if bounded_triples >= expected_triples:
                # The durable log reaches the manifest boundary before the
                # request's verification/store tail returns. A plain 100% bar
                # falsely communicates product readiness during that tail.
                progress.update(
                    label="Finalizing verified snapshot",
                    detail=(
                        f"All {expected_triples:,} graph triples were received. "
                        "DKG is verifying and storing the final snapshot."
                    ),
                    current=expected_triples,
                    expected=expected_triples,
                    percent=None,
                    indeterminate=True,
                )
                return progress
            progress.update(
                detail=(
                    f"{bounded_triples:,} of {expected_triples:,} graph triples "
                    "received for verification."
                ),
                current=bounded_triples,
                expected=expected_triples,
                percent=round((bounded_triples / expected_triples) * 100, 1),
                indeterminate=False,
            )
        elif phase in {"reconciling-public-memory", "refreshing-verifiable-memory", "waiting-for-verifiable-memory"} and expected > 0:
            bounded = max(0, min(current, expected))
            progress.update(
                detail=f"{bounded:,} of {expected:,} verified public threats are queryable.",
                current=bounded,
                expected=expected,
                percent=round((bounded / expected) * 100, 1),
                indeterminate=False,
            )
        else:
            progress["detail"] = "The DKG node is receiving and verifying an atomic snapshot."
        return progress

    pending_labels = {
        "joining": (
            "Joining private graph",
            "The signed membership request is being delivered to the curator.",
        ),
        "pending-approval": (
            "Waiting for curator approval",
            "The node will start graph catch-up automatically after approval.",
        ),
        "pending-encryption-profile": (
            "Preparing private graph encryption",
            "The curator is preparing the workspace encryption profile needed for sync.",
        ),
    }
    if connection_state in pending_labels:
        label, detail = pending_labels[connection_state]
        progress.update(
            status="waiting",
            phase=connection_state,
            label=label,
            detail=detail,
            started_at=connection.get("updated_at"),
            updated_at=connection.get("updated_at"),
        )
        return progress

    catchup_result = catchup.get("result") if isinstance(catchup.get("result"), dict) else {}
    error = str(
        current_transfer_error(transfer, catchup)
        or connection.get("error")
        or catchup.get("error")
        or catchup_result.get("error")
        or ""
    )

    # The source-pinned transfer is the authoritative result for this graph.
    # Ignore an older generic-job failure after successful verified transfer.
    # A new queued/running job remains visible below.
    if transfer_status == "done" and catchup_status not in {"queued", "running"}:
        progress.update(
            status="ready",
            phase=phase or "complete",
            label="Threat graphs are ready",
            detail=f"{public:,} public and {community:,} community threats are queryable.",
            started_at=transfer.get("started_at"),
            updated_at=transfer.get("updated_at") or connection.get("updated_at"),
            current=public,
            expected=int(transfer.get("expected_public_entries") or public or 0),
            percent=100.0,
            indeterminate=False,
        )
        return progress

    # A retryable all-peers failure means the selected publisher did not have
    # capacity for this pass; it is not a corrupt graph or a terminal client
    # error. Keep the full response in sync-state/logs for diagnosis, but show
    # users the automatic durable-resume behavior instead of raw HTTP JSON.
    if node_reachable and _is_retryable_durable_catchup_error(error):
        detail = (
            "The sync-capable publisher is temporarily busy or unavailable. "
            "Blackbox will retry automatically and resume from its durable checkpoint."
        )
        progress.update(
            status="waiting",
            phase="waiting-for-publisher-capacity",
            label="Waiting for publisher sync capacity",
            detail=detail,
            started_at=transfer.get("started_at") or catchup.get("startedAt"),
            updated_at=transfer.get("updated_at") or catchup.get("finishedAt"),
        )
        if expected_triples > 0:
            bounded_triples = max(0, min(current_triples, expected_triples))
            progress.update(
                detail=(
                    f"{bounded_triples:,} of {expected_triples:,} graph triples "
                    "are checkpointed. The publisher is temporarily busy; "
                    "Blackbox will retry and resume automatically."
                ),
                current=bounded_triples,
                expected=expected_triples,
                percent=round((bounded_triples / expected_triples) * 100, 1),
                indeterminate=False,
            )
        elif public > 0:
            progress["detail"] = (
                f"{public:,} verified public threats remain available. The "
                "publisher is temporarily busy; Blackbox will retry and resume "
                "automatically."
            )
        return progress

    # DKG currently reports an SWM catch-up transport failure even while the
    # independently verified VM remains usable. Do not cover that ready graph
    # with a false failure banner; keep unrelated VM and node errors visible.
    if _is_hidden_swm_catchup_error(error):
        if public > 0:
            progress.update(
                status="ready",
                phase="verifiable-memory-ready",
                label="Verified threat graph is ready",
                detail=f"{public:,} verified public threats are queryable.",
                updated_at=transfer.get("updated_at") or connection.get("updated_at"),
                current=public,
                expected=public,
                percent=100.0,
                indeterminate=False,
            )
        return progress

    # DKG can retain a failed source-pinned attempt while a fallback peer is
    # actively continuing the same durable snapshot. The live catch-up state
    # is newer and actionable; do not cover its progress with the old error.
    if catchup_status in {"queued", "running"} or (
        not catchup_status and connection_state == "syncing"
    ):
        queued = catchup_status == "queued"
        progress.update(
            status="running",
            phase="queued" if queued else "network-catchup",
            label="Graph catch-up queued" if queued else "Fetching graph snapshot",
            detail=(
                "Waiting for a sync-capable DKG peer."
                if queued
                else "Receiving verified graph data from available DKG peers."
            ),
            started_at=catchup.get("startedAt") or connection.get("updated_at"),
            updated_at=connection.get("updated_at") or catchup.get("startedAt"),
        )
        return progress

    if (
        transfer_status == "failed"
        or catchup_status in {"failed", "cancelled", "denied"}
        or connection_state in {"connection-error", "sync-envelope-error"}
    ):
        progress.update(
            status="failed",
            phase=phase or catchup_status or connection_state or "failed",
            label="Graph sync needs attention",
            detail=error or "The last graph sync did not complete.",
            started_at=transfer.get("started_at") or catchup.get("startedAt"),
            updated_at=transfer.get("updated_at") or catchup.get("finishedAt"),
        )
        return progress

    if not node_reachable:
        progress.update(
            status="offline",
            phase="node-unreachable",
            label="DKG node is offline",
            detail="Graph sync will resume when this Blackbox node is reachable.",
        )
        return progress

    if public > 0 or community > 0:
        progress.update(
            status="ready",
            phase="complete",
            label="Threat graphs are ready",
            detail=f"{public:,} public and {community:,} community threats are queryable.",
            updated_at=transfer.get("updated_at") or connection.get("updated_at"),
            indeterminate=False,
        )
    else:
        progress.update(
            status="waiting",
            phase="waiting-for-data",
            label="Waiting for threat data",
            detail="The DKG node is online and will retry graph catch-up automatically.",
        )
    return progress
