# Error help

Every SDK error has a `code`. Each code has a page here: what it means and what to do.
An error's `doc_url` opens its page, served by Blackbox itself, so it works offline. The same pages are here.

| Code | Error class |
|---|---|
| [`addon_unavailable`](addon_unavailable.md) | `EngineError` |
| [`agent_cannot_change`](agent_cannot_change.md) | `ScopeRefused` |
| [`agent_not_trusted`](agent_not_trusted.md) | `ScopeRefused` |
| [`approval_denied`](approval_denied.md) | `ApprovalDenied` |
| [`approval_expired`](approval_expired.md) | `ApprovalExpired` |
| [`blocked`](blocked.md) | `Blocked` |
| [`caller_unverified`](caller_unverified.md) | `ScopeRefused` |
| [`conversation_text_off`](conversation_text_off.md) | `ScopeRefused` |
| [`engine_connection_lost`](engine_connection_lost.md) | `EngineConnectionLost` |
| [`engine_identity_unproven`](engine_identity_unproven.md) | `EngineIdentityUnproven` |
| [`engine_not_running`](engine_not_running.md) | `EngineNotRunning` |
| [`engine_starting`](engine_starting.md) | `EngineStarting` |
| [`engine_timeout`](engine_timeout.md) | `EngineTimeout` |
| [`engine_too_old`](engine_too_old.md) | `EngineTooOld` |
| [`engine_unavailable`](engine_unavailable.md) | `EngineUnavailable` |
| [`graph_unavailable`](graph_unavailable.md) | `EngineError` |
| [`idempotency_key_reused`](idempotency_key_reused.md) | `IdempotencyKeyReused` |
| [`internal`](internal.md) | `EngineError` |
| [`invalid_request`](invalid_request.md) | `InvalidRequest` |
| [`not_authorized`](not_authorized.md) | `NotAuthorized` |
| [`not_found`](not_found.md) | `NotFound` |
| [`query_limit`](query_limit.md) | `InvalidRequest` |
| [`rate_limited`](rate_limited.md) | `RateLimited` |
| [`read_only_view`](read_only_view.md) | `ScopeRefused` |
| [`scope_refused`](scope_refused.md) | `ScopeRefused` |
| [`too_large`](too_large.md) | `TooLarge` |

Back to [the SDK pages](../README.md).
