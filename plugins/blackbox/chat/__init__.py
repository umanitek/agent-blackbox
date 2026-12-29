"""Chat — ``blackbox chat``: a Hermes session preconfigured as the Blackbox assistant.

Public surface: :func:`cmd_chat` (the command handler) and
:func:`add_blackbox_chat_args` (its argparse options). Internals in :mod:`.command`. :func:`add_lookup_parser` adds
``blackbox lookup <value>``, the assistant's threat lookup through the engine (:mod:`.lookup_command`).
"""

from __future__ import annotations

from .command import add_blackbox_chat_args, cmd_chat
from .lookup_command import add_lookup_parser, rules_from_engine

__all__ = ["add_blackbox_chat_args", "add_lookup_parser", "cmd_chat", "rules_from_engine"]
