"""The hook runner's record as an install writes it (``agent-hooks/judge-here.json``), for tests that install the
macOS listener lookup in a temp home: the interpreter to run it with AND its binary's SHA-256 under
``interpreter_hashes`` (``kernel.agent_hosts.runner_record``), which both clients' listener proofs check.

Usage::

    from _lookup_record import runner_record
    (folder / "judge-here.json").write_text(runner_record(sys.executable), encoding="utf-8")
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


def sha256_of(path: str) -> str:
    """The SHA-256 of the file *path* names (through its links, as the proofs read it)."""
    return hashlib.sha256(Path(path).resolve().read_bytes()).hexdigest()


def runner_record(interpreter: str, digest: str | None = None) -> str:
    """The record's text: *interpreter* recorded with *digest* (its own SHA-256 when None; "" records none)."""
    hashes = {} if digest == "" or not Path(interpreter).is_absolute() else {interpreter: digest or sha256_of(interpreter)}
    return json.dumps({"interpreters": [interpreter], "interpreter_hashes": hashes})
