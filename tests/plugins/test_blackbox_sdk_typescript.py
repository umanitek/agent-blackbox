"""The TypeScript client's own checks (engine SDK P6). Its behaviour is held to the shared contract by the
conformance suite (``test_blackbox_conformance.py``), which runs every scenario on both clients.

Contracts:
- the committed ``src/generated/models.ts`` is exactly what the engine's records and route table generate;
- the TypeScript sources type-check (``tsc --noEmit``), its ``test/types.ts`` type contract included;
- the guard's shell tools are the engine's own list.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from plugins.blackbox.engine import contract

REPO = Path(__file__).resolve().parents[2]
TS = REPO / "plugins" / "blackbox" / "sdk" / "typescript"
TSC = REPO / "node_modules" / ".bin" / "tsc"

#: The type check's run limit, well inside the runner's per-file limit (LES-268).
RUN_SECONDS = 60


def test_the_committed_typescript_models_are_what_the_source_generates():
    committed = (TS / "src" / "generated" / "models.ts").read_text(encoding="utf-8")
    assert committed == contract.typescript_models_text(), "run: python -m plugins.blackbox.engine.contract"


@pytest.mark.skipif(not TSC.exists(), reason="typescript not installed")
def test_the_typescript_sources_type_check():
    result = subprocess.run([str(TSC), "--noEmit", "-p", str(TS)], capture_output=True, text=True,
                            timeout=RUN_SECONDS, check=False)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_guards_shell_tools_are_the_engines():
    """The TypeScript guard sends a shell tool's one string as ``{command}``; which tools those are is the engine's
    list (``detection.shell_shapes.SHELL_TOOLS``), and the two must stay one (LES-137)."""
    from plugins.blackbox.detection import shell_shapes
    script = (f"import({json.dumps((TS / 'dist' / 'agent.js').as_uri())})"
              ".then((m) => console.log(JSON.stringify([...m.SHELL_TOOLS])))")
    shown = subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True, text=True,
                           timeout=RUN_SECONDS, check=True).stdout
    assert set(json.loads(shown)) == set(shell_shapes.SHELL_TOOLS)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_every_typescript_call_takes_its_method_and_path_from_the_generated_route_table():
    """The code-quality review, S1, as the Python client's test holds it: every route resolves to its own method and
    path with an encoded id; a missing id, an id a route does not take and an unknown operation all throw."""
    dist = json.dumps((TS / "dist" / "namespaces.js").as_uri())
    models = json.dumps((TS / "dist" / "generated" / "models.js").as_uri())
    script = f"""
      const {{ op }} = await import({dist}); const {{ ROUTES }} = await import({models});
      const wrong = ROUTES.filter((r) => {{ const t = op(r.operation, r.path.includes("{{id}}") ? "a/b?c" : undefined);
        return t.method !== r.method || t.path !== r.path.replace("{{id}}", "a%2Fb%3Fc"); }}).map((r) => r.operation);
      const refused = [["findings.get"], ["findings.recent", "x"], ["findings.no_such_operation"]].filter(([o, i]) => {{
        try {{ op(o, i); return false; }} catch {{ return true; }} }}).length;
      console.log(JSON.stringify({{ routes: ROUTES.length, wrong, refused }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=RUN_SECONDS, check=True).stdout)
    assert shown["routes"] > 70 and shown["wrong"] == [] and shown["refused"] == 3


def test_the_committed_typescript_decoders_are_what_the_source_generates():
    committed = (TS / "src" / "generated" / "decode.ts").read_text(encoding="utf-8")
    assert committed == contract.typescript_decoders_text(), "run: python -m plugins.blackbox.engine.contract"


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_typescript_client_decodes_an_answer_as_the_python_client_does():
    """The code-quality review, S2: an answer is decoded, never cast. A missing default is filled as the record's own
    default, nested records are decoded, a newer engine's extra field is kept, and a missing required field throws
    EngineError, never an object that only claims the type. Checked against the Python client's from_json.

    A missing map field (``Finding.fields``) is filled with an empty map, as Python fills it, never left undefined
    (a ``() => {}`` default is an empty function body: it returns undefined)."""
    import sys
    sdk_python = str(TS.parent / "python")
    if sdk_python not in sys.path:
        sys.path.insert(0, sdk_python)
    from blackbox import models as py_models
    decode = json.dumps((TS / "dist" / "generated" / "decode.js").as_uri())
    errors_js = json.dumps((TS / "dist" / "errors.js").as_uri())
    answer = {"decision": "block", "findings": [{"id": "f1", "category": "dependency", "severity": "high"}],
              "newer_field": 7}
    script = f"""
      const d = await import({decode}); const {{ EngineError }} = await import({errors_js});
      const verdict = d.decodeVerdict({json.dumps(answer)});
      let threw = "";
      try {{ d.decodeFinding({{ id: "f1" }}); }} catch (error) {{ threw = error instanceof EngineError ? "EngineError" : "other"; }}
      console.log(JSON.stringify({{ verdict, threw }}));"""
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=RUN_SECONDS, check=True).stdout)
    python = py_models.Verdict.from_json(answer)
    verdict = shown["verdict"]
    assert verdict["checked"] is python.checked and verdict["ask_id"] is None and verdict["reason"] == python.reason
    assert verdict["findings"][0]["tier"] == python.findings[0].tier and verdict["findings"][0]["blocking"] is False
    assert verdict["newer_field"] == 7 and python.extra == {"newer_field": 7}
    assert python.findings[0].fields == {}
    assert verdict["findings"][0].get("fields", "missing") == python.findings[0].fields
    assert shown["threw"] == "EngineError"


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_both_clients_believe_the_same_engine_home_under_a_hermes_profile():
    """A Hermes profile's HERMES_HOME (``<root>/profiles/<name>``) folds to its root, whose ``blackbox`` folder is the
    one engine home for every profile (as the plugin's ``constants.blackbox_home``); any other HERMES_HOME is its own.
    The TypeScript client's ``expectedHomes`` answers what the Python client's ``expected_homes`` does."""
    import sys
    sdk_python = str(TS.parent / "python")
    if sdk_python not in sys.path:
        sys.path.insert(0, sdk_python)
    from blackbox import discovery
    environments = [{}, {"HERMES_HOME": "/srv/hermes"}, {"HERMES_HOME": "/srv/hermes/profiles/work"},
                    {"HERMES_HOME": "/srv/hermes/profiles/work/"}, {"HERMES_HOME": "/srv/profiles"}]
    dist = json.dumps((TS / "dist" / "discovery.js").as_uri())
    script = (f"import({dist}).then((d) => console.log(JSON.stringify("
              f"{json.dumps(environments)}.map((env) => d.expectedHomes(env)))))")
    shown = json.loads(subprocess.run([shutil.which("node"), "--input-type=module", "-e", script], capture_output=True,
                                      text=True, timeout=RUN_SECONDS, check=True).stdout)
    python = [[str(home) for home in discovery.expected_homes(env)] for env in environments]
    assert shown == python
    assert python[2] == python[3] == ["/srv/hermes/blackbox"]
