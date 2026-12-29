"""The engine SDK's docs (``plugins/blackbox/docs/sdk/``) show code that runs as it is (DEC-262, DEC-263).

Contracts:
- every code block a page marks ``<!-- sample: <lang>/<file> -->`` is that sample file, byte for byte;
- every sample file is shown on a page, and every sample has a scenario here;
- each Python sample, run as its own program against the FakeEngine (``BLACKBOX_HOME`` names the fake's
  home, as a developer's machine would), prints exactly the block its page marks ``<!-- output: <name> -->``;
- each TypeScript sample, imported by its install name (``@umanitek/blackbox``) and run by plain Node when it
  runs TypeScript itself (22.18+; the page says so), else by tsx, prints the same;
- the testing page's runner (``run_with_test_engine``), given the quickstart sample, prints what the quickstart
  shows: the pages' "run it against the test engine" note is a recipe that works, not a promise;
- every error code (each the engine may send, and each the client raises itself) has one help page under
  ``errors/``, which names the class the client raises for it and, for an engine code, whether it is safe to retry
  exactly as the engine's table says; the index lists every page, and no page names an unknown code;
- every relative link between the pages resolves (its #anchor too), and every image has alt text;
- the HTTP API reference (``reference/``) is exactly what ``reference/build.py`` renders from ``sdk/openapi.json``;
- no page cites an internal record (a decision, fix or lesson number) or a design-section mark;
- every client call a page names (``bb.<namespace>.<method>(``) exists: a snake_case name on the Python client,
  a camelCase one in the TypeScript client's published types.

A sample with no engine (``fail_open``) runs with ``BLACKBOX_HOME`` naming an empty folder: ``connect()`` must still
return a client (DEC-278). A sample that starts its own engine (``fake_engine``) runs the same way.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import pytest

REPO = Path(__file__).resolve().parents[2]
DOCS = REPO / "plugins" / "blackbox" / "docs" / "sdk"
SAMPLES = DOCS / "samples"
SDK_PY = REPO / "plugins" / "blackbox" / "sdk" / "python"
SDK_TS = REPO / "plugins" / "blackbox" / "sdk" / "typescript"
TSX = REPO / "node_modules" / ".bin" / "tsx"
TS_PACKAGE = "@umanitek/blackbox"
#: The first Node that runs a .ts file with no flag (type stripping), as the quickstart says.
NODE_RUNS_TYPESCRIPT = (22, 18)
#: One sample's run limit, well inside the runner's per-file limit (LES-268).
RUN_SECONDS = 60
if str(SDK_PY) not in sys.path:
    sys.path.insert(0, str(SDK_PY))

from blackbox.models import Finding, Verdict
from blackbox import errors as client_errors
from blackbox.testing import FakeEngine

from plugins.blackbox.engine.errors import CODES, RETRYABLE

MARKED_BLOCK = re.compile(r"<!-- (sample|output): ([\w./-]+) -->\n```[\w-]*\n(.*?)```", re.DOTALL)
LINK = re.compile(r"(!?)\[([^\]]*)\]\(([^)\s]+)\)")


def _node_version() -> tuple[int, ...]:
    node = shutil.which("node")
    if node is None:
        return ()
    found = re.match(r"v(\d+)\.(\d+)", subprocess.run([node, "--version"], capture_output=True, text=True,
                                                         check=False).stdout)
    return (int(found.group(1)), int(found.group(2))) if found else ()


NODE = _node_version()
#: How a TypeScript sample is run: as the quickstart tells a developer (plain Node), or by tsx on an older Node.
TS_RUNNER = ["node"] if NODE >= NODE_RUNS_TYPESCRIPT else [str(TSX)]
needs_node = pytest.mark.skipif(not NODE or (NODE < NODE_RUNS_TYPESCRIPT and not TSX.exists()),
                                reason="node (22.18+, or tsx) not installed")


@dataclass(frozen=True)
class Scenario:
    """How one sample is run: what the fake engine answers, or no engine at all."""

    verdict: Optional[Verdict] = None
    engine: bool = True
    standalone: bool = False   # the sample starts its own engine
    runs: str = ""             # the sample takes another sample (this stem) as its argument
    events: tuple[tuple[str, str], ...] = ()   # (kind, summary) the engine has logged before the sample starts
    files: tuple[tuple[str, str], ...] = ()    # (name, text) in the sample's folder, as a past run left them
    trouble: str = ""          # FakeEngine.trouble_on_check
    findings: tuple[tuple[str, str, str], ...] = ()   # (severity, tier, title) the engine has found, newest first
    hold: str = ""             # hold every change and answer it at once, as the person would ("approved")


FLAGGED = Verdict(decision="flag", message="This package is new; check it before you rely on it.",
                  findings=(Finding(id="f-1", category="package", severity="medium",
                                    title="New package with few downloads"),))
SCENARIOS: dict[str, Scenario] = {
    "quickstart": Scenario(Verdict(decision="flag", findings=(Finding(id="f-1", category="fileaccess", severity="critical",
                                                                      title="Access to a user-protected path"),))),
    "connect_owner": Scenario(),
    "connect_agent": Scenario(),
    "check_command": Scenario(FLAGGED),
    "fail_open": Scenario(engine=False),
    "agent_guard": Scenario(Verdict(decision="block", message="This command deletes files.")),
    "agent_check": Scenario(),
    "fake_engine": Scenario(standalone=True),
    "run_with_test_engine": Scenario(standalone=True, runs="quickstart"),
    # A cursor saved before the engine's log was reset: the stream must say events were missed, then go on.
    "events_stream": Scenario(events=(("finding", "Risky install script"), ("finding", "Package published yesterday")),
                              files=(("events.cursor", "e000000.4"),)),
    "events_on": Scenario(events=(("finding", "Risky install script"),)),
    "connection_lost": Scenario(trouble="dropped"),
    "findings_recent": Scenario(findings=(("high", "verified", "Install script from a known malware host"),
                                          ("medium", "community", "Package published yesterday"),
                                          ("low", "custom", "Shell history read"))),
    "agents_overview": Scenario(),
    "shields_list": Scenario(),
    "ask_permission": Scenario(),
    "settings_view": Scenario(),
    "held_change": Scenario(hold="approved"),
}


def _blocks(kind: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for page in sorted(DOCS.glob("*.md")):
        for marked, name, body in MARKED_BLOCK.findall(page.read_text(encoding="utf-8")):
            if marked == kind:
                assert name not in found or found[name] == body, f"{page.name}: two different blocks for {name}"
                found[name] = body
    return found


def _samples(language: str, suffix: str) -> list[Path]:
    return sorted((SAMPLES / language).rglob(f"*{suffix}"))


def _sample(language: str, stem: str) -> Path:
    """The one sample of *language* named *stem*, in whichever topic folder it lives."""
    found = [path for path in _samples(language, ".py" if language == "python" else ".ts") if path.stem == stem]
    assert len(found) == 1, f"{language}: {len(found)} samples named {stem}"
    return found[0]


def _run(scenario: Scenario, command: Callable[[dict], subprocess.CompletedProcess], tmp_path: Path,
         workdir: Path) -> str:
    for name, text in scenario.files:
        (workdir / name).write_text(text, encoding="utf-8")
    base = {name: os.environ[name] for name in ("PATH", "HOME", "TMPDIR", "LANG") if name in os.environ}
    base["PYTHONPATH"] = str(SDK_PY)
    if scenario.standalone or not scenario.engine:
        empty = tmp_path / "no-engine"
        empty.mkdir()
        result = command({**base, "BLACKBOX_HOME": str(empty)})
    else:
        with FakeEngine() as fake:
            if scenario.verdict is not None:
                fake.script_check(scenario.verdict)
            for kind, summary in scenario.events:
                fake.emit(kind, summary=summary)
            fake.trouble_on_check = scenario.trouble or None
            for number, (severity, tier, title) in enumerate(scenario.findings):
                fake.add_finding(Finding(id=f"f-{number}", category="sample", severity=severity, tier=tier, title=title))
            if scenario.hold:
                fake.hold_changes, fake.answer_held = True, scenario.hold
            result = command({**base, "BLACKBOX_HOME": str(fake.home)})
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def test_every_sample_a_page_shows_is_the_sample_file_as_it_is():
    shown = _blocks("sample")
    assert shown, "no page shows a sample"
    for name, body in shown.items():
        path = SAMPLES / name
        assert path.is_file(), f"a page shows {name}, which is not a sample file"
        assert body == path.read_text(encoding="utf-8"), f"the page's copy of {name} differs from the file"


def test_every_sample_file_is_shown_on_a_page_and_has_a_scenario_and_an_output():
    shown, outputs = _blocks("sample"), _blocks("output")
    for path in _samples("python", ".py") + _samples("typescript", ".ts"):
        relative = path.relative_to(SAMPLES).as_posix()
        assert relative in shown, f"{relative} is on no page"
        assert path.stem in SCENARIOS, f"{relative} has no scenario in this test"
        assert path.stem in outputs, f"no page shows what {relative} prints"


@pytest.mark.parametrize("sample", _samples("python", ".py"), ids=lambda path: path.stem)
def test_a_python_sample_prints_what_its_page_shows(sample: Path, tmp_path: Path):
    def command(env: dict) -> subprocess.CompletedProcess:
        scenario = SCENARIOS[sample.stem]
        argument = [str(_sample("python", scenario.runs))] if scenario.runs else []
        return subprocess.run([sys.executable, str(sample), *argument], cwd=tmp_path, env=env, capture_output=True, text=True,
                              timeout=RUN_SECONDS, check=False)

    assert _run(SCENARIOS[sample.stem], command, tmp_path, tmp_path) == _blocks("output")[sample.stem]


@needs_node
@pytest.mark.parametrize("sample", _samples("typescript", ".ts"), ids=lambda path: path.stem)
def test_a_typescript_sample_prints_what_its_page_shows(sample: Path, tmp_path: Path):
    project = tmp_path / "project"
    (project / "node_modules" / "@umanitek").mkdir(parents=True)
    (project / "node_modules" / TS_PACKAGE).symlink_to(SDK_TS)
    (project / "package.json").write_text('{"type": "module"}\n', encoding="utf-8")
    shutil.copy(sample, project / sample.name)
    scenario = SCENARIOS[sample.stem]
    argument = [f"{scenario.runs}.ts"] if scenario.runs else []
    if scenario.runs:
        shutil.copy(_sample("typescript", scenario.runs), project / argument[0])

    def command(env: dict) -> subprocess.CompletedProcess:
        return subprocess.run([*TS_RUNNER, sample.name, *argument], cwd=project, env=env, capture_output=True, text=True,
                              timeout=RUN_SECONDS, check=False)

    assert _run(SCENARIOS[sample.stem], command, tmp_path, project) == _blocks("output")[sample.stem]


def test_every_link_between_the_pages_resolves_and_every_image_has_alt_text():
    for page in sorted(DOCS.rglob("*.md")):
        for image, text, target in LINK.findall(page.read_text(encoding="utf-8")):
            if image:
                assert text.strip(), f"{page.name}: an image with no alt text ({target})"
            if "://" in target or target.startswith("#"):
                continue
            file, _, anchor = target.partition("#")
            assert (page.parent / file).exists(), f"{page.name}: broken link {target}"
            if anchor and file.endswith(".md"):
                assert anchor in _anchors(page.parent / file), f"{page.name}: no heading for #{anchor} in {file}"


def _anchors(page: Path) -> set[str]:
    """The #anchors a Markdown viewer gives a page's headings (lower case, punctuation dropped, spaces to dashes)."""
    headings = re.findall(r"^#+ (.+)$", page.read_text(encoding="utf-8"), re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-") for heading in headings}


ERRORS = DOCS / "errors"


def _client_classes() -> dict[str, type]:
    """Each code the client knows, with the class it raises: the engine's codes by its table, the rest by default.
    A subclass that keeps its parent's code (``OtherProgram``) is on the parent's page: the class that gives it counts."""
    classes = {cls.default_code: cls for cls in vars(client_errors).values()
               if isinstance(cls, type) and issubclass(cls, client_errors.BlackboxError) and "default_code" in vars(cls)}
    return {**classes, **client_errors.BY_CODE}


def test_every_error_code_has_one_help_page_that_names_its_class_and_retry():
    codes = set(CODES) | set(_client_classes())
    pages = {page.stem for page in ERRORS.glob("*.md")} - {"README"}
    assert pages == codes, f"codes with no page: {sorted(codes - pages)}; pages for no code: {sorted(pages - codes)}"
    index = (ERRORS / "README.md").read_text(encoding="utf-8")
    for code in codes:
        text = (ERRORS / f"{code}.md").read_text(encoding="utf-8")
        assert f"Error class: `{_client_classes()[code].__name__}`" in text, f"{code}.md names the wrong class"
        if code in CODES:
            expected = "yes" if code in RETRYABLE else "no"
            assert f"Safe to retry as it is: {expected}." in text, f"{code}.md: retry must say {expected}"
        assert f"({code}.md)" in index, f"the error index does not list {code}"


REFERENCE = DOCS / "reference"
INTERNAL_RECORD = re.compile(r"\b(?:DEC|FIX|LES|KI|BB|BBD)-[A-Z0-9]|§\s?[0-9]")
CALL = re.compile(r"\bbb\.([A-Za-z_]+(?:\.[A-Za-z_]+)*)\(")
TS_TYPES = SDK_TS / "dist"


def _reference_builder():
    import importlib.util
    spec = importlib.util.spec_from_file_location("blackbox_docs_reference_build", REFERENCE / "build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_reference_is_what_the_api_contract_renders():
    builder = _reference_builder()
    built = builder.pages(json.loads(builder.SPEC.read_text(encoding="utf-8")))
    assert not builder.stale(built), "run: python plugins/blackbox/docs/sdk/reference/build.py"
    operations = {op["operationId"] for methods in json.loads(builder.SPEC.read_text(encoding="utf-8"))["paths"].values()
                  for op in methods.values()}
    rendered = "".join(built.values())
    assert all(f"## `{operation}`" in rendered for operation in operations), "an operation has no section"


def test_no_page_cites_an_internal_record():
    for page in sorted(DOCS.rglob("*.md")):
        found = INTERNAL_RECORD.findall(page.read_text(encoding="utf-8"))
        assert not found, f"{page.relative_to(DOCS)} cites {found}"


def test_every_client_call_a_page_names_exists():
    typescript = " ".join(path.read_text(encoding="utf-8") for path in TS_TYPES.glob("*.d.ts"))
    with FakeEngine() as fake:
        client = fake.connect()
        for page in sorted(DOCS.rglob("*.md")):
            for chain in set(CALL.findall(page.read_text(encoding="utf-8"))):
                names = chain.split(".")
                if any(name != name.lower() for name in names):
                    assert re.search(rf"\b{names[-1]}\(", typescript), f"{page.name}: TypeScript has no {chain}"
                    continue
                target = client
                for name in names:
                    assert hasattr(target, name), f"{page.name}: the Python client has no bb.{chain}"
                    target = getattr(target, name)
