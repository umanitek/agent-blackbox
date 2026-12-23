"""No test runs a real program from inside a ``.app`` bundle on a person's Mac (structural guard).

WHY: starting a copied or linked Mach-O program from an incomplete, unsigned bundle
(``tmp/Firefox.app/Contents/MacOS/firefox``) makes macOS assess that bundle, and the founder got
"'Firefox' is damaged and can't be opened. Move to Trash?" every time the session-gate test ran on his
Mac. Such a case belongs to the test Macs only: it runs only with ``BLACKBOX_LIVE_PROBES=1``, like the
other probes a person would see.

What counts, per test function (its decorators included), read from the code's syntax tree:

* it builds a bundle program path: a string holding ``Contents/MacOS`` (``"X.app/Contents/MacOS/x"``,
  ``b / "Contents/MacOS/f"``), or both ``"Contents"`` and ``"MacOS"`` as parts anywhere in it
  (``os.path.join(a, "Contents", "MacOS", b)``, ``a / "Contents" / "MacOS"``). A real app's installed
  path named in text (``/Applications/…``, ``/System/…``) and shell text (a script's lines) are not
  built paths;
* AND it puts a real program there: ``shutil.copy/copy2/copyfile/copytree``, ``os.link/symlink``,
  ``symlink_to``, ``hardlink_to``, ``write_bytes`` of computed bytes (a copied binary's), or a ``cp`` /
  ``ditto`` command (an argument list, a command string or an f-string). A shell script written with
  ``write_text`` runs ``/bin/sh``, a signed system program, and literal stand-in bytes
  (``write_bytes(b"\\xcf\\xfa\\xed\\xfe")``) are no program: both are left alone;
* AND it has no live-probe gate: the string ``BLACKBOX_LIVE_PROBES`` USED in code (an
  ``os.environ.get(...)`` / ``getenv`` / ``environ[...]`` / ``in environ`` read), in the function or in a
  module-level name or helper it uses. A comment or a docstring that names the variable is no gate.

Scope: tests/plugins only (the Blackbox tests); Hermes' own bundle tests mock their launches.
"""

from __future__ import annotations

import ast
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATE = "BLACKBOX_LIVE_PROBES"
BUNDLE_PART = "Contents/MacOS"
#: Installed places a test only NAMES (a real app's path in text, compared or classified), never builds.
NAMED_PLACES = ("/Applications/", "/System/", "/Library/", "/usr/", "/opt/", "/private/var/")
COPIES = {"copy", "copy2", "copyfile", "copytree", "link", "symlink", "symlink_to", "hardlink_to", "write_bytes"}
COPY_COMMANDS = {"cp", "ditto"}


def _text(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _docstrings(node: ast.AST) -> set[int]:
    """ids of the docstring constants under *node* (a docstring naming a path or the gate is text)."""
    found: set[int] = set()
    for item in ast.walk(node):
        body = getattr(item, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr) and _text(body[0].value) is not None:
            found.add(id(body[0].value))
    return found


def _strings(node: ast.AST) -> list[str]:
    skip = _docstrings(node)
    return [value for item in ast.walk(node) if id(item) not in skip and (value := _text(item)) is not None]


def _builds_bundle_program(node: ast.AST) -> bool:
    strings = _strings(node)
    for value in strings:
        if BUNDLE_PART in value and "\n" not in value and not value.startswith(("#!", *NAMED_PLACES)):
            return True
    return "Contents" in strings and "MacOS" in strings


def _called_name(call: ast.Call) -> str:
    called = call.func
    return called.attr if isinstance(called, ast.Attribute) else called.id if isinstance(called, ast.Name) else ""


def _command_head(node: ast.AST) -> str | None:
    """The leading text of a command: a plain string, or an f-string's first literal part."""
    if isinstance(node, ast.JoinedStr) and node.values:
        return _text(node.values[0])
    return _text(node)


def _runs_copy_command(call: ast.Call) -> bool:
    for argument in call.args:
        first = argument.elts[0] if isinstance(argument, (ast.List, ast.Tuple)) and argument.elts else argument
        command = _command_head(first)
        if command is None:
            continue
        program = command.strip().split(" ", 1)[0].rsplit("/", 1)[-1]
        if program in COPY_COMMANDS:
            return True
    return False


def _puts_a_program(call: ast.Call) -> bool:
    name = _called_name(call)
    if name == "write_bytes":
        # Literal bytes (a four-byte stand-in) are no program macOS would assess; bytes read from one are.
        return not (call.args and isinstance(call.args[0], ast.Constant))
    return name in COPIES or _runs_copy_command(call)


def _copies_a_program(node: ast.AST) -> bool:
    return any(isinstance(item, ast.Call) and _puts_a_program(item) for item in ast.walk(node))


def _reads_the_gate(node: ast.AST) -> bool:
    """Whether *node*'s code reads the BLACKBOX_LIVE_PROBES variable (not a comment or a docstring)."""
    for item in ast.walk(node):
        if isinstance(item, ast.Call) and any(_text(argument) == GATE for argument in item.args):
            return True   # os.environ.get("…"), os.getenv("…")
        if isinstance(item, ast.Subscript) and _text(item.slice) == GATE:
            return True   # os.environ["…"]
        if isinstance(item, ast.Compare) and _text(item.left) == GATE:
            return True   # "…" in os.environ
    return False


def _gated_names(tree: ast.Module) -> set[str]:
    """Module-level names (a skipif mark, a constant, a helper) whose code reads the live-probe gate."""
    gated: set[str] = set()
    for item in tree.body:
        if isinstance(item, (ast.Assign, ast.AnnAssign)) and _reads_the_gate(item.value or ast.Pass()):
            targets = item.targets if isinstance(item, ast.Assign) else [item.target]
            gated.update(target.id for target in targets if isinstance(target, ast.Name))
        elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and _reads_the_gate(item):
            gated.add(item.name)
    return gated


def _is_gated(function: ast.AST, gated: set[str]) -> bool:
    return _reads_the_gate(function) or any(isinstance(item, ast.Name) and item.id in gated for item in ast.walk(function))


def ungated_bundle_runs(source: str) -> list[str]:
    """The test functions in *source* that put a real program in a bundle with no live-probe gate."""
    tree = ast.parse(source)
    gated = _gated_names(tree)
    found = []
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) or function.name in gated:
            continue
        if _builds_bundle_program(function) and _copies_a_program(function) and not _is_gated(function, gated):
            found.append(function.name)
    return found


def test_no_test_runs_a_copied_program_from_a_bundle_without_the_live_probe_gate():
    offenders = {path.name: names for path in sorted(HERE.glob("test_*.py")) if path.name != Path(__file__).name
                 if (names := ungated_bundle_runs(path.read_text(encoding="utf-8")))}
    assert offenders == {}, f"gate these with BLACKBOX_LIVE_PROBES=1 (test Macs only): {offenders}"


GATED_MARK = 'LIVE = pytest.mark.skipif(os.environ.get("BLACKBOX_LIVE_PROBES") != "1", reason="x")\n'

#: Every way to put a real program in a bundle the guard must find, one function each.
UNGATED = {
    "the case that showed the dialog": ('@pytest.mark.parametrize("where", ["Firefox.app/Contents/MacOS/firefox"])\n'
                                        'def test_x(tmp_path, where):\n    shutil.copy("/bin/sleep", tmp_path / where)\n'),
    "path parts": 'def test_x(t):\n    os.symlink(sys.executable, t / "A.app" / "Contents" / "MacOS" / "a")\n',
    "os.path.join parts": 'def test_x(t):\n    shutil.copy2("/bin/sleep", os.path.join(t, "A.app", "Contents", "MacOS", "a"))\n',
    "no .app prefix": 'def test_x(b):\n    shutil.copyfile("/bin/sleep", b / "Contents/MacOS/f")\n',
    "the bytes of a binary": 'def test_x(b):\n    (b / "Contents/MacOS/f").write_bytes(Path("/bin/sleep").read_bytes())\n',
    "cp in an argument list": 'def test_x(b):\n    subprocess.run(["cp", "/bin/sleep", str(b / "Contents" / "MacOS" / "f")])\n',
    "ditto by full path": 'def test_x(b):\n    subprocess.run(["/usr/bin/ditto", "/bin/sleep", f"{b}/X.app/Contents/MacOS/f"])\n',
    "cp in a command string": 'def test_x(b):\n    os.system(f"cp /bin/sleep {b}/Contents/MacOS/f")\n',
    "a copied real app": ('def test_x(t):\n    shutil.copytree("/System/Applications/Chess.app", t / "Chess.app")\n'
                          '    subprocess.Popen([str(t / "Chess.app" / "Contents" / "MacOS" / "Chess")])\n'),
    "the gate only in a comment": ('def test_x(t, where="A.app/Contents/MacOS/a"):\n'
                                   '    # needs BLACKBOX_LIVE_PROBES=1\n    shutil.copy("/bin/sleep", t / where)\n'),
    "the gate only in a docstring": ('def test_x(t, where="A.app/Contents/MacOS/a"):\n'
                                     '    """Run with BLACKBOX_LIVE_PROBES=1."""\n    shutil.copy("/bin/sleep", t / where)\n'),
}

#: Forms that are safe, or gated, and must pass.
ALLOWED = {
    "gated by a module mark": (GATED_MARK + '@pytest.mark.parametrize("where", [pytest.param("Firefox.app/Contents/MacOS/f", marks=LIVE)])\n'
                               'def test_x(t, where):\n    shutil.copy("/bin/sleep", t / where)\n'),
    "gated in the function": ('def test_x(t):\n    if os.environ.get("BLACKBOX_LIVE_PROBES") != "1":\n        pytest.skip("x")\n'
                              '    shutil.copy("/bin/sleep", t / "A.app/Contents/MacOS/a")\n'),
    "gated by a subscript read": ('def test_x(t):\n    assert os.environ["BLACKBOX_LIVE_PROBES"] == "1"\n'
                                  '    shutil.copy("/bin/sleep", t / "A.app/Contents/MacOS/a")\n'),
    "a shell script in a bundle": ('def test_x(t):\n    p = t / "A.app" / "Contents" / "MacOS" / "a"\n'
                                   '    p.write_text("#!/bin/sh\\n", encoding="utf-8")\n'),
    "literal stand-in bytes": 'def test_x(t):\n    (t / "A.app" / "Contents" / "MacOS" / "a").write_bytes(b"\\xcf\\xfa\\xed\\xfe")\n',
    "a real app named in text": 'def test_x():\n    shutil.copy("a", "b")\n    assert judge("/Applications/Brave.app/Contents/MacOS/Brave")\n',
    "a bundle path inside script text": ('def test_x(t):\n    (t / "b").symlink_to(t / "c")\n'
                                         '    (t / "h").write_text("#!/bin/sh\\nexec /Applications/H.app/Contents/MacOS/h\\n")\n'),
}


def test_the_guard_finds_every_way_to_put_a_real_program_in_a_bundle():
    missed = [shape for shape, source in UNGATED.items() if ungated_bundle_runs(source) != ["test_x"]]
    assert missed == [], f"the guard misses: {missed}"


def test_the_guard_passes_the_gated_and_safe_forms():
    flagged = [shape for shape, source in ALLOWED.items() if ungated_bundle_runs(source)]
    assert flagged == [], f"the guard wrongly flags: {flagged}"
