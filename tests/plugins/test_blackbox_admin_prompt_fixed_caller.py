"""The choke point for Blackbox's own administrator command (DEC-355; review CR1, like the signing choke point's guard
in ``test_blackbox_curate_signing_path.py``).

``kernel.admin_prompt.run_fixed`` runs its command as root WITHOUT the agent-word checks, so what keeps it safe is
who builds the command. The guard below fails when:
* anything outside ``kernel/admin_prompt/`` and ``setup/elevate`` names ``run_fixed`` (a call, a handle, an import,
  or ``getattr`` with its name);
* ``setup/elevate`` takes a handle on it (``f = admin_prompt.run_fixed``) instead of calling it;
* a call there is not ``run_fixed(["/bin/sh", "-c", SCRIPT, ...], prompt)`` where ``SCRIPT`` is a string literal or a
  module constant bound once to a string literal and never bound again: the root script is never built from a
  request, a file, the environment or a parameter. The words after it (``$1``: the helper's path) are elevate's;
* anything names an OS's dialog step — macOS's ``_through_dialog``, Linux's ``_through_pkexec`` (the step that runs a
  checked command as root through the password dialog, with no checks of its own) — other than a call from
  ``run_as_admin`` or ``run_fixed`` in its own module: a new caller there would skip both runners' refusals.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PLUGIN = Path(__file__).resolve().parents[2] / "plugins" / "blackbox"
NAME = "run_fixed"
#: Where run_fixed lives (any reference there is its own).
HOME = "kernel/admin_prompt/"
#: The one caller: setup/elevate.py, or a setup/elevate/ package.
CALLER = ("setup/elevate.py", "setup/elevate/")
SHELL = "/bin/sh"


def _references(tree: ast.AST, name: str = NAME) -> list[ast.AST]:
    """Every node that names *name*: a name, an attribute, an import, or the string itself (``getattr``)."""
    return [node for node in ast.walk(tree) if _names_it(node, name)]


def _names_it(node: ast.AST, name: str) -> bool:
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return any(alias.name.rsplit(".", 1)[-1] == name for alias in node.names)
    return ((isinstance(node, ast.Name) and node.id == name) or (isinstance(node, ast.Attribute) and node.attr == name)
            or (isinstance(node, ast.Constant) and node.value == name))


def _module_strings(tree: ast.Module) -> dict[str, str]:
    """``{name: value}`` for each module-level name bound to a string literal and never bound again anywhere in the
    module (no second assignment, no local of that name, no ``global``, no parameter)."""
    values, bound = {}, {}
    for statement in tree.body:
        target = statement.targets[0] if isinstance(statement, ast.Assign) and len(statement.targets) == 1 else (
            statement.target if isinstance(statement, ast.AnnAssign) else None)
        value = statement.value if isinstance(statement, (ast.Assign, ast.AnnAssign)) else None
        if isinstance(target, ast.Name) and isinstance(value, ast.Constant) and isinstance(value.value, str):
            values.setdefault(target.id, value.value)
    for node in ast.walk(tree):
        names = ([node.id] if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)) else
                 list(node.names) if isinstance(node, (ast.Global, ast.Nonlocal)) else
                 [node.arg] if isinstance(node, ast.arg) else [])
        for name in names:
            bound[name] = bound.get(name, 0) + 1
    return {name: value for name, value in values.items() if bound.get(name) == 1}


def _string(node: ast.AST, constants: dict[str, str]) -> str | None:
    """The string *node* is (a literal, or a module constant bound once to one), or None."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return constants.get(node.id) if isinstance(node, ast.Name) else None


def _call_refusal(call: ast.Call, constants: dict[str, str]) -> str:
    if not call.args or call.keywords and any(keyword.arg in (None, "argv") for keyword in call.keywords):
        return "pass the command as the first positional argument"
    argv = call.args[0]
    if not isinstance(argv, (ast.List, ast.Tuple)) or len(argv.elts) < 3 or any(
            isinstance(word, ast.Starred) for word in argv.elts[:3]):
        return 'the command must be written in the call: ["/bin/sh", "-c", SCRIPT, ...]'
    shell, flag, script = argv.elts[:3]
    if _string(shell, constants) != SHELL or not (isinstance(flag, ast.Constant) and flag.value == "-c"):
        return 'the command must start "/bin/sh", "-c"'
    if _string(script, constants) is None:
        return "the root script must be a string literal or a module constant bound once to one"
    return ""


def violations(relative: str, source: str) -> list[str]:
    """What breaks the choke point in the plugin file *relative* (``setup/elevate.py``) holding *source*."""
    if relative.startswith(HOME):
        return []
    tree = ast.parse(source)
    found = _references(tree)
    if not found:
        return []
    if not relative.startswith(CALLER):
        return [f"{relative}:{node.lineno} names {NAME}: only setup/elevate may" for node in found]
    constants = _module_strings(tree)
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and node.func in found]
    allowed = {id(call.func) for call in calls} | {id(node) for node in found if isinstance(node, ast.ImportFrom)}
    problems = [f"{relative}:{node.lineno} takes a handle on {NAME}; call it" for node in found if id(node) not in allowed]
    for call in calls:
        refusal = _call_refusal(call, constants)
        if refusal:
            problems.append(f"{relative}:{call.lineno} {refusal}")
    return problems


#: Each OS's dialog step, by the module that holds it, and the only functions there that may call it (after their own
#: refusals).
DIALOG_STEPS = {"kernel/admin_prompt/platform/macos.py": "_through_dialog",
                "kernel/admin_prompt/platform/linux.py": "_through_pkexec"}
DIALOG_CALLERS = frozenset({"run_as_admin", "run_fixed"})
#: macOS's (the stand-ins below are written for it; Linux's are the same with its step's name).
DIALOG_HOME = "kernel/admin_prompt/platform/macos.py"
LINUX_HOME = "kernel/admin_prompt/platform/linux.py"


def dialog_violations(relative: str, source: str) -> list[str]:
    """What names a dialog step of :data:`DIALOG_STEPS` in the plugin file *relative* holding *source* other than a
    call from one of :data:`DIALOG_CALLERS` in that step's own module."""
    tree = ast.parse(source)
    problems = []
    for home, step in DIALOG_STEPS.items():
        found = _references(tree, step)
        if relative != home:
            problems += [f"{relative}:{node.lineno} names {step}: only run_as_admin and run_fixed may call it"
                         for node in found]
            continue
        allowed = set()
        for function in tree.body:
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and function.name in DIALOG_CALLERS:
                allowed |= {id(node.func) for node in ast.walk(function) if isinstance(node, ast.Call)}
        problems += [f"{relative}:{node.lineno} names {step} outside a call from run_as_admin or run_fixed"
                     for node in found if id(node) not in allowed]
    return problems


GOOD_ELEVATE = '''
from ..kernel import admin_prompt

#: The root step (fixed: never built from a request, a file or the environment).
ROOT_SCRIPT = "set -e; install -m 0755 \\"$1\\" /Library/Blackbox/staging/blackbox-netd"


def elevate(helper: str, prompt: str):
    return admin_prompt.run_fixed(["/bin/sh", "-c", ROOT_SCRIPT, "blackbox-setup", helper], prompt)
'''


def test_the_real_plugin_keeps_the_choke_point():
    found = []
    for path in sorted(PLUGIN.rglob("*.py")):
        relative, source = path.relative_to(PLUGIN).as_posix(), path.read_text(encoding="utf-8")
        found += violations(relative, source) + dialog_violations(relative, source)
    assert found == []


@pytest.mark.parametrize("home, step", sorted(DIALOG_STEPS.items()))
def test_the_dialog_step_is_reached_from_the_real_runners(home, step):
    """The guard's allow list names the real callers (a rename would leave it guarding nothing)."""
    tree = ast.parse((PLUGIN / home).read_text(encoding="utf-8"))
    callers = {function.name for function in tree.body if isinstance(function, ast.FunctionDef)
               and any(isinstance(node, ast.Call) and _names_it(node.func, step) for node in ast.walk(function))}
    assert callers == DIALOG_CALLERS


GOOD_RUNNERS = """
def _through_dialog(argv, prompt):
    return 0, ""


def run_as_admin(argv, prompt, folder=None):
    return _through_dialog(argv, prompt)


def run_fixed(argv, prompt):
    return _through_dialog(argv, prompt)
"""


LINUX_RUNNERS = GOOD_RUNNERS.replace("_through_dialog", "_through_pkexec")


def test_the_two_runners_calling_the_dialog_step_pass():
    assert dialog_violations(DIALOG_HOME, GOOD_RUNNERS) == []
    assert dialog_violations(LINUX_HOME, LINUX_RUNNERS) == []


@pytest.mark.parametrize("relative, source", [
    (DIALOG_HOME, GOOD_RUNNERS + "\n\ndef run_quietly(argv):\n    return _through_dialog(argv, 'x')\n"),
    (DIALOG_HOME, GOOD_RUNNERS + "\n\nRUN = _through_dialog\n"),
    (DIALOG_HOME, GOOD_RUNNERS.replace("    return _through_dialog(argv, prompt)\n", "    step = _through_dialog\n    return step(argv, prompt)\n", 1)),
    (DIALOG_HOME, GOOD_RUNNERS + "\n\nclass Runner:\n    def run_fixed(self, argv):\n        return _through_dialog(argv, 'x')\n"),
    ("kernel/admin_prompt/platform/linux.py", "from .macos import _through_dialog\n"),
    ("kernel/admin_prompt/__init__.py", "from .platform import HERE\nstep = getattr(HERE, '_through_dialog', None)\n"),
    ("setup/elevate.py", "from ..kernel.admin_prompt.platform import macos\nmacos._through_dialog(['/bin/sh'], 'p')\n"),
    # Linux's pkexec step, the same ways.
    (LINUX_HOME, LINUX_RUNNERS + "\n\ndef run_quietly(argv):\n    return _through_pkexec('/usr/bin/pkexec', '/bin/sh', argv)\n"),
    (LINUX_HOME, LINUX_RUNNERS + "\n\nRUN = _through_pkexec\n"),
    (LINUX_HOME, LINUX_RUNNERS + "\n\nclass Runner:\n    def run_fixed(self, argv):\n        return _through_pkexec(argv)\n"),
    (DIALOG_HOME, "from .linux import _through_pkexec\n"),
    ("kernel/admin_prompt/__init__.py", "from .platform import HERE\nstep = getattr(HERE, '_through_pkexec', None)\n"),
    ("setup/elevate.py", "from ..kernel.admin_prompt.platform import linux\nlinux._through_pkexec('/usr/bin/pkexec', '/bin/sh', [])\n"),
])
def test_a_stand_in_caller_of_the_dialog_step_fails_the_guard(relative, source):
    assert dialog_violations(relative, source)


def test_elevate_calling_it_with_a_constant_root_script_passes():
    assert violations("setup/elevate.py", GOOD_ELEVATE) == []
    assert violations("setup/elevate/__init__.py", GOOD_ELEVATE) == []


@pytest.mark.parametrize("source", [
    "from ..kernel import admin_prompt\nadmin_prompt.run_fixed(['/bin/sh', '-c', 'true'], 'p')\n",
    "from ..kernel.admin_prompt import run_fixed\n",
    "from ..kernel import admin_prompt\nrunner = getattr(admin_prompt, 'run_fixed')\n",
    "from ..kernel import admin_prompt\nrunner = admin_prompt.run_fixed\n",
])
def test_a_stand_in_caller_anywhere_else_fails_the_guard(source):
    assert violations("dashboard/setup_page.py", source)
    assert violations("setup/install_manifest.py", source)


@pytest.mark.parametrize("change", [
    ('ROOT_SCRIPT = "set -e', 'import os\nROOT_SCRIPT = os.environ.get("X") or "set -e'),
    ("ROOT_SCRIPT, ", 'f"{helper}", '),
    ("ROOT_SCRIPT, ", "open(helper, encoding='utf-8').read(), "),
    ("ROOT_SCRIPT, ", "prompt, "),
    ("def elevate(helper: str, prompt: str):\n", "def elevate(helper: str, prompt: str):\n    ROOT_SCRIPT = helper\n"),
    ("def elevate(helper: str, prompt: str):\n", "def elevate(helper: str, prompt: str):\n    global ROOT_SCRIPT\n"),
    ('["/bin/sh", "-c", ROOT_SCRIPT, "blackbox-setup", helper]', "argv"),
    ('["/bin/sh", "-c", ROOT_SCRIPT,', '[*PREFIX, ROOT_SCRIPT,'),
    ('"/bin/sh", "-c"', '"/bin/bash", "-c"'),
    ('"/bin/sh", "-c"', '"/bin/sh", "-ec"'),
    ("return admin_prompt.run_fixed(", "runner = admin_prompt.run_fixed\n    return runner("),
])
def test_elevate_building_its_root_script_from_anything_but_a_constant_fails_the_guard(change):
    old, new = change
    assert old in GOOD_ELEVATE
    assert violations("setup/elevate.py", GOOD_ELEVATE.replace(old, new, 1))
