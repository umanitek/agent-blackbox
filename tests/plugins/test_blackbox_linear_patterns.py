"""What Blackbox's patterns cost follows the length of the text they read, and never grows faster.

The judgement of an action reads text of any length inside the time its hook has. An expression that starts over
for every character takes four times as long for twice the text, and a regular expression can not be interrupted.
Every pattern of the judging packages is found by :mod:`_blackbox_patterns` and measured by
:mod:`_blackbox_pattern_growth` in a child process with a hard limit; a pattern added later is measured the same
way, and one built inside a function must be named here with a call that runs it. The expressions that were replaced
are kept in :mod:`_blackbox_linear_references` and must answer as before.
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

import pytest

from plugins.blackbox.agent_hooks.protect.event_fields import own_prompt
from plugins.blackbox.detection import shell_shapes
from plugins.blackbox.detection.command_line import heredocs, parameters, quoted
from plugins.blackbox.detection.paths import guard_commands, guard_patch, shell_words
from plugins.blackbox.detection.script_files import shell_writes
from plugins.blackbox.detection.transactions import script_forms
from plugins.blackbox.kernel import linear_search, own_processes
from plugins.blackbox.kernel.linear_search import foreign
from plugins.blackbox.shields.trader import events
from tests.plugins import _blackbox_pattern_growth as growth
from tests.plugins import _blackbox_patterns as patterns
from tests.plugins._blackbox_linear_references import GROUPS, Same

#: The longest one child may take for all it measures; a pattern that explodes ends it, and is named.
CHILD_SECONDS = 200
#: Cost at four times the text over the cost at once the text: 4 follows it, 16 is its square.
STEEPEST = 8.0
#: Patterns measured through their caller (:data:`CALLERS`) or owned by another change: file -> why.
NOT_ALONE = {
    "detection/command_line/parameters.py": "put_in cuts the text at its last closing brace and bracket",
    "shields/trader/events.py": "_named reads up to the last closing bracket",
}
#: Functions that build a pattern from their own values: measured by :data:`CALLERS`, or never run on an agent's text.
BUILT_IN_FUNCTIONS = {
    "agent_hooks/observe/__init__.py:_profile", "agent_hooks/protect/config_edit.py:_hook_problem",
    "agent_hooks/protect/event_fields/own_prompt.py:_patterns", "agent_hooks/protect/sandbox_errors.py:_installer",
    "detection/command_line/dependency_installs.py:_package", "detection/hook_switches/__init__.py:_switch_spelling",
    "detection/paths/guard_commands.py:_names_port", "detection/paths/guard_commands.py:uses_control_api",
    "detection/paths/guard_patch.py:", "detection/paths/protected/matching.py:_together", "detection/paths/guard_places.py:_read_places", "detection/paths/guard_places.py:code_names",
    "detection/paths/shell_words.py:_names_without_reading", "detection/paths/shell_words.py:names_only_to_write",
    "detection/shell_shapes.py:_loop_bodies", "detection/transactions/script_forms.py:_assigned",
    "kernel/crypto_secrets/exchange_keys.py:_header_pattern", "kernel/dkg_client.py:_job_id_from_error",
    "kernel/linear_search/__init__.py:__init__", "kernel/linear_search/foreign.py:matches", "kernel/linear_search/runs.py:__init__",
    "kernel/persistence_places/schedules.py:_unit_change", "kernel/redaction.py:", "ruleset/safe_regex.py:compile_bounded",
    "shields/trader/detectors/browser_extension.py:_store_pattern", "shields/trader/kinds.py:",
}


def _listed(answer: Any) -> Any:
    """*answer* with every sequence a list, so a tuple and a list of the same values are equal."""
    return [_listed(item) for item in answer] if isinstance(answer, (list, tuple)) else answer


@pytest.mark.parametrize("group", GROUPS, ids=lambda group: group.name)
def test_a_replaced_pattern_finds_what_it_found(group: Same):
    chance, pieces, found = random.Random(group.name), group.pieces.split("¦"), 0
    for _ in range(4000):
        text = "".join(chance.choice(pieces) for _ in range(chance.randint(1, 14)))
        before = group.before(text)
        found += bool(before)
        assert _listed(group.now(text)) == _listed(before), repr(text)
    assert found   # the texts reach what the pattern looks for


def _child(task: str) -> list[dict[str, Any]]:
    """What :func:`_measure` prints for *task*, run in a process of its own that is ended when it takes too long."""
    root = Path(__file__).resolve().parents[2]
    code = f"import sys; sys.path.insert(0, {str(root)!r}); from tests.plugins import test_blackbox_linear_patterns as t; t._measure({task!r})"
    child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True, cwd=root)
    try:
        printed, _ = child.communicate(timeout=CHILD_SECONDS)
    except subprocess.TimeoutExpired:
        child.kill()
        printed, _ = child.communicate()
        pytest.fail(f"not finished in {CHILD_SECONDS} s; it was reading {printed.splitlines()[-1:]}")
    assert child.returncode == 0
    return [json.loads(line) for line in printed.splitlines()]


#: Commands judged whole (``guard.tool_call_verdict``), each a run of one piece: a substitution, a line, heredocs,
#: wrappers, wrapper words among the arguments, and those around a read of a protected file.
JUDGED = {"substitutions": "$(", "lines": "\n", "heredocs written": "cat > f <<A\n", "heredocs closed": "cat <<A\nx\nA\n",
          "code heredocs": "python3 - <<A\nx\nA\n", "message heredocs": "git commit -F - <<A\nx\nA\n", "wrappers": "sudo ",
          "wrapper words": "cat nohup ", "wrappers around a read": "sudo cat ~/.ssh/id_rsa nohup "}
#: The text a whole judgement is measured at, then four times as long; CPU seconds below the floor count as the floor.
JUDGED_CHARS, JUDGED_FLOOR = 4000, 0.05


def _judged() -> None:
    """In the child: for each of :data:`JUDGED`, one line before it and one with its growth."""
    from plugins.blackbox import guard

    guard.tool_call_verdict("terminal", {"command": "ls"})
    for name, piece in JUDGED.items():
        print(json.dumps({"where": name, "reading": piece}), flush=True)
        costs = []
        for size in (JUDGED_CHARS, JUDGED_CHARS * 4):
            started = time.process_time()
            guard.tool_call_verdict("terminal", {"command": (piece * (size // len(piece) + 1))[:size]})
            costs.append(max(time.process_time() - started, JUDGED_FLOOR))
        print(json.dumps({"where": name, "factor": costs[1] / costs[0], "seconds": costs[1], "text": repr(piece)}), flush=True)


def _measure(task: str) -> None:
    """In the child: one line before each pattern (or caller) and one with its steepest growth."""
    if task == "judgement":
        _judged()
        return
    if task == "patterns":
        named = [(each.where, each.engine, each.apply) for each in patterns.collect()[0] if each.where.split(":")[0] not in NOT_ALONE]
    else:
        named = [(name, _Caller(run, units), "search") for name, (run, units) in CALLERS.items()]
    for where, engine, apply in named:
        print(json.dumps({"where": where, "reading": engine.pattern[:120]}), flush=True)
        worst = engine.steepest() if isinstance(engine, _Caller) else growth.steepest(engine, apply)
        print(json.dumps({"where": where, "factor": worst.factor, "seconds": worst.seconds, "text": worst.text[:200]}), flush=True)


class _Caller:
    """A function measured on long runs of each of its *units*."""

    def __init__(self, run: Callable[[str], Any], units: tuple[str, ...]) -> None:
        self.run, self.units, self.pattern = run, units, " ".join(units)

    def search(self, text: str) -> None:
        self.run(text)

    def steepest(self) -> growth.Growth:
        texts = {repr(unit): (lambda size, unit=unit: unit * (size // len(unit) + 1) + "\x01") for unit in self.units}
        return growth.worst(growth.measured(self, "search", texts))


def _with_variables(text: str) -> None:
    shell_words.with_variables(text.split(" "))


_OWN = (own_processes.OwnProcess(pid=4242, group=4242, name="python3", command="python3 /opt/hermes blackbox dashboard"),)
#: Each function that cuts its text, or builds its pattern, and the pieces its text is hardest to read in.
CALLERS: dict[str, tuple[Callable[[str], Any], tuple[str, ...]]] = {
    "variables": (_with_variables, ("${a", "${a[", "${a[}", "${a ", "$a ", "${a[1]", "a=b ", "${")),
    "names in a title": (lambda text: events._named(text, ""), ("(", "()", "(a", ")")),
    "own address": (lambda text: guard_commands.names_control_address(text, (9700,)), ("127.", "0x7f", "0.", "//", "0x7f127.", ":9700")),
    "own port": (lambda text: guard_commands.uses_control_api(text, (9700,)), (":", "9700", ":970", "curl ")),
    "kill by lookup": (lambda text: guard_commands.signals_own(text, _OWN), ("kill $(", "kill ", "/a", "\\/", "`", "pgrep ", "| xargs ")),
    "written, not read": (lambda text: shell_words.names_only_to_write(text, ".env"), ("1", "> ", ">", ".env ", "&", "a=b ")),
    "agent's own additions": (lambda text: own_prompt.persons_words("cline", text), (" ", "\n", "[SYSTEM] ", "<user_input>", "</user_input> ")),
    "loops": (shell_shapes._loop_bodies, ("for a in b ", "for a in\n", "for a in b; do > $a;", "done ", "select ", "done;for a in ")),
    "assigned value": (lambda text: script_forms._assigned("x", text, len(text)), ("x:", "x: ", "x ", "x=", "x:\n", "x\n", "x:=")),
    "joined strings": (lambda text: quoted.first_join(text, 1024), ("'", "\\'", "'+", "'\\", "''+", "' ")),
    "strings": (lambda text: list(quoted.literals(text, 4096)), ("'", "\\'", "'\\", "'\\\\", "\"'`")),
    "messages": (lambda text: list(heredocs.messages(text)), ("git commit -F - <<A\n", "git commit -F - ", "<<A ", "; git tag -F - <<A")),
    "written files": (lambda text: list(heredocs.written_files(text)), ("cat <<A\n", "cat ", "cat <<A > b ", "; cat <<A", "<<")),
    "code fed": (lambda text: list(heredocs.interpreted(text)), ("python3 <<A\n", "python3 ", "node <<A ", "A\n", "<<AAAA\n")),
    "patches": (guard_patch.split, ("apply_patch <<A\n", "apply_patch ", "apply_patch *** Begin Patch\n", "\n*** End Patch", "*** Begin Patch\n")),
}


def test_one_word_of_a_command_is_found_behind_another():
    mark = linear_search.Chain(r"\ba\b", r"[^;]", r"\bb\b", r"\S", "c")
    assert mark.search("a x b-c") and mark.search("a; a b.c")
    assert not mark.search("a; b-c") and not mark.search("b-c a") and not mark.search("a b c")
    assert linear_search.AnyOf("z", mark).search("xz") and not linear_search.AnyOf(mark).search("xz")


@pytest.mark.parametrize("pattern", [r"(a+)+$", r"(.*)*x", r"(a?){30}a{30}", r"(a|a)*b", ".*.*.*.*.*.*x"])
def test_a_pattern_the_agent_wrote_that_costs_too_much_counts_as_a_match(pattern):
    assert foreign.Reader().matches(pattern, "a" * 150) is None
    assert guard_commands.signals_own(f"pkill -f '{pattern}'", _OWN)


def test_an_ordinary_pattern_the_agent_wrote_is_run():
    reader = foreign.Reader()
    assert reader.matches("hermes.*dash.*d", _OWN[0].command) is True
    assert reader.matches("node .*vite", _OWN[0].command) is False
    assert not guard_commands.signals_own("pkill -f 'node .*(vite|webpack)'", _OWN)


def test_values_that_double_at_every_step_are_not_worked_out():
    doubling = "a=" + "x" * 64 + "; " + "; ".join(f"{name}=${before}${before}" for before, name in zip("abcdefghijklmnopqrstuvwxy", "bcdefghijklmnopqrstuvwxyz"))
    with pytest.raises(parameters.TooMuchToExpand):
        shell_words.with_variables(shell_words.words(doubling + "; cat $z"))


def test_heredocs_opened_inside_each_other_are_not_read_without_end():
    with pytest.raises(ValueError):
        shell_writes._shell_writes("cat > f <<A\n" * 8000)
    assert shell_writes._shell_writes("cat > f <<A\nx\nA\n" * 3) == [("f", "x")] * 3


def test_every_function_that_cuts_its_text_costs_what_its_text_is_long():
    steep = [line for line in _child("callers") if line.get("factor", 0) > STEEPEST]
    assert not steep, "\n".join(f"{line['where']}: {line['factor']:.1f} times for 4 times {line['text']}" for line in steep)


def test_a_whole_judgement_costs_what_its_command_is_long():
    steep = [line for line in _child("judgement") if line.get("factor", 0) > STEEPEST]
    assert not steep, "\n".join(f"{line['where']}: {line['factor']:.1f} times for 4 times ({line['seconds']:.2f} s)" for line in steep)


def test_every_pattern_costs_what_its_text_is_long():
    measured = [line for line in _child("patterns") if "factor" in line]
    assert len(measured) > 400   # the collector still finds them
    steep = [line for line in measured if line["factor"] > STEEPEST]
    assert not steep, "\n".join(f"{line['where']}: {line['factor']:.1f} times for 4 times {line['text']}" for line in steep)


def test_every_function_that_builds_a_pattern_is_named_here():
    assert set(patterns.collect()[1]) == BUILT_IN_FUNCTIONS
