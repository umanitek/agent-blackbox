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
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

import pytest

from plugins.blackbox.agent_hooks.protect.event_fields import own_prompt
from plugins.blackbox.detection import hidden_commands, shell_shapes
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

#: The most CPU seconds a child may use for each item it measures (a pattern, a caller, a judged command); a pattern
#: that explodes ends it, and is named. WHY CPU seconds, and for each item: the patterns child needs about 60 in all
#: alone, and on a loaded bench first 200 wall seconds, then 200 CPU seconds, passed before it was done with no
#: pattern near either (BB-141); a pattern that explodes uses CPU however loaded the machine is.
CHILD_SECONDS = 200
#: The child's first statement: the kernel ends it (SIGXCPU) past *seconds* of CPU, until its first item
#: (:func:`_next_item`) gives that item its own. WHY in the child, not a preexec_fn: code run between fork and exec in a
#: threaded test process can deadlock (PLW1509). The hard limit is left as it is, so each item can raise the soft one.
_CPU_LIMIT = ("import resource as _r; _hard = _r.getrlimit(_r.RLIMIT_CPU)[1]; "
              "_r.setrlimit(_r.RLIMIT_CPU, ({seconds} if _hard == _r.RLIM_INFINITY else min({seconds}, _hard), _hard))\n")
#: A child also ends after this many times :data:`CHILD_SECONDS` of wall time: only one that stopped using CPU (stuck)
#: gets there.
CHILD_WALL_TIMES = 5
#: Cost at four times the text over the cost at once the text: 4 follows it, 16 is its square.
STEEPEST = 8.0
#: How many more times a pattern that reads steeper than :data:`STEEPEST` is measured; its gentlest reading counts.
#: WHY: on a loaded machine one reading of a linear pattern came out at 8 to 10 times (4.1 to 4.8 alone), while a
#: cost that grows as the square reads about 16 times every time, so a reading that does not repeat is the load.
REMEASURE = 2
#: Patterns measured through their caller (:data:`CALLERS`) or owned by another change: file -> why.
NOT_ALONE = {
    "detection/command_line/parameters.py": "put_in cuts the text at its last closing brace and bracket",
    "shields/trader/events.py": "_named reads up to the last closing bracket",
}
#: Functions that build a pattern from their own values: measured by :data:`CALLERS`, or never run on an agent's text.
BUILT_IN_FUNCTIONS = {
    "agent_hooks/observe/skipped.py:config_home", "agent_hooks/protect/config_edit.py:_hook_problem",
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
    """What :func:`_measure` prints for *task*, in processes of their own that are ended when an item takes too long.
    An item that ends a child is measured again in a new child that starts from it; one that ends two children in a
    row fails, named. WHY again (BB-141): a VM guest charges the time the host takes its CPU away to the task that was
    running, so a stalled bench once charged 200 CPU s to a pattern that costs nothing; a pattern that explodes ends
    every child it runs in. Each new child starts past every item already measured, so this ends."""
    root = Path(__file__).resolve().parents[2]
    lines: list[dict[str, Any]] = []
    start, ended_on = "", None
    while True:
        got, ended = _run_child(f"import sys; sys.path.insert(0, {str(root)!r}); from tests.plugins import "
                                f"test_blackbox_linear_patterns as t; t._measure({task!r}, start={start!r})")
        lines += got
        if not ended:
            return lines
        reading = next((line["where"] for line in reversed(got) if "reading" in line), start)
        if reading == ended_on:
            pytest.fail(f"{ended}, twice in a row, while reading {reading!r}")
        start = ended_on = reading


def _run_child(code: str) -> tuple[list[dict[str, Any]], str]:
    """``(the JSON lines *code* prints, why it was ended)``, run by this interpreter in a process of its own that is
    ended when an item takes too long (:data:`CHILD_SECONDS`); why is "" when it finished."""
    root = Path(__file__).resolve().parents[2]
    seconds = CHILD_SECONDS
    limited = (_CPU_LIMIT.format(seconds=seconds) if sys.platform != "win32" else "") + code
    child = subprocess.Popen([sys.executable, "-c", limited], stdout=subprocess.PIPE, text=True, cwd=root)
    ended = ""
    try:
        printed, _ = child.communicate(timeout=seconds * CHILD_WALL_TIMES)
    except subprocess.TimeoutExpired:
        child.kill()
        printed, _ = child.communicate()
        ended = f"not finished in {seconds * CHILD_WALL_TIMES} wall s (it stopped using CPU)"
    else:
        if child.returncode == -signal.SIGXCPU:
            ended = f"used more than {seconds} CPU s"
        elif child.returncode < 0:
            ended = f"ended by {signal.Signals(-child.returncode).name}"
        else:
            assert child.returncode == 0, printed[-2000:]
    return [json.loads(line) for line in printed.splitlines()], ended


def _stand_in_children(monkeypatch, ends: dict[str, str]) -> list[str]:
    """Children that measure items "a", "b" and "c" in turn, each ended on the item *ends* names for the item it started
    from ("" = from the first); the items each child started from, in order."""
    started: list[str] = []

    def run(code: str) -> tuple[list[dict[str, Any]], str]:
        start = next(item for item in ("c", "b", "a", "") if f"start={item!r}" in code)
        started.append(start)
        lines: list[dict[str, Any]] = []
        for item in ("a", "b", "c")[("", "a", "b", "c").index(start) - (1 if start else 0):]:
            lines.append({"where": item, "reading": item})
            if ends.get(start) == item:
                return lines, f"used more than {CHILD_SECONDS} CPU s"
            lines.append({"where": item, "factor": 4.0, "seconds": 0.01, "text": item})
        return lines, ""
    monkeypatch.setattr(sys.modules[__name__], "_run_child", run)
    return started


def test_an_item_that_ends_one_child_is_measured_again_in_the_next(monkeypatch):
    """A loaded bench stalled the VM long enough that one pattern that costs nothing alone was charged 200 CPU s: the
    measuring goes on from that pattern in a new child, and only a pattern that ends two children in a row fails (a
    pattern that explodes does so every time; a stall does not repeat)."""
    started = _stand_in_children(monkeypatch, {"": "b"})
    measured = [line["where"] for line in _child("patterns") if "factor" in line]
    assert measured == ["a", "b", "c"] and started == ["", "b"]


def test_an_item_that_ends_two_children_in_a_row_fails_named(monkeypatch):
    _stand_in_children(monkeypatch, {"": "b", "b": "b"})
    with pytest.raises(pytest.fail.Exception, match="'b'"):
        _child("patterns")


def test_a_child_on_a_slow_machine_is_not_ended_while_it_uses_little_cpu(monkeypatch):
    """The child's limit counts the CPU it uses, not the wall clock: the release lane on a loaded bench (1533 s against
    the usual 650-1180 s) ended a child that needs about 60 CPU seconds when 200 wall seconds had passed. The wait
    below stands for that load: wall time passing while the child uses no CPU."""
    monkeypatch.setattr(sys.modules[__name__], "CHILD_SECONDS", 1)
    monkeypatch.setattr(sys.modules[__name__], "CHILD_WALL_TIMES", 60)
    assert _run_child("import json, threading; threading.Event().wait(2); print(json.dumps({'where': 'done'}))") == (
        [{"where": "done"}], "")


def test_each_item_a_child_measures_has_the_whole_limit_for_itself(monkeypatch):
    """The limit is for each pattern measured, not for their sum: on a loaded bench the patterns child used more than
    200 CPU s in all (452 s on the wall clock, 92 s alone) with no pattern near it, while what the limit is there to
    end is one pattern that explodes. Here three items each use 2 CPU s under a 3 s limit (the child's imports
    use some of the first)."""
    monkeypatch.setattr(sys.modules[__name__], "CHILD_SECONDS", 3)
    monkeypatch.setattr(sys.modules[__name__], "CHILD_WALL_TIMES", 60)   # a loaded machine's imports are slow
    root = Path(__file__).resolve().parents[2]
    answered = _run_child(f"import sys, json, time; sys.path.insert(0, {str(root)!r})\n"
                       "from tests.plugins import test_blackbox_linear_patterns as t\n"
                       "for item in range(3):\n"
                       "    t._next_item(3)\n"
                       "    started = time.process_time()\n"
                       "    while time.process_time() - started < 2: pass\n"
                       "print(json.dumps({'where': 'all three'}))")
    assert answered == ([{"where": "all three"}], "")


def test_a_child_that_spins_past_its_cpu_limit_is_ended_and_named(monkeypatch):
    monkeypatch.setattr(sys.modules[__name__], "CHILD_SECONDS", 1)
    monkeypatch.setattr(sys.modules[__name__], "CHILD_WALL_TIMES", 60)   # the CPU limit, not the wall, must end it
    assert _run_child("import json; print(json.dumps({'where': 'spinning'}), flush=True)\nwhile True: pass") == (
        [{"where": "spinning"}], "used more than 1 CPU s")


#: Commands judged whole (``guard.tool_call_verdict``), each a run of one piece: a substitution, a line, heredocs,
#: wrappers, wrapper words among the arguments, and those around a read of a protected file.
JUDGED = {"substitutions": "$(", "lines": "\n", "heredocs written": "cat > f <<A\n", "heredocs closed": "cat <<A\nx\nA\n",
          "code heredocs": "python3 - <<A\nx\nA\n", "message heredocs": "git commit -F - <<A\nx\nA\n", "wrappers": "sudo ",
          "wrapper words": "cat nohup ", "wrappers around a read": "sudo cat ~/.ssh/id_rsa nohup "}
#: The text a whole judgement is measured at, then four times as long; CPU seconds below the floor count as the floor.
JUDGED_CHARS, JUDGED_FLOOR = 4000, 0.05


def _next_item(seconds: int) -> None:
    """In the child, before each item it measures: the kernel ends it once this item has used *seconds* of CPU."""
    import resource

    used = resource.getrusage(resource.RUSAGE_SELF)
    soft = int(used.ru_utime + used.ru_stime) + 1 + seconds
    hard = resource.getrlimit(resource.RLIMIT_CPU)[1]
    resource.setrlimit(resource.RLIMIT_CPU, (soft if hard == resource.RLIM_INFINITY else min(soft, hard), hard))


def _from(items: list[Any], start: str, where: Callable[[Any], str]) -> list[Any]:
    """*items* from the one whose name (*where*) is *start* on; all of them when *start* is ""."""
    names = [where(item) for item in items]
    return items[names.index(start):] if start else items


def _judged(start: str = "") -> None:
    """In the child: for each of :data:`JUDGED` from *start* on, one line before it and one with its growth."""
    from plugins.blackbox import guard

    guard.tool_call_verdict("terminal", {"command": "ls"})
    for name, piece in _from(list(JUDGED.items()), start, lambda item: item[0]):
        print(json.dumps({"where": name, "reading": piece}), flush=True)
        _next_item(CHILD_SECONDS)
        costs = []
        for size in (JUDGED_CHARS, JUDGED_CHARS * 4):
            started = time.process_time()
            guard.tool_call_verdict("terminal", {"command": (piece * (size // len(piece) + 1))[:size]})
            costs.append(max(time.process_time() - started, JUDGED_FLOOR))
        print(json.dumps({"where": name, "factor": costs[1] / costs[0], "seconds": costs[1], "text": repr(piece)}), flush=True)


def _measure(task: str, start: str = "") -> None:
    """In the child: one line before each pattern (or caller), from *start* on, and one with its steepest growth."""
    if task == "judgement":
        _judged(start)
        return
    if task == "patterns":
        named = [(each.where, each.engine, each.apply) for each in patterns.collect()[0] if each.where.split(":")[0] not in NOT_ALONE]
    else:
        named = [(name, _Caller(run, units), "search") for name, (run, units) in CALLERS.items()]
    for where, engine, apply in _from(named, start, lambda item: item[0]):
        print(json.dumps({"where": where, "reading": engine.pattern[:120]}), flush=True)
        _next_item(CHILD_SECONDS)
        worst = _gentlest(engine, apply)
        print(json.dumps({"where": where, "factor": worst.factor, "seconds": worst.seconds, "text": worst.text[:200]}), flush=True)


def _gentlest(engine: Any, apply: str) -> growth.Growth:
    """*engine*'s steepest growth, measured again (:data:`REMEASURE`) while it reads steeper than :data:`STEEPEST`."""
    def measure() -> growth.Growth:
        return engine.steepest() if isinstance(engine, _Caller) else growth.steepest(engine, apply)
    worst = measure()
    for _ in range(REMEASURE):
        if worst.factor <= STEEPEST:
            break
        worst = min(worst, measure(), key=lambda reading: reading.factor)
    return worst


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
    "argv lists": (hidden_commands._argv_commands, ("spawn('\\ ',[/", "run([/", "spawn('a',[", "execv(p, [", "]", "spawn('a', ['b']")),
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


#: The longest program list :func:`hidden_commands._argv_commands` reads is 2000 characters, so a list that never
#: closes costs its square only below that: measure both sizes under it.
ARGV_SIZES = (480, 1920)


def _cpu_seconds(run: Callable[[str], Any], text: str) -> float:
    """The best of three CPU times of 40 runs: CPU time, not the wall clock, so a loaded machine does not count."""
    best = float("inf")
    for _ in range(3):
        started = time.process_time()
        for _ in range(40):
            run(text)
        best = min(best, time.process_time() - started)
    return best


@pytest.mark.parametrize("unit", ["run([/", "spawn('\\ ',[/"])
def test_a_program_list_that_never_closes_is_read_once(unit):
    """``spawn('x',[`` again and again read every following character for each start (14 times the cost for 4 times
    the text): the list's end is looked up, never searched for again from each start."""
    small, large = (_cpu_seconds(hidden_commands._argv_commands, unit * (size // len(unit))) for size in ARGV_SIZES)
    assert large / small < STEEPEST, f"{large / small:.1f} times for 4 times {unit!r}"


def test_every_function_that_builds_a_pattern_is_named_here():
    assert set(patterns.collect()[1]) == BUILT_IN_FUNCTIONS
