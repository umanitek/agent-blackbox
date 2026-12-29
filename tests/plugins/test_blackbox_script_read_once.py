"""A script that runs other local files is checked in time: one judgement works each thing out about once (BB-259).

Every check reads the command and each script it runs again, once per place set. A 5.7 KB script that starts six
others cost 60,000 path comparisons, most of them the same few hundred words, took longer than the hook may wait on a
small machine, and was refused in Audit mode too. Counted here, never timed: a clock on a busy machine proves nothing.

* a text is split into words, and a word compared with a place set, about once in one judgement;
* a repeated answer is kept per place set, and only for that one judgement;
* what such a script does to a protected place is still refused, wherever in it the line stands.
"""

from __future__ import annotations

from collections import Counter

import pytest

from plugins.blackbox import guard
from plugins.blackbox.detection.command_line import lexer, unread
from plugins.blackbox.detection.paths import guard_places

#: What the main script does around its runs: ordinary work, the kind every build script has.
ORDINARY = [f"mkdir -p out/{step} && cp data/{step}.json out/{step}/ && python3 step{step % 4}.py --n {step} out/*/x*.json > out/{step}.log"
            for step in range(12)]

#: How often, on average, one question may be asked in one judgement.
MOST_REPEATS = 2


@pytest.fixture
def project(tmp_path, monkeypatch):
    """A folder with a script that starts four others; ``project(line)`` adds *line* to it and returns the verdict."""
    home, folder = tmp_path / "home", tmp_path / "home" / "work"
    folder.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(home / "bb"))
    for step in range(4):
        (folder / f"step{step}.py").write_text(
            "import subprocess, sys\nsubprocess.run(['cp', 'a/b.txt', './c/d.txt'])\n"
            f"subprocess.run('cat out/{step}/*.json | sort > out/all.txt', shell=True)\n", encoding="utf-8")

    def verdict(line: str = "") -> dict:
        (folder / "run.sh").write_text("\n".join(["#!/usr/bin/env bash", *ORDINARY, line, *ORDINARY[:2]]) + "\n", encoding="utf-8")
        return guard.tool_call_verdict(tool_name="terminal", args={"command": "bash run.sh"}, cwd=str(folder), agent="claude-code")
    return verdict


def test_texts_and_words_are_worked_out_about_once(project, monkeypatch):
    split, compared = Counter(), Counter()
    reached = guard_places.reaches
    monkeypatch.setattr(lexer, "_Lexer", _counting(lexer._Lexer, split))
    monkeypatch.setattr(guard_places, "reaches", lambda word: compared.update([(guard_places.scope(), word)]) or reached(word))
    assert project()["decision"] == ""
    asked, distinct = (compared.total(), split.total()), (len(compared), len(split))
    assert all(distinct)
    # The slack: a program word is also asked about by itself, once per command.
    assert all(total <= MOST_REPEATS * each for total, each in zip(asked, distinct)), f"asked {asked}, distinct {distinct}"


def _counting(real: type, seen: Counter):
    def made(command: str):
        seen[command] += 1
        return real(command)
    return made


def test_an_answer_is_kept_for_its_place_set_and_for_one_judgement_only():
    worked_out: list[tuple[str, str]] = []

    @guard_places.once_a_judgement
    def answer(word: str) -> str:
        worked_out.append((guard_places.scope(), word))
        if word == "broken":
            raise ValueError(word)
        return guard_places.scope()

    def judge() -> list:
        for place_set in (guard_places.OWN, guard_places.SHELL, guard_places.OWN):
            with guard_places.judging(place_set):
                assert answer("~/.zshrc") == place_set
        for _ in range(2):   # an error is met by every check, never remembered as an answer
            with pytest.raises(ValueError):
                answer("broken")
        return []

    unread.refusing_unread("terminal", judge)
    once = [(guard_places.OWN, "~/.zshrc"), (guard_places.SHELL, "~/.zshrc"), (guard_places.OWN, "broken"), (guard_places.OWN, "broken")]
    assert worked_out == once
    unread.refusing_unread("terminal", judge)
    assert worked_out == once * 2


@pytest.mark.parametrize("line", ["rm -rf ~/.hermes/plugins/blackbox", "cd ~ && rm -rf .hermes/plugins/blackbox",
                                  "rm ~/.herme?/config.yaml", "echo key >> ~/.ssh/authorized_keys"])
def test_a_line_that_changes_a_protected_place_is_refused_deep_in_the_script(project, line):
    verdict = project(line)
    assert verdict["decision"] == "block", verdict
