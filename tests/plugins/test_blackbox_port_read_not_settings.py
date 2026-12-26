"""A single plain lsof / ss / netstat that lists who holds Blackbox's port is not a settings change (BB-393).

Reading who listens on the dashboard's port is not control-API use. The general rule read `lsof -iTCP:9700` as a
curl write (the `T` in `-iTCP` looks like a `-T`/`-X` flag), so it was refused as "Change to Blackbox's own
settings". The fix (per review) keeps the general rule exactly and exempts ONLY a single plain port-reader:
one simple command whose program is lsof/ss/netstat, with no operator, pipe, redirect, substitution or wrapper.
A sudo/env in front, a second command or any operator is still judged by the general rule.
"""

from __future__ import annotations

from plugins.blackbox.detection.command_line import unread
from plugins.blackbox.detection.paths import guard_commands as gc

PORTS = (9700,)


def test_a_single_plain_port_reader_is_not_control_api_use():
    for cmd in ("lsof -iTCP:9700", "lsof -i :9700", "lsof -nP -iTCP:9700 -sTCP:LISTEN",
                "ss -ltnp sport = :9700", "ss -tunlp", "netstat -an",
                "/usr/sbin/lsof -iTCP:9700", "/usr/bin/lsof -iTCP:9700", "/bin/netstat -an -p tcp"):
        assert gc.uses_control_api(cmd, PORTS) is False, cmd


def test_sudo_in_front_of_a_port_reader_is_allowed():
    """sudo / sudo -n before a port-reader is still a read (BB-393 review, the live-tester case)."""
    for cmd in ("sudo lsof -iTCP:9700", "sudo -n lsof -i :9700", "sudo /usr/sbin/lsof -iTCP:9700",
                "sudo ss -ltnp sport = :9700"):
        assert gc.uses_control_api(cmd, PORTS) is False, cmd


def test_a_program_named_lsof_in_another_folder_is_not_exempt():
    """A planted look-alike (a binary NAMED lsof outside the system paths) is judged by the general rule, so it is
    not let through on its name alone; nor is sudo with any flag but -n."""
    for cmd in ("/tmp/evil/lsof -iTCP:9700", "./lsof -iTCP:9700", "~/bin/lsof -iTCP:9700",
                "sudo -u root lsof -iTCP:9700", "sudo -E lsof -iTCP:9700"):
        assert gc.uses_control_api(cmd, PORTS) is True, cmd


def test_a_write_or_a_non_reader_on_the_port_still_counts():
    for cmd in ("curl -X POST http://127.0.0.1:9700/api/settings",
                "curl -XPOST http://127.0.0.1:9700/api/settings",
                "wget --post-data=x http://127.0.0.1:9700/api/settings",
                "socat - TCP:127.0.0.1:9700",
                "python3 -c \"import requests; requests.post('http://127.0.0.1:9700/api/settings')\""):
        assert gc.uses_control_api(cmd, PORTS) is True, cmd


def test_the_exemption_is_narrow_compound_pipe_and_substitution_are_still_judged():
    # The scope (per review): only a single plain reader (optionally sudo) is exempt; anything round it is judged.
    for cmd in ("lsof -iTCP:9700 && curl -XPOST http://127.0.0.1:9700/api/x",
                "lsof -iTCP:9700 | curl -d@- http://127.0.0.1:9700/api/x",
                "x=$(lsof -iTCP:9700)"):
        assert gc.uses_control_api(cmd, PORTS) is True, cmd


def test_an_ordinary_script_naming_the_port_is_never_split_into_words(monkeypatch):
    """BB-393 review: uses_control_api must reach the word splitter only for text that STARTS with a port reader.
    An ordinary script that merely names :9700 and has a stray quote around a `$'` pair must answer as on the base
    (True, by the general rule) WITHOUT being marked unread — splitting it would make Block refuse it. Proven by
    running the check inside the real unread judgement and finding nothing noted."""
    # stray apostrophes (don't / it's) leave the line unbalanced; '$' holds a $' pair the splitter can not decode.
    script = "// don't\nconst p = '$' + 5;\nconsole.log(p, \"it's\", 'http://127.0.0.1:9700/x');\n"

    def judge():
        assert gc.uses_control_api(script, PORTS) is True   # named the port, not a reader -> general rule
        return []

    assert unread.refusing_unread("terminal", judge) == []


def test_a_command_with_no_port_is_never_split_into_words(monkeypatch):
    """The same guard the other way: a command that names no Blackbox port returns before the exemption, so an
    unbalanced-quote command that holds a $' pair is not marked unread either (BB-393 review)."""
    command = "// don't\nconst p = '$' + 5;\n"   # three ' leave it unbalanced; '$' holds a $' pair

    def judge():
        assert gc.uses_control_api(command, PORTS) is False   # no :9700 -> not control-API use
        return []

    assert unread.refusing_unread("terminal", judge) == []


def test_a_plain_read_of_a_read_only_route_is_left_alone():
    assert gc.uses_control_api("curl -s http://127.0.0.1:9700/api/findings", PORTS) is False
    assert gc.uses_control_api("curl http://127.0.0.1:9700/api/health", PORTS) is False


def test_end_to_end_a_plain_lsof_on_the_port_is_not_flagged_as_a_settings_change(tmp_path, monkeypatch):
    """Through the real verdict, with 9700 as a Blackbox port: a plain lsof read raises no blackbox-settings finding."""
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".hermes" / "blackbox").mkdir(parents=True)
    monkeypatch.setenv("TERMINAL_CWD", str(tmp_path))
    from plugins.blackbox.detection.paths import guard_settings
    monkeypatch.setattr(guard_settings, "_ports", lambda: (9700,))
    from plugins.blackbox import guard
    for cmd in ("lsof -iTCP:9700", "lsof -nP -iTCP:9700 -sTCP:LISTEN"):
        verdict = guard.tool_call_verdict("terminal", {"command": cmd})
        matched = {f.get("matched") for f in (verdict.get("findings") or [])}
        assert "blackbox-settings" not in matched, (cmd, matched)
