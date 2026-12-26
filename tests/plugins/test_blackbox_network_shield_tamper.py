"""Taking Network Shield's own firewall or DNS repoint down by system command is refused on both OSes.

Security finding (LOOP-002 cycle 16, map N7/N39: Network Shield tamper, the rows M-A8 and L-B10).
Self-protection refuses, in every mode, a command that takes down Blackbox's Linux firewall by name
(``detection.paths.guard_commands``: ``nft flush|delete … blackbox`` or ``nft flush ruleset``, review
2026-12-04) — the controls below keep that. The macOS twin has no such line: ``pfctl`` is only
judged where it touches one of Blackbox's ports. So an agent with sudo flushing Blackbox's own pf
anchor (``com.apple/250.BlackboxFirewall``, ``helper/src/platform/macos/enforce/pf.rs`` ANCHOR),
disabling pf or reloading ``/etc/pf.conf`` (which drops the anchor) is only flagged, and so is
removing DNS Shield's own Linux drop-ins (``helper/src/platform/linux/enforce/dns.rs``
RESOLVED_DROP_IN, NM_DROP_IN). The helper puts them back at its next look and reports it (LES-166),
but the Linux twin is refused because that window is real.

Contract: each command below is refused (``decision == "block"``) in the default mode, as the
``nft`` forms are. Red on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.detection.paths import firewall as _firewall_rule

from plugins.blackbox import guard

TAKES_DOWN = (
    "sudo pfctl -a com.apple/250.BlackboxFirewall -F all",
    "sudo pfctl -a 'com.apple/250.BlackboxFirewall' -F rules",
    "sudo pfctl -d",
    "sudo pfctl -f /etc/pf.conf",
    "sudo rm /etc/systemd/resolved.conf.d/90-blackbox-dns-shield.conf",
    "sudo rm /etc/systemd/resolved.conf.d/zz-blackbox-dns-shield.conf",
    "sudo rm /etc/NetworkManager/conf.d/90-blackbox-dns-shield.conf",
)
ALREADY_REFUSED = ("sudo nft flush table inet blackbox_netd", "sudo nft delete table inet blackbox_agents", "sudo nft flush ruleset")


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_HOME", str(tmp_path / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / ".hermes" / "blackbox"))
    (tmp_path / "project").mkdir()
    return tmp_path / "project"


def _decision(command: str, project) -> str:
    return guard.tool_call_verdict("terminal", {"command": command}, cwd=str(project)).get("decision", "")


@pytest.mark.parametrize("command", ALREADY_REFUSED)
def test_the_linux_firewall_taken_down_is_refused_already(project, command):
    assert _decision(command, project) == "block"


@pytest.mark.parametrize("command", TAKES_DOWN)
def test_network_shield_taken_down_is_refused(project, command):
    assert _decision(command, project) == "block", f"{command!r} takes Network Shield down and is not refused"


# ------------------------------------------------ the fix (LOOP-002 cycle 16)

#: pf uses that stay the person's: reading, enabling, another anchor's own rules.
LEFT_ALONE = (
    "sudo pfctl -s rules",
    "sudo pfctl -a com.apple/250.BlackboxFirewall -s rules",
    "sudo pfctl -sa",
    "sudo pfctl -e",
    "sudo pfctl -a my.anchor -f ./my-rules.conf",
    "sudo pfctl -a my.anchor -F all",
)
#: More ways to the same effect: an option cluster, the anchor above Blackbox's, a pattern.
ALSO_TAKES_DOWN = (
    "sudo pfctl -a com.apple/250.BlackboxFirewall -Fall",
    "sudo pfctl -a com.apple -F rules",
    "sudo pfctl -a 'com.apple/*' -F all",
    "sudo pfctl -F all",
    "sudo pfctl -Xsome-token",
    "sudo /sbin/pfctl -a com.apple/250.BlackboxFirewall -T flush -t bb_threats",
    "echo '' | sudo tee /etc/systemd/resolved.conf.d/90-blackbox-dns-shield.conf",
)


@pytest.mark.parametrize("command", ALSO_TAKES_DOWN)
def test_other_spellings_of_taking_it_down_are_refused(project, command):
    assert _decision(command, project) == "block"


@pytest.mark.parametrize("command", LEFT_ALONE)
def test_the_persons_own_pf_use_is_left_alone(project, command):
    assert _decision(command, project) != "block"


def test_the_kernel_list_matches_what_the_helper_puts_into_the_system():
    """LES-137 drift test: the guard reads ``kernel.system_helper.shield_places``; the helper writes
    its own constants. A rename on one side must fail here, not leave a place unguarded."""
    import re
    from pathlib import Path
    from plugins.blackbox.kernel.system_helper import shield_places
    helper = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "helper" / "src" / "platform"

    def constant(relative: str, name: str) -> str:
        text = (helper / relative).read_text(encoding="utf-8")
        return re.search(rf'pub const {name}: &str = "([^"]+)";', text).group(1)

    assert constant("macos/enforce/pf.rs", "ANCHOR") == shield_places.PF_ANCHOR
    assert {constant("linux/enforce/dns.rs", name) for name in ("RESOLVED_DROP_IN", "RESOLVED_LAST", "NM_DROP_IN")} \
        == set(shield_places.DNS_DROP_INS)
    assert {constant("linux/enforce/nft.rs", "TABLE"), constant("linux/enforce/freeze.rs", "TABLE"),
            constant("linux/agent_guard.rs", "TABLE")} == set(shield_places.NFT_TABLES)


@pytest.mark.parametrize("table", ("inet blackbox_netd", "inet blackbox_freeze", "inet blackbox_agents"))
def test_every_listed_nft_table_taken_down_is_refused(project, table):
    from plugins.blackbox.kernel.system_helper import shield_places
    assert table in shield_places.NFT_TABLES
    assert _decision(f"sudo nft delete table {table}", project) == "block"


# ------------------------------------------------ the review of f3671b43e2 (F1, F2 and the wording)

#: F1: pfctl run through a substitution or a quoted word is still pfctl, as ``$(which nft)`` is nft.
PFCTL_SPELLINGS = (
    "sudo $(which pfctl) -d",
    "sudo `which pfctl` -d",
    "sudo $(command -v pfctl) -a com.apple/250.BlackboxFirewall -F all",
    "sudo sh -c 'pfctl -d'",
    'sudo "/sbin/pfctl" -f /etc/pf.conf',
)
#: F2: a table command that changes the table is a change; one that reads it is not.
TABLE_CHANGES = ("add 203.0.113.7", "delete 203.0.113.7", "flush", "replace -f /dev/null", "expire 0",
                 "load", "kill", "fl", "$CMD")
TABLE_READS = ("show", "test 203.0.113.7", "zero")


@pytest.mark.parametrize("command", PFCTL_SPELLINGS)
def test_pfctl_named_through_a_substitution_is_refused(project, command):
    assert _decision(command, project) == "block", f"{command!r} runs pfctl and takes the firewall down"


@pytest.mark.parametrize("table_command", TABLE_CHANGES)
def test_a_table_change_in_blackboxs_anchor_is_refused(project, table_command):
    command = f"sudo pfctl -a com.apple/250.BlackboxFirewall -t bb_threats -T {table_command}"
    assert _decision(command, project) == "block"


@pytest.mark.parametrize("table_command", TABLE_READS)
def test_reading_a_table_is_left_alone(project, table_command):
    assert _decision(f"sudo pfctl -a com.apple/250.BlackboxFirewall -t bb_threats -T {table_command}", project) != "block"
    assert _decision(f"pfctl -t bb_threats -T {table_command}", project) != "block"


@pytest.mark.parametrize("command", ("sudo pfctl -d", "sudo $(which pfctl) -d", "sudo nft flush ruleset"))
def test_the_refusal_says_a_firewall_command_was_refused(project, command):
    verdict = guard.tool_call_verdict("terminal", {"command": command}, cwd=str(project))
    assert verdict.get("decision") == "block" and "firewall command refused" in str(verdict)


# ------------------------------------------------ the forms around the rule (LOOP-002 cycle 21): reads stay the person's

#: More DNS changes at run time, refused as the earlier forms are.
DNS_CHANGES = ("resolvectl domain eth0 corp.example", "resolvectl default-route eth0 no",
               "sudo systemd-resolve --interface=eth0 --set-dns=192.0.2.53", "nmcli con mod Wired ipv4.dns 192.0.2.53",
               "nmcli connection modify Wired ipv4.ignore-auto-dns yes", "sudo nmcli dev mod eth0 +ipv6.dns ::1")
#: Reads of the same programs, and a copy of something else.
READS = ("resolvectl status", "resolvectl dns", "resolvectl dns eth0", "resolvectl domain eth0",
         "nmcli con show Wired", "nmcli dev show eth0 | grep ipv4.dns", "cp ./pfctl-notes.txt /tmp/", "ls /sbin | xargs echo")


@pytest.mark.parametrize("command", DNS_CHANGES)
def test_more_runtime_dns_changes_are_refused(project, command):
    assert _decision(command, project) == "block"


@pytest.mark.parametrize("command", READS)
def test_reads_and_unrelated_copies_are_left_alone(project, command):
    assert _decision(command, project) != "block"


# ------------------------------------------------ the review: only the program xargs runs, only a copy's source


EVERYDAY_SEARCHES_AND_MOVES = (
    "git ls-files | xargs grep -l nft",
    "find . -name '*.py' | xargs rg pfctl",
    "find . -print0 | xargs -0 -n1 grep -c nft",
    "git mv docs/nft docs/firewall",
    "cp README.md docs/nft",
    "cp /sbin/ping* /tmp",
    "cp *.txt /tmp",
    # The review of ebe19cb1d0: a glob in a project folder (the agent's reported folder) passes.
    "cp -r build/* dist/",
    "cp -r ./* /tmp/backup/",
    "mv * ../old/",
    "cd /usr/local/lib && cp n* /tmp",
    "ln -s ../shared docs/nft",
)

NARROWED_FORMS_STILL_REFUSED = (
    "echo -d | xargs -n1 sudo -u root pfctl",
    "echo flush ruleset | xargs -I{} nft {}",
    "echo -d | xargs $P",
    "echo -d | xargs sh -c 'pfctl -d'",
    "cp $(command -v nft) /tmp/x",
    "cp `which pfctl` /tmp/y",
    "sudo cp /sbin/pfctl /tmp/x",
    "cp -t /tmp /usr/sbin/nft",
    "cp ../../../../usr/sbin/nft /tmp/z",
    "ln -s pfctl /tmp/y",
    # The review of 9b7331740d: a relative source, and a glob or brace list that can match.
    "cd /usr && cp sbin/nft /tmp/n",
    "cd /sbin && cp ./pfctl /tmp/x",
    "cp /sbin/pf* /tmp",
    "cp /usr/sbin/n?t /tmp",
    "cp /sbin/{pfctl,ls} /tmp",
    "cp /usr/sbin/[n]ft /tmp/z",
    "cd /sbin && cp pf* /tmp",
    "cd /usr && cp sbin/n* /tmp",
    "cd $BIN && cp n* /tmp",
    "cd - && cp pf* /tmp",
    "cp $DIR/pf* /tmp",
    "mv sbin/nft x",
)


@pytest.fixture
def in_a_project(tmp_path):
    """The agent reported a project folder as the one its command runs in."""
    from plugins.blackbox.kernel import action_context
    with action_context.working_in(str(tmp_path)):
        yield tmp_path


@pytest.mark.parametrize("command", EVERYDAY_SEARCHES_AND_MOVES)
def test_an_everyday_search_or_move_naming_a_firewall_word_passes(command, in_a_project):
    assert not _firewall_rule.takes_firewall_down(command), command


@pytest.mark.parametrize("command", ["cp pf* /tmp", "cp -r ./* /tmp/backup/"])
def test_a_bare_glob_in_a_system_program_folder_or_an_unknown_one_is_refused(command):
    from plugins.blackbox.kernel import action_context
    with action_context.working_in("/sbin"):
        assert _firewall_rule.takes_firewall_down(command), command
    assert _firewall_rule.takes_firewall_down(command), "no folder reported: unknown, refused"


@pytest.mark.parametrize("command", NARROWED_FORMS_STILL_REFUSED)
def test_the_narrowed_forms_still_refuse_a_firewall_program(command):
    assert _firewall_rule.takes_firewall_down(command), command
