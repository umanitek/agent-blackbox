"""SSH access: keys, approved entries, the person's setting and what is in force with an
organisation's rules (``shields/network/ssh_access``: keys, settings, organisation).

Contracts: a fingerprint is OpenSSH's own (``ssh-keygen -lf``) worked out from the key, and an
entry whose key and fingerprint disagree is refused; a stored list is read entry by entry (one bad
entry drops alone, LES-PENDING-72c44c) while a save is strict; strict or maximum with no approved
entry is refused at write time (the lockout guard); the general settings route can not change SSH
access (it would skip the person's confirmation) and carries its keys over unchanged; an
organisation's level can not be lowered, its entries always count, the person's only when it
allows them, revoked and expired entries never count, and a broken provider counts as none.

Cut-off guard (live round 1, gap b): raising the level is refused only when the person asking is
in over SSH with a key the new list does not approve, naming that key; an intruder's unapproved
session never holds the level down; a request from no SSH session is never refused; the asking
session is found from the connection's process, up to its privileged sshd process.
"""

from __future__ import annotations

import time

import pytest

from plugins.blackbox.kernel.os_layout import system_words
from plugins.blackbox.shields.network import mode as network_mode
from plugins.blackbox.shields.network.ssh_access import (ApprovedEntry, OrganisationAccess, Session, SettingsRefused,
                                                       clear_organisation_access, effective,
                                                       register_organisation_access, save_settings, settings)
from plugins.blackbox.shields.network.ssh_access import api as ssh_api, keys, logins, report_part
from plugins.blackbox.shields.network.ssh_access.settings import read_settings
from plugins.blackbox.shields.shield_api import ShieldApiError

#: Made with ssh-keygen; the fingerprints are what ``ssh-keygen -lf`` printed for them.
LAPTOP = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL06HzReaXIJpmjhfpz2hVDqGVjsTsAGJ41BcfiSHFvA laptop"
LAPTOP_FP = "SHA256:K+saOvCuCHNdu2ozdsc/Uf3iorV0y8+y5TXImCSp4YQ"
CA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHwp/mxeZyfcH//aRReihS1OV2FGaeE6ivPOxvP4nLqr ca"
CA_FP = "SHA256:NQHDJuCxt9icvkF7hlMInR0fq9kTgwqVINS9BPmo1LE"


def _entry(fingerprint=LAPTOP_FP, kind="key", origin="organisation", public_key="", expires_at=0, users=()):
    return ApprovedEntry(fingerprint=fingerprint, kind=kind, public_key=public_key, users=users, sources=(), label="",
                         origin=origin, expires_at=expires_at)


def _org(level=None, approved=(), revoked=(), local=True):
    return OrganisationAccess(name="Acme", level=level, approved=tuple(approved), revoked_fingerprints=tuple(revoked),
                              keep_reachable=(), auto_freeze_level="trusted", release_public_key="", local_entries_allowed=local)


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    section: dict = {}
    monkeypatch.setattr(network_mode, "stored_section", lambda: dict(section))
    monkeypatch.setattr(network_mode, "current", lambda: network_mode.build(enabled=True))
    clear_organisation_access()
    yield section
    clear_organisation_access()


# ------------------------------------------------------------------ keys


def test_a_fingerprint_is_the_one_ssh_keygen_prints():
    assert keys.fingerprint_of(LAPTOP) == LAPTOP_FP
    assert keys.fingerprint_of(CA) == CA_FP
    assert keys.key_without_comment(LAPTOP) == LAPTOP.rsplit(" ", 1)[0]


@pytest.mark.parametrize("bad", ["", "ssh-ed25519", "ssh-rsa " + LAPTOP.split()[1], "ssh-ed25519 not*base64", "ssh-dss AAAA"])
def test_anything_but_a_public_key_has_no_fingerprint(bad):
    assert keys.fingerprint_of(bad) is None


def test_an_entry_whose_key_and_fingerprint_disagree_is_refused():
    assert keys.read_entry({"fingerprint": CA_FP, "public_key": LAPTOP}) is None
    entry = keys.read_entry({"public_key": LAPTOP})
    assert entry is not None and entry.fingerprint == LAPTOP_FP and entry.public_key == LAPTOP.rsplit(" ", 1)[0]


@pytest.mark.parametrize("bad", [
    {"kind": "authority", "fingerprint": CA_FP},                  # an authority needs its key
    {"fingerprint": LAPTOP_FP, "users": ["root; rm"]},
    {"fingerprint": LAPTOP_FP, "sources": ["example.com"]},
    {"fingerprint": LAPTOP_FP, "expires_at": "soon"},
    {"fingerprint": "SHA256:short"},
    {"fingerprint": LAPTOP_FP, "kind": "password"},
])
def test_an_invalid_entry_is_refused(bad):
    assert keys.read_entry(bad) is None


# ------------------------------------------------------------------ the person's setting


def test_a_bad_stored_entry_drops_alone_and_is_named():
    found = read_settings({"ssh_level": "strict", "ssh_approved": [{"fingerprint": "nope"}, {"fingerprint": LAPTOP_FP}]})
    assert found.level == "strict" and [e.fingerprint for e in found.entries] == [LAPTOP_FP]
    assert found.problems == ("shields.network-shield.ssh_approved[0] is not valid and is ignored",)


def test_an_unknown_stored_level_reads_as_flag_and_says_so():
    found = read_settings({"ssh_level": "paranoid"})
    assert found.level == "flag" and found.problems


def test_a_save_is_strict_and_stores_nothing_on_a_bad_entry(monkeypatch):
    written = []
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda *a, **k: written.append(a) or {"ok": True})
    with pytest.raises(SettingsRefused):
        save_settings("flag", [{"fingerprint": LAPTOP_FP}, {"fingerprint": "bad"}])
    assert written == []


def test_strict_or_maximum_with_nothing_approved_is_refused_as_a_lockout(monkeypatch):
    written = []
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda *a, **k: written.append(a) or {"ok": True})
    for level in ("strict", "maximum"):
        with pytest.raises(SettingsRefused, match="nobody could log in"):
            save_settings(level, [])
    expired = {"fingerprint": LAPTOP_FP, "expires_at": int(time.time()) - 10}
    with pytest.raises(SettingsRefused, match="nobody could log in"):
        save_settings("strict", [expired])
    assert written == []


def test_strict_with_an_approved_key_is_written_with_ssh_access_s_keys(home, monkeypatch):
    written = []
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda payload, **k: written.append(payload) or {"ok": True})
    save_settings("strict", [{"public_key": LAPTOP, "users": ["ops"]}])
    section = written[0]["shields"]["network-shield"]
    assert section["ssh_level"] == "strict" and section["ssh_approved"][0]["fingerprint"] == LAPTOP_FP
    assert section["enabled"] is True, "the rest of the shield's section is written complete"


def test_an_organisation_entry_satisfies_the_lockout_guard(monkeypatch):
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda *a, **k: {"ok": True})
    register_organisation_access(lambda: _org(approved=[_entry(public_key=LAPTOP.rsplit(" ", 1)[0], users=("ops",))]))
    save_settings("strict", [])


#: A public ECDSA key whose base64 ends in stray bits (Python's decoder accepts it, OpenSSH's and the
#: helper's refuse it) — the same key written canonically has the fingerprint ECDSA_FP.
ECDSA = ("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJbHw5xzSMtDDFtmTs7CjQoGbLpSTRkjnsXlULb"
         "syPksNe3LxniY/19wF4Kxy7d5VCY8+WSWMV5jHEfyYUzd6RE=")
ECDSA_FP = "SHA256:KecXWk/r5REWid7UG2NaKnDCverBfzXiO8vEd0cR/aw"


def _found(monkeypatch, *pairs):
    monkeypatch.setattr("plugins.blackbox.shields.network.ssh_access.report_part.inventory_part",
                        lambda now=None: {"keys": [{"user": user, "fingerprint": fp, "cert_authority": False} for user, fp in pairs]})


def test_entries_that_would_write_no_line_for_a_person_are_a_lockout(monkeypatch):
    """Review round 3 (E5): the guard judges what the helper would WRITE, not the entries."""
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda *a, **k: {"ok": True})
    _found(monkeypatch, ("ops", CA_FP))
    with pytest.raises(SettingsRefused, match="nobody could log in"):
        save_settings("strict", [{"fingerprint": LAPTOP_FP}])            # a fingerprint on no account
    with pytest.raises(SettingsRefused, match="nobody could log in"):
        save_settings("strict", [{"fingerprint": CA_FP, "users": ["deploy"]}])   # its account's file lacks it
    register_organisation_access(lambda: _org(approved=[_entry(CA_FP, "authority", public_key=CA.rsplit(" ", 1)[0],
                                                                users=("blackbox-inspect",))]))
    with pytest.raises(SettingsRefused, match="nobody could log in"):
        save_settings("strict", [])                                      # only the read-only collector
    clear_organisation_access()
    save_settings("strict", [{"fingerprint": CA_FP}])                    # found in ops's own file: a way in


def test_a_public_key_with_stray_base64_bits_is_not_a_key():
    """E5: Python must decode keys as strictly as the helper, or an entry counts here and writes nothing there."""
    assert keys.fingerprint_of(ECDSA) == ECDSA_FP
    assert keys.fingerprint_of(ECDSA[:-2] + "F=") is None


def test_the_general_settings_route_can_not_change_ssh_access_and_carries_it_over(home):
    _, section, errors = network_mode.validate({"shields": {"network-shield": {"ssh_level": "flag"}}})
    assert section == {} and errors and "SSH access panel" in errors[0]
    home.update({"ssh_level": "strict", "ssh_approved": [{"fingerprint": LAPTOP_FP}]})
    _, section, errors = network_mode.validate({"shields": {"network-shield": {"block": ["tracker.example"]}}})
    assert not errors and section["ssh_level"] == "strict" and section["ssh_approved"] == [{"fingerprint": LAPTOP_FP}]


# ------------------------------------------------------------------ with an organisation


def test_the_organisation_s_level_can_not_be_lowered(home):
    home.update({"ssh_level": "flag"})
    register_organisation_access(lambda: _org(level="strict", approved=[_entry()]))
    assert effective().level == "strict"
    home.update({"ssh_level": "maximum"})
    assert effective().level == "maximum", "the person may go higher"


def test_local_entries_count_only_when_the_organisation_allows_them(home):
    home.update({"ssh_approved": [{"public_key": CA, "kind": "authority"}]})
    register_organisation_access(lambda: _org(approved=[_entry()], local=False))
    assert [e.fingerprint for e in effective().approved] == [LAPTOP_FP]
    register_organisation_access(lambda: _org(approved=[_entry()], local=True))
    assert {e.fingerprint for e in effective().approved} == {LAPTOP_FP, CA_FP}


def test_revoked_expired_and_invalid_organisation_entries_never_count(home):
    now = time.time()
    register_organisation_access(lambda: _org(approved=[_entry(), _entry(CA_FP, "authority", public_key=keys.key_without_comment(CA),
                                                                         expires_at=int(now) - 1),
                                                        _entry("SHA256:bogus")], revoked=[LAPTOP_FP]))
    assert effective(now).approved == ()


def test_a_broken_provider_counts_as_no_organisation(home):
    def broken():
        raise RuntimeError("add-on bug")
    register_organisation_access(broken)
    current = effective()
    assert current.organisation is None and current.level == "flag"


# ------------------------------------------------------------------ cut-off guard

INTRUDER_FP = "SHA256:JVPv1u94KipntOOz1gh4qgLjt5xQfyiASs1b32cMnvU"


def _session(pid, user, fingerprint, approved):
    return Session(direction="in", user=user, remote_ip="192.0.2.7", remote_port=50000, local_port=22, pid=pid, started=0.0,
                   method="publickey", fingerprint=fingerprint, approved=approved, program="")


@pytest.fixture()
def live(monkeypatch):
    """The live sessions the guard sees: the person's own (pid 100, account admin, a key not
    approved yet) and an intruder's (pid 200, account ops)."""
    monkeypatch.setattr("plugins.blackbox.kernel.settings.write_settings", lambda *a, **k: {"ok": True})
    monkeypatch.setattr(logins, "own_account", lambda: "admin")
    sessions = [_session(100, "admin", "SHA256:own-key-not-approved", False), _session(200, "ops", INTRUDER_FP, False)]
    monkeypatch.setattr(logins, "sessions", lambda now=None, current=None: tuple(sessions))
    return sessions


def test_raising_the_level_from_an_unapproved_own_session_is_refused_naming_its_key(live):
    for level in ("strict", "maximum"):
        with pytest.raises(SettingsRefused, match="SHA256:own-key-not-approved") as refused:
            save_settings(level, [{"public_key": LAPTOP, "users": ["admin"]}], caller=100)
        assert INTRUDER_FP not in str(refused.value), "only the asker's own session is named"
    with pytest.raises(SettingsRefused, match="own-key-not-approved"):
        save_settings("strict", [{"public_key": LAPTOP, "users": ["admin"]}], caller=None)   # not found: this account's sessions count


def test_when_the_asker_is_unknown_the_refusal_never_says_to_approve_a_key_that_may_be_an_intruder_s(live):
    """BB-234: the session named may be an intruder's on the person's own account."""
    with pytest.raises(SettingsRefused) as refused:
        save_settings("strict", [{"public_key": LAPTOP, "users": ["admin"]}], caller=None)
    words = str(refused.value)
    assert "own-key-not-approved" in words and "could not tell" in words
    assert "your SSH session" not in words and "Approve that key first" not in words
    assert "do not approve it" in words


def test_an_intruder_on_the_person_s_own_account_does_not_hold_the_level_down(live):
    live[0] = _session(100, "admin", INTRUDER_FP, False)            # the intruder, on the person's account
    live[1] = _session(300, "admin", LAPTOP_FP, True)               # the person, with an approved key
    save_settings("strict", [{"public_key": LAPTOP, "users": ["admin"]}], caller=300)


def test_an_intruder_s_session_never_holds_the_level_down(live):
    save_settings("strict", [{"public_key": LAPTOP, "users": ["admin"]}], caller=0)      # asked from no SSH session
    live[0] = _session(100, "admin", LAPTOP_FP, True)               # the person's own key is approved
    save_settings("maximum", [{"public_key": LAPTOP, "users": ["admin"]}], caller=100)


class _Process:
    def __init__(self, pid, name, cmdline, parent=None):
        self.pid, self._name, self._cmdline, self._parent = pid, name, cmdline, parent

    def name(self):
        return self._name

    def cmdline(self):
        return self._cmdline

    def parents(self):
        out, parent = [], self._parent
        while parent is not None:
            out.append(parent)
            parent = parent._parent
        return out


def test_the_asking_session_is_its_privileged_sshd_process():
    # The command lines exactly as psutil read them on Ubuntu 24.04 (OpenSSH 9.6), live round 1:
    # sshd's retitled processes keep empty strings where their arguments were.
    listener = _Process(1, "sshd", ["sshd:", "/usr/sbin/sshd", "-D", "[listener]", "0", "of", "10-100", "startups"])
    priv = _Process(500, "sshd", ["sshd: admin [priv]", "", ""], listener)
    child = _Process(510, "sshd", ["sshd: admin@notty", "", "", ""], priv)
    asker = _Process(700, "python", ["/usr/bin/python3", "bb.py"], child)
    assert logins.session_of_process(asker) == 500
    assert logins.session_of_process(_Process(800, "python3", ["python3"], _Process(2, "systemd", ["/sbin/init"]))) == 0


# ------------------------------------------------------------------ a system whose helper can not control sshd (BB-430)

NOT_YET = {"level": "flag", "control": {"supported": False, "error": "SSH access control is not supported on this system yet"}}
NOT_SUPPORTED = f"controlling who logs in over SSH is not supported on {system_words()} yet. Nothing was changed."


def _reported(part):
    report_part.record(report_part.validate(part, time.time()), time.time())


@pytest.mark.parametrize("level", ["strict", "maximum"])
@pytest.mark.parametrize("entries", [(), ({"public_key": LAPTOP, "kind": "key", "users": ["me"]},)])
def test_a_level_this_system_can_not_hold_is_refused_as_not_supported(level, entries):
    """Live on a Mac: strict said "approve a key first", which a Mac can not do. With a key given whole it was saved, holding nothing."""
    _reported(NOT_YET)
    with pytest.raises(SettingsRefused) as refused:
        save_settings(level, entries)
    assert str(refused.value) == f"SSH access can not be {level} here: {NOT_SUPPORTED}"
    assert save_settings("flag", ()).level == "flag"


def test_a_sentence_names_the_system_as_a_person_does():
    assert [system_words(name) for name in ("darwin", "linux", "win32", "sunos5")] == ["macOS", "Linux", "this system", "this system"]


def test_approving_a_key_there_says_not_supported_and_never_that_it_can_not_log_in():
    _reported(NOT_YET)
    with pytest.raises(ShieldApiError) as refused:
        ssh_api.WRITES["ssh-key-approve"](None, {"fingerprint": LAPTOP_FP})
    assert (refused.value.status, str(refused.value)) == (
        400, f"Keys can not be approved here: {NOT_SUPPORTED}")


def test_where_the_helper_controls_sshd_the_sentences_stay():
    _reported({"level": "flag", "control": {"supported": True}})
    with pytest.raises(SettingsRefused, match="Approve at least one first"):
        save_settings("strict", ())
    with pytest.raises(ShieldApiError, match="No key with that fingerprint can log in here"):
        ssh_api.WRITES["ssh-key-approve"](None, {"fingerprint": LAPTOP_FP})
