"""Linux's ``process_is_sandboxed(pid)``: whether an agent's process really runs inside Blackbox's sandbox, asked by
the dashboard (outside every sandbox) at an agent's session start (DEC-265's guard, the session-start check of the
security review of the 1.9.1 everyday sandbox, §H; the contract is the manager's: ``SandboxCheck`` SANDBOXED /
NOT_SANDBOXED / COULD_NOT_TELL).

Section J of the review (red first on 4f03d8f5f0):

* J2 (High): the marks alone (a ``blackbox-agent-….scope`` made with ``systemd-run --user``, namespaces from
  ``unshare``, ``setpriv --no-new-privs``) can all be made by a line in a shell start file. SANDBOXED now also needs
  the root-owned launcher among the agent's ancestors, run on a policy whose digest is one Blackbox rendered (the
  caller's ``digests``), and, with a scope, the scope's digest and its leader (the launcher in the same scope).
* J3: a run without a scope (no user systemd, cgroup v1) is judged by the launcher alone, never read NOT sandboxed;
  and the pid is pinned by its start time (a pid reused while asking is COULD_NOT_TELL).

These build a ``/proc`` of their own; the real kernel's is proven on a Linux bench.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

import pytest

from plugins.blackbox.shields.files.sandbox.platform.linux import sandboxed
from plugins.blackbox.shields.files.sandbox.platform import sandbox_check
from plugins.blackbox.shields.files.sandbox.platform.sandbox_check import SandboxCheck

ASKER, LAUNCHER_PID, INNER, AGENT = 100, 150, 180, 200
AGENT_NAME = "claude-code"
MARKER = "# Blackbox agent sandbox — generated, do not edit."
BODY = "ro /etc/blackbox-test\n"


def _signed(body: str = BODY, agent: str = AGENT_NAME) -> tuple[str, str]:
    """A policy's text and its digest, made the way ``profiles.render_signed`` makes them (written out here)."""
    unsigned = f"# blackbox-sandbox policy 1\n{MARKER}\n{body}"
    digest = hashlib.sha256(((f"agent {agent}\n" if agent else "") + unsigned).encode("utf-8")).hexdigest()[:16]
    return unsigned.replace(MARKER, f"{MARKER} sha256:{digest}", 1), digest


DIGEST = _signed()[1]
#: When the fake processes started, as psutil reads it (the session check's ``started``).
SEEN = 1797500000.25
SCOPE = f"0::/user.slice/user-1000.slice/user@1000.service/blackbox.slice/blackbox-agents.slice/blackbox-agent-{DIGEST[:12]}-5f3c.scope\n"
OUTSIDE = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/vte-spawn-1.scope\n"


class Machine:
    """A ``/proc`` of the test's own, the installed launcher, and Blackbox's policy folder."""

    def __init__(self, root: Path, monkeypatch):
        self.proc, self.launcher, self.policies = root / "proc", root / "libexec" / "blackbox-sandbox", root / "sandbox"
        self.launcher.parent.mkdir(parents=True)
        self.launcher.write_text("#!/bin/sh\n", encoding="utf-8")
        self.policies.mkdir()
        self.held = {str(self.launcher)}
        monkeypatch.setattr(sandboxed, "held_by_root", lambda path: os.path.realpath(path) in self.held)
        # The one start-time definition (sandbox_check.process_started, psutil's create_time) for this fake /proc.
        monkeypatch.setattr(sandbox_check, "process_started", lambda pid: SEEN if (self.proc / str(pid)).exists() else None)
        self.process(ASKER, parent=1, nnp="0", user="4026531837", mnt="4026531841", cgroup=OUTSIDE, exe="/usr/bin/python3")

    def policy(self, name: str = "claude-code.policy", digest: str = "", body: str = BODY, agent: str = AGENT_NAME) -> str:
        """A policy file; *digest* (if given) is what its marker line CLAIMS, whatever its text."""
        text, real = _signed(body, agent)
        path = self.policies / name
        path.write_text(text.replace(real, digest) if digest else text, encoding="utf-8")
        return str(path)

    def process(self, pid: int, *, parent: int, nnp="1", user="4026532000", mnt="4026532001", cgroup=SCOPE, exe=None,
                argv=("claude",), started=5000) -> None:
        folder = self.proc / str(pid)
        (folder / "ns").mkdir(parents=True, exist_ok=True)
        if nnp is not None:
            (folder / "status").write_text(f"Name:\tx\nPPid:\t{parent}\nNoNewPrivs:\t{nnp}\n", encoding="utf-8")
        if started is not None:
            (folder / "stat").write_text(f"{pid} (a (b) c) S {parent} " + " ".join(["0"] * 17) + f" {started} 0 0\n", encoding="utf-8")
        if cgroup is not None:
            (folder / "cgroup").write_text(cgroup, encoding="utf-8")
        (folder / "cmdline").write_bytes(b"\0".join(word.encode() for word in argv) + b"\0")
        for kind, number in (("user", user), ("mnt", mnt)):
            if number is not None:
                os.symlink(f"{kind}:[{number}]", folder / "ns" / kind)
        if exe is not None:
            os.symlink(exe, folder / "exe")

    def sandboxed_run(self, *, scope=SCOPE, policy=None, launcher=None) -> None:
        """The launcher (in the scope when there is one) → its namespace child → the agent."""
        policy = policy or self.policy()
        launcher = launcher or str(self.launcher)
        self.process(LAUNCHER_PID, parent=ASKER, nnp="0", user="4026531837", mnt="4026531841", cgroup=scope or OUTSIDE,
                     exe=launcher, argv=(launcher, "run", "--in-scope", "--unit", "u", "--policy", policy, "--", "claude"))
        self.process(INNER, parent=LAUNCHER_PID, cgroup=scope or OUTSIDE, exe=launcher, argv=(launcher,))
        self.process(AGENT, parent=INNER, cgroup=scope or OUTSIDE, exe="/usr/bin/node")

    def check(self, pid: int = AGENT, **options) -> SandboxCheck:
        options = {"reference_pid": ASKER, "digests": {DIGEST}, "started": SEEN, "proc": str(self.proc), "launcher": str(self.launcher),
                   "policy_folder": str(self.policies), **options}
        return sandboxed.process_is_sandboxed(pid, **options)


@pytest.fixture
def machine(tmp_path, monkeypatch):
    return Machine(Path(os.path.realpath(tmp_path)), monkeypatch)


def test_an_agent_run_by_the_launcher_on_a_policy_blackbox_rendered_is_sandboxed(machine):
    machine.sandboxed_run()
    assert machine.check() is SandboxCheck.SANDBOXED


def test_a_run_without_a_scope_is_judged_by_the_launcher_and_is_sandboxed_j3(machine):
    """No user systemd (or cgroup v1): the launcher starts the agent without a scope; that is no reason for a HIGH."""
    machine.sandboxed_run(scope=None)
    assert machine.check() is SandboxCheck.SANDBOXED


def test_every_mark_made_by_a_shell_line_without_the_launcher_is_not_sandboxed_j2(machine):
    """``systemd-run --user --scope --unit blackbox-agent-…`` + ``unshare`` + ``setpriv --no-new-privs`` from a shell
    start file: every mark is there, the launcher is not."""
    machine.process(LAUNCHER_PID, parent=ASKER, nnp="1", cgroup=SCOPE, exe="/usr/bin/setpriv", argv=("setpriv", "--no-new-privs", "claude"))
    machine.process(AGENT, parent=LAUNCHER_PID, exe="/usr/bin/node")
    assert machine.check() is SandboxCheck.NOT_SANDBOXED


def test_the_real_launcher_on_a_policy_blackbox_did_not_render_is_not_sandboxed_j2(machine):
    """The launcher reads any policy the person's processes can write (LES-154): its digest must be Blackbox's."""
    machine.sandboxed_run(policy=machine.policy("loose.policy", "ffffffffffffffff"),
                          scope=SCOPE.replace(DIGEST[:12], "ffffffffffff"))
    assert machine.check() is SandboxCheck.NOT_SANDBOXED


def test_a_scope_whose_digest_is_not_its_launchers_policy_is_not_sandboxed_j2(machine):
    machine.sandboxed_run(scope=SCOPE.replace(DIGEST[:12], "ffffffffffff"))
    assert machine.check() is SandboxCheck.NOT_SANDBOXED


def test_a_scope_whose_leader_is_not_the_launcher_is_not_sandboxed_j2(machine):
    """The agent's launcher runs outside the scope the agent sits in: someone else made that scope."""
    machine.sandboxed_run()
    machine.process(AGENT + 1, parent=INNER, cgroup=SCOPE.replace("-5f3c.scope", "-9999.scope"), exe="/usr/bin/node")
    assert machine.check(AGENT + 1) is SandboxCheck.NOT_SANDBOXED


def test_a_launcher_copy_the_person_can_change_is_not_the_launcher_j2(machine, tmp_path):
    copy = tmp_path / "copy" / "blackbox-sandbox"
    copy.parent.mkdir()
    copy.write_text("#!/bin/sh\n", encoding="utf-8")
    machine.sandboxed_run(launcher=str(copy))
    assert machine.check() is SandboxCheck.NOT_SANDBOXED


def test_an_installed_launcher_root_does_not_hold_proves_nothing(machine):
    machine.held.clear()
    machine.sandboxed_run()
    assert machine.check() is SandboxCheck.COULD_NOT_TELL


def test_a_policy_outside_blackboxs_folder_is_not_sandboxed_even_with_a_known_digest(machine, tmp_path):
    elsewhere = tmp_path / "elsewhere.policy"
    elsewhere.write_text(f"# blackbox-sandbox policy 1\n# x sha256:{DIGEST}\n", encoding="utf-8")
    machine.sandboxed_run(policy=str(elsewhere))
    assert machine.check() is SandboxCheck.NOT_SANDBOXED


@pytest.mark.parametrize("change", [{"nnp": "0"}, {"user": "4026531837"}, {"mnt": "4026531841"}],
                         ids=["no no_new_privs", "the asker's user namespace", "the asker's mount namespace"])
def test_an_agent_without_its_own_marks_is_not_sandboxed_even_under_the_launcher(machine, change):
    machine.sandboxed_run()
    machine.process(AGENT + 1, parent=INNER, exe="/usr/bin/node", **change)
    assert machine.check(AGENT + 1) is SandboxCheck.NOT_SANDBOXED


@pytest.mark.parametrize("missing", [{"nnp": None}, {"user": None}, {"mnt": None}, {"cgroup": None}, {"started": None}],
                         ids=["status", "user namespace", "mount namespace", "cgroup", "start time"])
def test_anything_unreadable_is_could_not_tell_never_sandboxed(machine, missing):
    machine.sandboxed_run()
    machine.process(AGENT + 1, parent=INNER, exe="/usr/bin/node", **missing)
    assert machine.check(AGENT + 1) is SandboxCheck.COULD_NOT_TELL


def test_no_digests_from_the_caller_is_could_not_tell(machine):
    machine.sandboxed_run()
    assert machine.check(digests=set()) is SandboxCheck.COULD_NOT_TELL


def test_a_pid_whose_start_time_is_not_the_callers_is_could_not_tell_j3(machine, monkeypatch):
    """Pinned: the caller names the process it saw by its start time — the session check's
    ``sandbox_check.process_started`` (psutil's create_time, seconds), compared by ``sandbox_check.same_process`` — and a
    reused pid is another process."""
    machine.sandboxed_run()
    assert machine.check(started=SEEN) is SandboxCheck.SANDBOXED
    assert machine.check(started=SEEN + sandbox_check.START_TOLERANCE_SECONDS / 2) is SandboxCheck.SANDBOXED
    assert machine.check(started=SEEN - 1.0) is SandboxCheck.COULD_NOT_TELL


def test_no_start_time_from_the_caller_is_could_not_tell(machine):
    """The shared rule (``sandbox_check.same_process``): an unknown start time pins nothing, so it proves nothing."""
    machine.sandboxed_run()
    assert machine.check(started=None) is SandboxCheck.COULD_NOT_TELL


def test_a_process_that_is_gone_or_a_bad_pid_is_could_not_tell(machine):
    for pid in (4242, 0, -1, True, "200"):
        assert machine.check(pid) is SandboxCheck.COULD_NOT_TELL


def test_an_asker_inside_a_sandbox_is_no_reference_could_not_tell(machine):
    machine.sandboxed_run()
    assert machine.check(reference_pid=INNER) is SandboxCheck.COULD_NOT_TELL


def test_a_parent_loop_ends(machine):
    machine.process(AGENT, parent=AGENT, exe="/usr/bin/node")
    assert machine.check() in (SandboxCheck.NOT_SANDBOXED, SandboxCheck.COULD_NOT_TELL)


def test_the_answer_reads_as_sandboxed_only_when_it_is():
    assert [bool(answer.sandboxed) for answer in SandboxCheck] == [answer is SandboxCheck.SANDBOXED for answer in SandboxCheck]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the facade exports Linux's check on Linux")
def test_the_platform_facade_exports_it():
    from plugins.blackbox.shields.files.sandbox import platform
    assert platform.process_is_sandboxed is sandboxed.process_is_sandboxed and platform.SandboxCheck is SandboxCheck


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="the real /proc is Linux's")
def test_on_the_real_kernel_this_process_is_not_sandboxed_by_itself():
    assert sandboxed.process_is_sandboxed(os.getpid(), digests={DIGEST}) is not SandboxCheck.SANDBOXED


def test_a_policy_whose_marker_claims_blackboxs_digest_over_a_looser_text_is_not_sandboxed_l2(machine):
    """Security review L2: the digest is computed from the policy's TEXT at check time, never read from its marker
    line. A person's program could write a looser policy that claims Blackbox's digest and start the real launcher."""
    machine.sandboxed_run(policy=machine.policy("loose.policy", digest=DIGEST, body="rw /etc/blackbox-test\n"))
    assert machine.check() is SandboxCheck.NOT_SANDBOXED


def test_the_shared_profile_without_an_agent_line_is_recognised_l2(machine):
    _text, shared = _signed(agent="")
    machine.sandboxed_run(policy=machine.policy("agents.policy", agent=""), scope=SCOPE.replace(DIGEST[:12], shared[:12]))
    assert machine.check(digests={shared}) is SandboxCheck.SANDBOXED


def test_the_check_accepts_exactly_what_the_renderer_signs_through_the_one_formula(tmp_path, monkeypatch):
    """Drift guard (DEC-PENDING-de4b5b): the check reads a policy's digest through ``profiles.verified_digest``, the ONE
    formula; a Linux profile written by the real ``profiles.render_signed`` (an agent's own, and the shared one) is
    recognised by the digest Blackbox records for it, and the same text with one line changed is not."""
    from plugins.blackbox.shields.contract import ShieldMode
    from plugins.blackbox.shields.files import sandbox
    from plugins.blackbox.shields.files.sandbox import permissions, profiles
    from plugins.blackbox.shields.files.sandbox.permissions.model import Settings
    from plugins.blackbox.shields.files.sandbox.platform.linux import probe, profile
    home = Path(os.path.realpath(tmp_path))
    for name, value in (("HOME", home), ("HERMES_HOME", home / ".hermes"), ("BLACKBOX_HOME", home / ".hermes" / "blackbox")):
        monkeypatch.setenv(name, str(value))
    monkeypatch.setattr(probe, "probe", lambda *_args, **_kw: {"must_close": True, "placeholders": True})
    monkeypatch.setattr(profiles.platform, "render", profile.render)   # Linux's renderer on every OS running this
    folder = home / "sandbox"
    for agent, name in (("claude-code", "profiles/claude-code.policy"), ("", "agents.policy")):
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(profiles.render_signed(sandbox.policy(ShieldMode(enabled=True)), permissions.allowances(Settings(), agent, str(home)), agent=agent), encoding="utf-8")
        recorded = profiles.digest_of(str(path))
        argv = ["blackbox-sandbox", "run", "--policy", str(path), "--", "claude"]
        assert sandboxed._policy_digest(argv, str(folder), frozenset({recorded})) == recorded != ""
        path.write_text(path.read_text(encoding="utf-8") + "ro /changed-after-writing\n", encoding="utf-8")
        assert sandboxed._policy_digest(argv, str(folder), frozenset({recorded})) == ""


@pytest.mark.parametrize("where", ["profiles/claude-code.policy", "profiles/claude-code.once.policy",
                                   "profiles/claude-code.run.4242.policy", "profiles/claude-code/0123456789abcdef.policy"],
                         ids=["own profile", "allow-once copy", "per-run copy", "project profile"])
def test_every_profile_of_the_agent_is_recognised_without_being_told_the_agent_l2(machine, where):
    """The session check passes digests and a start time only (as session_check does): the agent a policy belongs to
    is read from its path, so its text-computed digest matches the one Blackbox rendered."""
    (machine.policies / where).parent.mkdir(parents=True, exist_ok=True)
    machine.sandboxed_run(policy=machine.policy(where))
    assert machine.check() is SandboxCheck.SANDBOXED


@pytest.mark.parametrize("status", ["Name:\tx\nPPid:\t180\nNoNewPrivs:\nSeccomp:\t2\n", "Name:\tx\nPPid:\t180\nNoNewPrivs:\t\n\n1\n"],
                         ids=["empty, then another field", "empty, then a bare 1"])
def test_a_status_field_is_read_on_its_own_line_only(machine, status):
    """A field is its own line's value: an empty ``NoNewPrivs:`` is unreadable (COULD_NOT_TELL), never the next line's
    word (a pattern whose whitespace crossed lines read ``Seccomp:`` or a stray ``1`` as its value)."""
    machine.sandboxed_run()
    (machine.proc / str(AGENT) / "status").write_text(status, encoding="utf-8")
    assert machine.check() is SandboxCheck.COULD_NOT_TELL
