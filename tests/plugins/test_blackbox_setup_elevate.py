"""``setup.elevate``: the dashboard's Set up asks for the administrator password through the system's own dialog when
there is no terminal (DEC-355, superseding DEC-354). The one root step is the installer's (its
``helper_as_root_script``), and elevate builds every word of it itself. Contracts:

* it runs only with a single-use TICKET the dashboard's Set up wrote after its asker check. The ticket is bound to
  the action and the helper's version and checksum from the release manifest, lasts ``TICKET_SECONDS``, and is used up
  by the first run, whatever that run's outcome;
* it refuses, before any dialog, when ``BLACKBOX_HELPER_PATH``, ``_SHA256`` or ``_ALLOW_DOWNGRADE`` is in its
  environment, when an AI agent is among its parents or its parents can not be read, or when the helper in its own
  download folder is not the manifest's;
* the root command is ``/bin/sh -c <the installer's own root script> blackbox-netd <its download> <manifest sha>
  <action>`` plus, for install, the person's key folder and own uid: nothing from the environment or the ticket's
  text but the action;
* one dialog at a time, never retried, and an audit row for each request: refused, asked and its answer.

The dialog itself is a stand-in (the conftest refuses real ones); a real one is checked on a VM.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from plugins.blackbox.agent_hooks import Asker
from plugins.blackbox.kernel import root_ticket, system_helper
from plugins.blackbox.setup import elevate

PERSON = Asker(pid=4242, program="/usr/bin/python3", signer="", agent="")


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("BLACKBOX_HOME", str(tmp_path / "bb"))
    # the account's password-database home and $HOME agree, as on a person's machine (their disagreement: its own tests)
    monkeypatch.setattr(system_helper, "account_key_folder", lambda: system_helper.user_key_folder())
    for name in elevate.REFUSED_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    release = root_ticket.release()
    folder = elevate.download_folder()
    folder.mkdir(parents=True)
    return tmp_path, release, folder


def _helper(folder: Path, release: root_ticket.Release, monkeypatch, body: bytes = b"the helper") -> Path:
    """A downloaded helper the manifest names (its checksum stood in for the test's own bytes)."""
    path = folder / root_ticket.HELPER_NAME
    path.write_bytes(body)
    import hashlib
    monkeypatch.setattr(root_ticket, "release", lambda: root_ticket.Release(release.version, hashlib.sha256(body).hexdigest(),
                                                                       release.asset))
    return path


class Dialog:
    """The system's dialog, stood in: what it was asked, and what the person answered."""

    def __init__(self, answer=(0, "installed")):
        self.calls: list[tuple[list[str], str]] = []
        self.answer = answer

    def __call__(self, argv, prompt):
        self.calls.append((list(argv), prompt))
        return self.answer


def _audit(monkeypatch) -> list[dict]:
    rows: list[dict] = []
    monkeypatch.setattr(elevate, "_audit", lambda event, **detail: rows.append({"event": event, **detail}))
    return rows


def _run(action="install", dialog=None, parents=PERSON, env=None, say=None):
    """elevate.run with the system's dialog (the kernel's run_fixed, which elevate calls directly: CR1) stood in."""
    _PATCH["mp"].setattr(elevate.admin_prompt, "run_fixed", dialog or Dialog())
    _PATCH["mp"].setattr(elevate.admin_prompt, "FIXED_DIALOG", True)
    return elevate.run(action, parents=lambda: parents, env=env or {}, secret=_PATCH.get("secret", ""),
                       **({"say": say} if say else {}))


def _issue(action="install"):
    """The click's ticket, its secret kept for the run (as the pipe would hand it to elevate)."""
    ticket, _PATCH["secret"] = root_ticket.issue(action)
    return ticket


_PATCH: dict = {}


@pytest.fixture(autouse=True)
def _patcher(monkeypatch):
    _PATCH["mp"] = monkeypatch
    yield
    _PATCH.clear()


def test_with_a_ticket_the_dialog_runs_the_installers_own_root_script_built_from_fixed_places(home, monkeypatch):
    _, release, folder = home
    helper = _helper(folder, release, monkeypatch)
    rows = _audit(monkeypatch)
    _issue("install")
    dialog = Dialog()
    code, _said = _run(dialog=dialog)
    assert code == 0 and len(dialog.calls) == 1
    argv, prompt = dialog.calls[0]
    sha = root_ticket.release().sha256
    assert argv[:2] == ["/bin/sh", "-c"] and argv[2] == elevate.ROOT_SCRIPT   # a module constant (CR1)
    assert "mktemp -d /var/tmp/blackbox-helper-root" in argv[2]
    assert argv[3:] == ["blackbox-netd", str(helper), sha, "install", "--key-for", str(system_helper.user_key_folder()),
                        "--owner", str(os.getuid())]
    assert release.version in prompt and sha[:12] in prompt
    assert [row["event"] for row in rows] == ["asked", "answered"] and rows[-1]["exit"] == 0


def test_uninstall_runs_without_the_key_and_owner(home, monkeypatch):
    _, release, folder = home
    helper = _helper(folder, release, monkeypatch)
    _issue("uninstall")
    dialog = Dialog()
    assert _run("uninstall", dialog=dialog)[0] == 0
    assert dialog.calls[0][0][3:] == ["blackbox-netd", str(helper), root_ticket.release().sha256, "uninstall"]


def test_without_a_ticket_nothing_is_asked(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    rows = _audit(monkeypatch)
    dialog = Dialog()
    code, said = _run(dialog=dialog)
    assert code != 0 and not dialog.calls and "ticket" in said
    assert [row["event"] for row in rows] == ["refused"]


def test_a_ticket_is_used_up_by_the_first_run_whatever_its_answer(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    cancelled = Dialog(answer=(1, "User canceled. (-128)"))
    assert _run(dialog=cancelled)[0] != 0
    again = Dialog()
    assert _run(dialog=again)[0] != 0 and not again.calls   # never retried on the same click


#: How each mismatched ticket is made from a good one's fields (None: the file is not JSON at all).
BENDS = {
    "other-action": lambda data: {**data, "action": "uninstall"},
    "other-version": lambda data: {**data, "version": "9.9.9"},
    "other-sha": lambda data: {**data, "sha256": "0" * 64},
    "not-json": None,
}


@pytest.mark.parametrize("bend", sorted(BENDS))
def test_a_ticket_that_does_not_match_is_refused(home, monkeypatch, bend):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    path = root_ticket.ticket_file()
    change = BENDS[bend]
    path.write_text(json.dumps(change(json.loads(path.read_text(encoding="utf-8")))) if change else "{", encoding="utf-8")
    dialog = Dialog()
    assert _run(dialog=dialog)[0] != 0 and not dialog.calls


def test_a_ticket_past_its_time_is_refused(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    ticket = _issue("install")
    monkeypatch.setattr(root_ticket.time, "time", lambda: ticket.expires + 1)
    dialog = Dialog()
    assert _run(dialog=dialog)[0] != 0 and not dialog.calls


@pytest.mark.parametrize("name", ["BLACKBOX_HELPER_PATH", "BLACKBOX_HELPER_SHA256", "BLACKBOX_HELPER_ALLOW_DOWNGRADE"])
def test_a_helper_named_by_the_environment_is_refused(home, monkeypatch, name):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    dialog = Dialog()
    code, said = _run(dialog=dialog, env={name: "/tmp/other"})
    assert code != 0 and not dialog.calls and name in said


@pytest.mark.parametrize("parents", [
    Asker(pid=4242, program="/usr/bin/node", signer="", agent="claude-code"),
    Asker(pid=4242, program="/usr/bin/python3", signer="", agent="", read=False),
    Asker(pid=4242, program="/usr/bin/python3", signer="", agent="", scope="claude-code.scope"),
    Asker(pid=0, program="", signer="", agent=""),
], ids=["agent", "unreadable", "agent-sandbox", "unknown"])
def test_an_agent_among_the_parents_or_parents_unread_is_refused(home, monkeypatch, parents):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    dialog = Dialog()
    assert _run(dialog=dialog, parents=parents)[0] != 0 and not dialog.calls


def test_a_download_that_is_not_the_manifests_is_refused_before_the_dialog(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    (folder / root_ticket.HELPER_NAME).write_bytes(b"something else")
    _issue("install")
    dialog = Dialog()
    assert _run(dialog=dialog)[0] != 0 and not dialog.calls


def test_one_dialog_at_a_time(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    seen = []

    def nested(argv, prompt):
        _issue("install")
        inner = Dialog()
        seen.append(_run(dialog=inner))
        _PATCH["mp"].setattr(elevate.admin_prompt, "run_fixed", nested)
        seen.append(inner.calls)
        return 0, "installed"

    assert _run(dialog=nested)[0] == 0
    assert seen[0][0] != 0 and seen[1] == [] and "already" in seen[0][1]


def test_the_root_script_is_word_for_word_the_installers():
    """Two copies by design (CR1: never read from a file at run time), kept equal here."""
    installer = (Path(elevate.__file__).resolve().parents[1] / "blackbox-install.sh").read_text(encoding="utf-8")
    assert "helper_as_root_script() {\n    cat <<'ROOT'\n" + elevate.ROOT_SCRIPT + "ROOT\n}" in installer


def test_a_system_with_no_dialog_asks_nothing(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    monkeypatch.setattr(elevate.admin_prompt, "FIXED_DIALOG", False)
    code, said = elevate.run("install", parents=lambda: PERSON, env={}, secret=_PATCH["secret"])
    assert code == elevate.REFUSED and "no password dialog" in said


@pytest.mark.parametrize("receipt, code, words", [("matches", 0, "installed"), (None, 124, "could not tell"),
                                                  ("other", 124, "could not tell")])
def test_a_window_nobody_answered_is_judged_by_the_helpers_real_state(home, monkeypatch, tmp_path, receipt, code, words):
    """CR2: on exit 124 the root step may have run (a yes just before the window was closed): the receipt decides."""
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    place = tmp_path / "netd-installed"
    if receipt:
        place.write_text(f"sha256 {root_ticket.release().sha256 if receipt == 'matches' else '0' * 64}\nversion x\n",
                         encoding="utf-8")
    monkeypatch.setattr(elevate.system_helper, "RECEIPT", place)
    got, said = _run(dialog=Dialog(answer=(124, "nobody answered")))
    assert got == code and words in said


def test_the_release_is_the_manifests_for_this_machine():
    release = root_ticket.release()
    manifest = (Path(root_ticket.__file__).resolve().parents[2] / "helper" / "release-manifest.txt").read_text(encoding="utf-8")
    assert f"version {release.version}" in manifest and f"{release.sha256}  {release.asset}" in manifest


def test_the_program_asks_nothing_without_one_action(capsys):
    from plugins.blackbox.setup.elevate.__main__ import main
    assert main([]) == elevate.REFUSED and main(["install", "extra"]) == elevate.REFUSED


def test_just_before_the_dialog_it_says_which_helper_the_window_is_for(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    order = []
    dialog = Dialog()
    _run(dialog=lambda argv, prompt: order.append("dialog") or dialog(argv, prompt), say=order.append)
    helper = root_ticket.release()
    assert order[-1] == "dialog" and order[0] == (f"A password window opens now for the system protection helper "
                                                  f"v{helper.version} (checksum {helper.sha256[:12]}).")


def test_the_root_script_hides_pkexecs_caller_from_the_helper(tmp_path):
    """pkexec sets PKEXEC_UID in the root shell it starts; the helper's polkit gate refuses a run that carries it, so
    the root script unsets it before it starts the helper (security review, Linux A2). Run for real, as this user, with
    a stand-in helper that refuses when it sees the variable."""
    import hashlib
    import subprocess
    helper = tmp_path / "blackbox-netd"
    helper.write_text('#!/bin/sh\nif [ -n "${PKEXEC_UID+set}" ]; then echo "saw PKEXEC_UID"; exit 9; fi\necho "ran $1"\n',
                      encoding="utf-8")
    sha = hashlib.sha256(helper.read_bytes()).hexdigest()
    done = subprocess.run(["/bin/sh", "-c", elevate.ROOT_SCRIPT, "blackbox-netd", str(helper), sha, "status"],
                          capture_output=True, text=True, timeout=30, check=False,
                          env={"PATH": "/usr/bin:/bin", "PKEXEC_UID": "1000"})
    assert done.returncode == 0 and "ran status" in done.stdout, done.stdout + done.stderr


# -- the security review's forged-ticket case: every checked field is public, so the click's secret decides ---------

def test_a_ticket_written_from_its_public_fields_is_refused(home, monkeypatch):
    """A ticket an agent writes itself (right action, version, checksum, time) without the click's secret."""
    import json
    import time
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    helper = root_ticket.release()
    path = root_ticket.ticket_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"action": "install", "version": helper.version, "sha256": helper.sha256,
                                "expires": time.time() + 60, "nonce": "0" * 32, "proof": "0" * 64}), encoding="utf-8")
    path.chmod(0o600)
    for secret in ("", "guessed"):
        _PATCH["secret"] = secret
        dialog = Dialog()
        assert _run(dialog=dialog)[0] != 0 and not dialog.calls, secret


def test_the_click_s_secret_is_needed_and_only_its_hash_is_written(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    assert _PATCH["secret"] not in root_ticket.ticket_file().read_text(encoding="utf-8")
    right = _PATCH["secret"]
    _PATCH["secret"] = right[:-1] + ("0" if right[-1] != "0" else "1")
    assert _run(dialog=Dialog())[0] != 0


def test_a_ticket_others_may_read_is_refused(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    root_ticket.ticket_file().chmod(0o644)
    dialog = Dialog()
    assert _run(dialog=dialog)[0] != 0 and not dialog.calls


def test_an_agent_behind_the_run_does_not_use_the_ticket_up(home, monkeypatch):
    """The parents are judged BEFORE the ticket is taken: an agent that starts elevate can not spend the person's click."""
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    agent = Asker(pid=4242, program="/usr/bin/node", signer="", agent="claude-code")
    assert _run(dialog=Dialog(), parents=agent)[0] != 0
    assert root_ticket.ticket_file().exists()
    assert _run(dialog=Dialog())[0] == 0   # the person's own run still has its ticket


def test_the_secret_travels_by_an_inherited_pipe(home):
    import os
    _, secret = root_ticket.issue("install")
    fd = root_ticket.hand_over(secret)
    assert fd >= root_ticket.SECRET_FD_FLOOR   # above the installer's own (exec 9<>/dev/tty)
    try:
        assert root_ticket.read_secret({root_ticket.SECRET_FD_VARIABLE: str(fd)}) == secret
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    assert root_ticket.read_secret({}) == "" and root_ticket.read_secret({root_ticket.SECRET_FD_VARIABLE: "x"}) == ""


def test_the_pipe_survives_the_installer_s_shell_and_its_own_descriptors(home):
    """Through bash (which opens and closes 9 itself, as the installer's terminal probe does) into the root step's
    python, as setup runs it: the secret arrives whole."""
    import os
    import subprocess
    import sys
    _, secret = root_ticket.issue("install")
    fd = root_ticket.hand_over(secret)
    try:
        script = ('exec 9</dev/null; exec 9>&-; "$PY" -I -c "import os; '
                  f'print(os.read(int(os.environ[\'{root_ticket.SECRET_FD_VARIABLE}\']), 256).decode())"')
        done = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=30, check=False,
                              pass_fds=(fd,), env={"PATH": "/usr/bin:/bin", "PY": sys.executable,
                                                   root_ticket.SECRET_FD_VARIABLE: str(fd)})
    finally:
        os.close(fd)
    assert done.stdout.strip() == secret, done.stderr


# -- the key folder root writes the plan key to is the account's own (the security review's finding 3, with the macOS
# -- password-database home): never $HOME alone, which the caller sets ----------------------------------------------

@pytest.mark.parametrize("account", ["no-reader", "unknown", "other"])
def test_an_install_whose_key_folder_is_not_the_accounts_own_is_refused(home, monkeypatch, tmp_path, account):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("install")
    reader = {"no-reader": None, "unknown": lambda: None, "other": lambda: tmp_path / "elsewhere"}[account]
    monkeypatch.setattr(system_helper, "account_key_folder", reader)
    dialog = Dialog()
    code, said = _run(dialog=dialog)
    assert code != 0 and not dialog.calls and "key folder" in said


def test_an_uninstall_needs_no_key_folder(home, monkeypatch):
    _, release, folder = home
    _helper(folder, release, monkeypatch)
    _issue("uninstall")
    monkeypatch.setattr(system_helper, "account_key_folder", None)   # an OS without the reader yet (Linux, for now)
    dialog = Dialog()
    assert _run("uninstall", dialog=dialog)[0] == 0 and dialog.calls


def test_a_manifest_with_no_helper_for_this_machine_is_a_refusal_with_its_row(home, monkeypatch):
    """Review FOLLOW: ``root_ticket.release()`` raises when the release manifest names no helper for this machine;
    outside the refusal chain the run ended in a traceback and left no row, though every request leaves one."""
    rows = _audit(monkeypatch)
    _issue("install")

    def no_helper():
        raise ValueError("the release manifest names no helper for blackbox-netd-plan9-mips")
    monkeypatch.setattr(elevate.root_ticket, "release", no_helper)
    dialog = Dialog()
    code, said = _run(dialog=dialog)
    assert code == elevate.REFUSED and not dialog.calls and "names no helper" in said
    assert [row["event"] for row in rows] == ["refused"] and "names no helper" in rows[0]["reason"]
