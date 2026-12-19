"""Sandbox permissions — opening links and apps through Blackbox (``open-links`` / ``open-apps``)
(plugins/blackbox/shields/files/sandbox/brokered/, platform/macos/opener.py, shims.open_shim;
design "Sandbox permissions" 2026-11-23, build step 13, local-only).

Contracts (red on the base ed4152ceac: inside the sandbox ``open https://…`` failed with
LaunchServices' -54 — a ``gh auth login --web`` sign-in could not finish — and there was no way to
open a file in an app):
* a link is opened only when it is one http/https address with a host and no user name, the
  threat graph does not list it (and could be asked), and ``open-links`` allows it;
  ``file://`` and every other scheme are refused;
* a file is opened only in an installed app that does not run commands or drive other apps
  (never Terminal, iTerm, Script Editor, Automator, Shortcuts), only an existing file that is
  neither protected nor Blackbox's own, and only when ``open-apps`` allows it (ask by default);
* the ``open`` stand-in sends a link, ``open -a App file`` or a folder to the broker and refuses
  every other form;
* LaunchServices stays closed in the profile (``(deny lsopen)`` is in the never-list);
* (wave 9, KI-632's pattern for every broker) each door answers a JOB at once; the link's threat
  check and the opening run in it, failing closed (the job's ``refused``).
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading

import pytest

from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import mode as files_mode
from plugins.blackbox.shields.files.sandbox import brokered, platform as sandbox_platform
from plugins.blackbox.shields.files.sandbox.brokered import open_apps, open_links
from plugins.blackbox.shields.files.sandbox.permissions import requests
from plugins.blackbox.shields.files.sandbox.platform.macos import opener, shims
from plugins.blackbox.shields.shield_api import ShieldApiError, ShieldContext
from tests.waiting import wait_until

MAC = pytest.mark.skipif(sys.platform != "darwin", reason="the open stand-in is macOS's")


@pytest.fixture(autouse=True)
def setting(monkeypatch, tmp_path):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    (real / "bb").mkdir()
    (real / "shop").mkdir()
    (real / "shop" / "a.pdf").write_text("pdf", encoding="utf-8")
    (real / "Vault").mkdir()
    (real / "Vault" / "s.pdf").write_text("s", encoding="utf-8")
    for app in ("Preview", "Terminal"):
        (real / "Applications" / f"{app}.app").mkdir(parents=True)
    monkeypatch.setattr(opener, "APP_FOLDERS", (str(real / "Applications"),))
    # a temp folder is the person's, never root's: these contracts are about the rest of the check
    monkeypatch.setattr(opener, "trusted", lambda bundle: True)
    # macOS's app finder (Preview.app, Terminal.app), whatever OS runs the test: the Linux runner's
    # facade otherwise reads .desktop entries and finds neither (PR #63's Linux CI)
    monkeypatch.setattr(sandbox_platform, "find_app", opener.find_app)
    monkeypatch.setattr(sandbox_platform, "is_driver", opener.is_driver)
    state: dict = {"shields": {"file-shield": {"enabled": True, "protected": ["~/Vault"]}}}
    monkeypatch.setattr(config_mod, "_blackbox_entry", lambda: state)
    opened: list = []
    monkeypatch.setattr(sandbox_platform, "open_url", lambda url: opened.append(("url", url)) or 0)
    monkeypatch.setattr(sandbox_platform, "open_with", lambda app, files: opened.append((os.path.basename(app), files)) or 0)
    requests.reset()
    yield state, opened, real
    requests.reset()


def _context(block=""):
    return ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None,
                         tool_call_verdict=lambda tool, args, agent="": {"decision": "block" if block and block in args["command"] else "",
                                                               "findings": []})


def _ended(started: dict) -> dict:
    """The action-job read once the job a door started has ended."""
    def ended():
        state = brokered.API_READS["action-job"](_context(), {"job": started["job"], "from": "0"})
        return state if state["done"] else None
    return wait_until(ended, what="the brokered action ended")


@pytest.mark.parametrize("argv", [["file:///etc/passwd"], ["javascript:alert(1)"], ["https://user:pw@example.com/"],
                                  ["https://"], ["https://a.example", "https://b.example"], ["https://x.example/\n"]])
def test_only_one_plain_web_link_is_opened(argv):
    with pytest.raises(ShieldApiError):
        open_links.parse(argv)


def test_a_link_is_opened_when_allowed_and_unlisted(setting):
    state, opened, _ = setting
    done = _ended(brokered.API_WRITES["open-link"](_context(), {"argv": ["https://github.com/login/device"], "pid": 4242}))
    assert done["exit"] == 0 and done["lines"] == ["Opened in your browser."] and opened == [("url", "https://github.com/login/device")]
    listed = _ended(brokered.API_WRITES["open-link"](_context(block="evil.example"), {"argv": ["https://evil.example/x"]}))
    assert listed["refused"] == open_links.LISTED and listed["exit"] == 1
    unknown = ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None)
    asked_nothing = _ended(brokered.API_WRITES["open-link"](unknown, {"argv": ["https://github.com/"]}))
    assert asked_nothing["refused"] == open_links.LISTED   # the verdict can not be asked: refused (fail closed)
    state["agent_sandbox"] = {"permissions": [{"permission": "open-links", "mode": "block"}]}
    with pytest.raises(ShieldApiError) as blocked:
        brokered.API_WRITES["open-link"](_context(), {"argv": ["https://github.com/"]})
    assert blocked.value.status == 403 and len(opened) == 1


def test_a_link_is_answered_at_once_while_its_threat_check_is_slow(setting):
    """KI-632's pattern (wave 9): the threat check asks the graph's store, slow during the first
    sync; the door answers with the job before the check ends, and the link opens once it clears."""
    _, opened, _ = setting
    graph_answers = threading.Event()

    def slow_verdict(tool, args, agent=""):
        assert graph_answers.wait(30)
        return {"decision": "", "findings": []}
    slow = ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None, tool_call_verdict=slow_verdict)
    try:
        started = brokered.API_WRITES["open-link"](slow, {"argv": ["https://github.com/login/device"]})
        assert not brokered.API_READS["action-job"](slow, {"job": started["job"], "from": "0"})["done"] and opened == []
    finally:
        graph_answers.set()
    assert _ended(started)["exit"] == 0 and opened == [("url", "https://github.com/login/device")]


def test_a_check_that_fails_refuses_and_a_failing_open_is_told(setting, monkeypatch):
    _, opened, _ = setting
    def broken(tool, args, agent=""):
        raise RuntimeError("store down")
    failing = ShieldContext(network_indicators=lambda: None, ask_assistant=lambda message: None, tool_call_verdict=broken)
    assert _ended(brokered.API_WRITES["open-link"](failing, {"argv": ["https://github.com/"]}))["refused"] and opened == []
    def cannot(url):
        raise OSError("no browser")
    monkeypatch.setattr(sandbox_platform, "open_url", cannot)
    done = _ended(brokered.API_WRITES["open-link"](_context(), {"argv": ["https://github.com/"]}))
    assert done["exit"] == 1 and "no browser" in done["lines"][0]


def test_a_file_opens_only_in_a_safe_app_and_never_a_kept_one(setting):
    state, opened, home = setting
    state["agent_sandbox"] = {"permissions": [{"permission": "open-apps", "mode": "allow"}]}
    done = _ended(brokered.API_WRITES["open-app"](_context(), {"argv": ["-a", "Preview", "a.pdf"], "cwd": str(home / "shop")}))
    assert done["lines"] == ["Opened in Preview."] and opened == [("Preview.app", [str(home / "shop" / "a.pdf")])]
    for argv, status in ((["-a", "Terminal", "a.pdf"], 403), (["-a", "Nope", "a.pdf"], 403), (["-a", "Preview", "../Vault/s.pdf"], 403),
                         (["-a", "Preview", str(home / "bb")], 403), (["-a", "Preview", "missing.pdf"], 400), (["a.pdf"], 400)):
        with pytest.raises(ShieldApiError) as refused:
            brokered.API_WRITES["open-app"](_context(), {"argv": argv, "cwd": str(home / "shop")})
        assert refused.value.status == status, argv
    assert len(opened) == 1


def test_an_action_job_gives_no_install_notice(setting):
    from plugins.blackbox.shields.files.sandbox import packages
    _ended(brokered.API_WRITES["open-link"](_context(), {"argv": ["https://github.com/"]}))
    assert packages.alerts() == []


def test_opening_an_app_asks_by_default(setting):
    _, opened, home = setting
    with pytest.raises(ShieldApiError) as waiting:
        brokered.API_WRITES["open-app"](_context(), {"argv": ["-a", "Preview", "a.pdf"], "cwd": str(home / "shop")})
    assert waiting.value.status == brokered.WAITING and requests.pending()[0].permission == "open-apps" and opened == []


def test_a_driver_app_is_never_found(setting):
    assert opener.find_app("Terminal") == "" and opener.find_app("Preview").endswith("Preview.app")


@MAC
@pytest.mark.parametrize("argv, routed", [
    (["https://github.com/login/device"], "open-link"), (["-a", "Preview", "a.pdf"], "open-app"), (["."], "open-app"),
    (["x.command"], "refused"), (["-R", "a.pdf"], "refused"), (["https://a", "https://b"], "refused"),
])
def test_the_open_stand_in_sends_only_what_blackbox_opens(tmp_path, argv, routed):
    python = tmp_path / "fake-python"
    python.write_text('#!/bin/sh\necho "broker $*"\n', encoding="utf-8")
    python.chmod(0o755)
    shim = tmp_path / "open"
    shim.write_text(shims.open_shim(str(tmp_path), str(python), "http://127.0.0.1:9700"), encoding="utf-8")
    shim.chmod(0o755)
    done = subprocess.run([str(shim), *argv], capture_output=True, text=True, timeout=30, cwd=str(tmp_path), check=False)
    if routed == "refused":
        assert done.returncode == 126 and "refused this (open)" in done.stderr
    else:
        assert f"--action {routed}" in done.stdout


@MAC
def test_launchservices_stays_in_the_never_list(setting):
    from plugins.blackbox.shields.files import sandbox
    from plugins.blackbox.shields.files.sandbox.platform.macos import profile as macos_profile
    from plugins.blackbox.shields.files.sandbox.platform.macos.sbpl import tagged
    text = sandbox.profiles.render_signed(sandbox.policy(files_mode.current()))
    assert tagged(["(deny lsopen)"], macos_profile.PROTECTED)[0] in text.split(macos_profile.NEVER_MARK)[1]


def test_a_folder_alone_opens_in_the_systems_folder_opener_and_never_a_kept_one(setting, monkeypatch):
    """FIX-0616 (BB-LINUX-047): a folder alone opened only through macOS's Finder path; on
    Linux the broker fell to a Finder bundle that does not exist. It now goes to the system's own
    folder opener (``platform.open_folder``: Finder, or ``gio open`` on Linux), with the same checks."""
    state, opened, real = setting
    state["agent_sandbox"] = {"permissions": [{"permission": "open-apps", "mode": "allow"}]}
    shown: list = []
    monkeypatch.setattr(sandbox_platform, "open_folder", lambda path: shown.append(path) or 0)
    done = _ended(brokered.API_WRITES["open-app"](_context(), {"argv": [str(real / "shop")], "pid": 4242}))
    assert done["exit"] == 0 and shown == [str(real / "shop")] and opened == []
    assert done["lines"] == [f"Opened in {sandbox_platform.FOLDER_OPENER}."]
    for kept in (real / "Vault", real / "bb", real / "Applications" / "Preview.app"):
        with pytest.raises(ShieldApiError) as refused:
            brokered.API_WRITES["open-app"](_context(), {"argv": [str(kept)]})
        assert refused.value.status == 403
    assert shown == [str(real / "shop")]


def test_the_linux_openers_hand_a_folder_to_the_broker_and_still_refuse_anything_else(tmp_path):
    from plugins.blackbox.shields.files.sandbox.platform.linux import shims as linux_shims
    stub = tmp_path / "stub.sh"
    stub.write_text("#!/bin/sh\nshift 3\necho \"BROKER $*\"\nexit 0\n", encoding="utf-8")
    stub.chmod(0o755)
    folder = tmp_path / "project"
    folder.mkdir()
    for program, script in (("xdg-open", linux_shims.open_shim(str(tmp_path), str(stub), "http://127.0.0.1:9700")),
                            ("gio", linux_shims.gio_shim(str(tmp_path), str(stub), "http://127.0.0.1:9700"))):
        path = tmp_path / program
        path.write_text(script, encoding="utf-8")
        path.chmod(0o755)
        argv = [str(path), str(folder)] if program == "xdg-open" else [str(path), "open", str(folder)]
        ran = subprocess.run(argv, capture_output=True, text=True, timeout=30, check=False)
        assert ran.returncode == 0 and ran.stdout.strip() == f"BROKER --action open-app {folder}", (program, ran.stdout, ran.stderr)
        refused = subprocess.run(argv[:-1] + [str(tmp_path / "missing")], capture_output=True, text=True, timeout=30, check=False)
        assert refused.returncode == 126


def test_a_file_swapped_for_a_link_after_the_check_is_not_opened(setting, monkeypatch):
    """Security review 2026-12-04 (H4): the file was judged at the door and opened by its path later, in
    the job — swapped for a link to a kept file in between, the kept file was opened outside the sandbox."""
    _, opened, home = setting
    monkeypatch.setattr(files_mode, "protected", lambda current: (str(home / "Vault"),))
    monkeypatch.setattr(open_apps, "decide", lambda *a, **k: None)   # allowed: this contract is about the job
    plain = home / "shop" / "a.pdf"
    planned = open_apps.open_app(_context(), {"argv": ["-a", "Preview", str(plain)], "cwd": str(home / "shop")})
    plain.unlink()
    plain.symlink_to(home / "Vault" / "s.pdf")
    code, words = planned.work()
    assert code == 1 and "changed" in words and opened == []
    plain.unlink()
    plain.write_text("pdf", encoding="utf-8")
    assert open_apps.open_app(_context(), {"argv": ["-a", "Preview", str(plain)], "cwd": str(home / "shop")}).work()[0] == 0
    assert opened == [("Preview.app", [str(plain)])]
