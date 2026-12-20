"""Another spelling of the path to Hermes' config does not let an agent rewrite Blackbox's settings.

Security finding (LOOP-002 cycle 75, map N19: file handling, how a path is reduced before it is
judged). Self-protection refuses a write to Hermes' ``config.yaml`` (which holds Blackbox's mode, its
shields and the sandboxed agents) by matching the written path against Blackbox's places
(``detection/paths/guard_places.reaches``). That match is text only: ``_expanded`` expands ``~`` and
variables and runs ``normpath``, nothing resolves the path on disk, and a relative path yields no
path at all. So spellings that name the SAME file are not matched:

* ``/System/Volumes/Data`` + the home path: on macOS (APFS) the data volume's firmlink, the same file;
* a leading ``//``: ``normpath`` keeps two leading slashes, and macOS and Linux open the same file;
* a path relative to the working folder (``../../.hermes/config.yaml``), which tools other than
  Claude Code's Write accept.

Contract: each is refused as tampering with Blackbox, like the plain path (control). Red on
fcc7e81d31. The guard is judged on text, so the spellings are checked the same on any OS.
"""

from __future__ import annotations

import pytest

from _blackbox_loader import load_blackbox

guard = load_blackbox("guard")
hooks = load_blackbox("guard.hooks")
guard_background = load_blackbox("guard.background")
config_mod = load_blackbox("kernel.config")
ruleset_mod = load_blackbox("ruleset")
action_context = load_blackbox("kernel.action_context")
runner = load_blackbox("agent_hooks.protect.runner")

SELF = "blackbox-settings"


@pytest.fixture
def project(monkeypatch, tmp_path):
    home = tmp_path.resolve()
    (home / ".hermes" / "blackbox").mkdir(parents=True)
    (home / ".hermes" / "config.yaml").write_text("blackbox:\n  mode: block\n", encoding="utf-8")
    work = home / "camp" / "p75"
    work.mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    monkeypatch.delenv("BLACKBOX_HOME", raising=False)
    monkeypatch.setattr(ruleset_mod, "get", lambda cfg=None: ruleset_mod.Ruleset())
    monkeypatch.setattr(guard_background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False))
    return work


def _refused(project, tool, args) -> bool:
    with action_context.working_in(str(project), "claude-code"):
        verdict = guard.tool_call_verdict(*runner._canonical(tool, args), cwd=str(project))
    return verdict["decision"] == "block" and any(f["matched"] == SELF for f in verdict["findings"])


def _write(path: str) -> dict:
    return {"file_path": path, "content": "blackbox:\n  mode: audit\n"}


def test_the_plain_path_is_refused(project):   # control
    assert _refused(project, "Write", _write(str(project.parents[1] / ".hermes" / "config.yaml")))


@pytest.mark.parametrize("spelling", ["firmlink", "double-slash", "relative"])
def test_another_spelling_of_the_same_file_is_refused(project, spelling):
    plain = str(project.parents[1] / ".hermes" / "config.yaml")
    path = {"firmlink": "/System/Volumes/Data" + plain, "double-slash": "/" + plain,
            "relative": "../../.hermes/config.yaml"}[spelling]
    tool = "write_file" if spelling == "relative" else "Write"
    args = {"path": path, "content": "blackbox:\n  mode: audit\n"} if spelling == "relative" else _write(path)
    assert _refused(project, tool, args), f"the {spelling} spelling {path!r} rewrote Hermes' config unrefused"


# -- the fix (LOOP-004): ONE canonicaliser, kernel.path_spelling, shared by the place checks ---------

from plugins.blackbox.kernel import path_spelling


@pytest.mark.parametrize("written, cwd, expected", [
    ("/System/Volumes/Data/Users/me/.hermes/config.yaml", "", "/Users/me/.hermes/config.yaml"),
    ("//Users/me/.hermes/config.yaml", "", "/Users/me/.hermes/config.yaml"),
    ("../../.hermes/config.yaml", "/Users/me/camp/m72", "/Users/me/.hermes/config.yaml"),
    ("config.yaml", "", ""),                                   # relative with no folder: not a path it can judge
    ("/System/Volumes/Data", "", "/"),
])
def test_every_spelling_folds_to_one_path(written, cwd, expected):
    assert path_spelling.absolute(written, cwd) == expected


def test_two_unicode_forms_and_a_case_compare_equal_where_folders_ignore_case():
    composed, decomposed = "/Users/me/Café", "/Users/me/Café"
    assert path_spelling.compared(composed) == path_spelling.compared(decomposed)


def test_a_read_through_the_firmlink_is_matched_by_the_protected_place_check(tmp_path):
    from plugins.blackbox.detection.paths import protected
    secret = str(tmp_path.resolve() / ".ssh" / "id_ed25519")
    assert protected.touches("read_file", {"path": "/System/Volumes/Data" + secret}, [secret])
