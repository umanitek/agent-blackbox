"""The pre-push guard refuses new commit messages and added lines that name the team's internal
labels or a private product (``plugins/blackbox/devtools/message_labels.py``, DEC-307).

Why: internal team labels reached commit messages on the public fork, twice on one day after the
guard existed, because it was never installed. The decision was to rewrite nothing already pushed
and to stop new ones at the push, installed once for every worktree of the clone, with the
private-name rule (``devtools/private_names.py``) judged at the same gate.

Contracts:
- a push whose new commits name a label is refused by the installed hook, and the remote keeps
  what it had; a clean push goes through;
- only commits the remote does not have on any of its branches are judged, so history already
  pushed never blocks a later push, nor landing a branch that is already on the remote;
- a line a push adds to Blackbox's own files (code, docs, generated files) naming a label is refused too,
  naming the file; text outside them and vendored third-party files are not judged, and a label already
  published in a file never blocks a later change to it;
- a label matches as a capitalised whole word: a lower-case word spelling it does not;
- the labels come from Foreman's directory text, one per person's line;
- the live directory's list is kept in the clone's hooks folder and used, with a note, when the
  directory later does not answer; with no list at all the push is refused as unchecked (exit 2);
- the installed hook runs its own copy, so a branch without the tool is still judged;
- installing never replaces another program's pre-push hook: it keeps it and chains to it, with
  the same arguments and refs, and either one refusing refuses the push; uninstalling puts it back;
- a commit message or an added line naming a private product is refused, an added line naming the
  founder too; a vendored third-party file is read for private products only;
- one install guards a push from every worktree of the clone;
- a commit already on the Hermes upstream's branches (a Hermes sync) is not judged;
- a hook copy without the private-name rule beside it refuses the push as unchecked (exit 2).

The labels here are made up. The real ones are read live at push time and never committed.
Every repository is a temporary one, with a local bare remote. Nothing reaches the network.
"""
from __future__ import annotations

import importlib.util
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

DEVTOOLS = Path(__file__).resolve().parents[2] / "plugins" / "blackbox" / "devtools"
SCRIPT = DEVTOOLS / "message_labels.py"
#: The guard's files, copied whole into each test repository's own tree.
GUARD_FILES = ("message_labels.py", "private_names.py", "push_hook.py")

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the installed hook is a sh script")


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"bb_{name}", DEVTOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


message_labels, push_hook, private_names = _load("message_labels"), _load("push_hook"), _load("private_names")
#: A private product's name and the founder's, assembled from the rule's own pieces (this file is public).
PRODUCT = private_names._BRAND.capitalize() + " " + private_names._APP
FOUNDER = private_names._FIRST.capitalize()

#: Made-up labels, in the directory's own shape (see DIRECTORY_LINE).
DIRECTORY_TEXT = (
    "THE ORGANISATION \u2014 Example (the directory):\n"
    "  YOU ARE Zorblat \u2014 Maintainer, Open Source department.\n"
    "  Your manager: Project Manager \u2014 Project Manager.\n"
    "Review:\n"
    "  Quexa \u2014 Reviewer \u00b7 owns: code review\n"
    "  Project Manager \u2014 Project Manager [manager] \u00b7 owns: assignments\n"
)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A clone with the guard installed (its own copy of the script) and a local bare remote."""
    for name, value in {"HOME": str(tmp_path), "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                        "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
                        "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid"}.items():
        monkeypatch.setenv(name, value)
    labels = tmp_path / "labels.txt"
    labels.write_text("# made-up labels\nZorblat\nQuexa\n", encoding="utf-8")
    monkeypatch.setenv("BLACKBOX_TEAM_LABELS_FILE", str(labels))
    remote, work = tmp_path / "remote.git", tmp_path / "work"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True)
    tool = work / "plugins" / "blackbox" / "devtools" / "message_labels.py"
    tool.parent.mkdir(parents=True)
    for name in GUARD_FILES:
        (tool.parent / name).write_bytes((DEVTOOLS / name).read_bytes())
    _git(work, "remote", "add", "origin", str(remote))
    _commit(work, "start: the tool")
    _git(work, "push", "-q", "origin", "main")
    installed = subprocess.run([sys.executable, str(tool), "--install-hook"], cwd=work, capture_output=True, text=True,
                               encoding="utf-8", check=False)
    assert installed.returncode == 0, installed.stdout + installed.stderr
    return work


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, encoding="utf-8", check=False)


def _commit(repo: Path, message: str) -> None:
    (repo / "change.txt").write_text(message, encoding="utf-8")
    _git(repo, "add", "-A")
    assert _git(repo, "commit", "-q", "-m", message).returncode == 0


def _remote_head(repo: Path) -> str:
    return _git(repo, "ls-remote", "origin", "refs/heads/main").stdout.split()[0]


def test_a_push_naming_a_label_is_refused_and_the_remote_keeps_what_it_had(repo):
    before = _remote_head(repo)
    _commit(repo, "fix: the parser, as Quexa asked\n\nDirected-By: human")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0
    assert "names: Quexa" in pushed.stderr
    assert _remote_head(repo) == before


def test_a_clean_push_goes_through(repo):
    _commit(repo, "fix: the parser reads a quoted word\n\nDirected-By: human")
    assert _git(repo, "push", "origin", "main").returncode == 0
    assert _remote_head(repo) == _git(repo, "rev-parse", "HEAD").stdout.strip()


def test_history_already_on_the_remote_never_blocks_a_later_push(repo):
    _commit(repo, "docs: a note for Zorblat")
    assert _git(repo, "push", "--no-verify", "origin", "main").returncode == 0     # already public
    _commit(repo, "docs: a plain follow-up")
    assert _git(repo, "push", "origin", "main").returncode == 0


def test_landing_a_branch_already_on_the_remote_judges_none_of_its_commits_again(repo):
    _git(repo, "checkout", "-q", "-b", "topic")
    _commit(repo, "feat: what Zorblat built")
    assert _git(repo, "push", "--no-verify", "origin", "topic").returncode == 0      # already public
    _git(repo, "checkout", "-q", "main")
    assert _git(repo, "merge", "-q", "--no-ff", "-m", "merge: the topic branch", "topic").returncode == 0
    assert _git(repo, "push", "origin", "main").returncode == 0


def test_a_new_branch_is_judged_on_the_commits_no_remote_branch_has(repo):
    _git(repo, "checkout", "-q", "-b", "topic")
    _commit(repo, "feat: what Zorblat built")
    pushed = _git(repo, "push", "origin", "topic")
    assert pushed.returncode != 0 and "names: Zorblat" in pushed.stderr
    assert _git(repo, "ls-remote", "origin", "refs/heads/topic").stdout == ""


def _add(repo: Path, relative: str, text: str, message: str) -> None:
    target = repo / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    _git(repo, "add", "-A")
    assert _git(repo, "commit", "-q", "-m", message).returncode == 0


def test_text_a_push_adds_to_blackbox_files_naming_a_label_is_refused(repo):
    before = _remote_head(repo)
    _add(repo, "plugins/blackbox/engine/routes.py", '"""The routes, as Quexa drew them."""\n', "feat: the routes")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0
    assert "plugins/blackbox/engine/routes.py" in pushed.stderr and "names: Quexa" in pushed.stderr
    assert _remote_head(repo) == before


def test_text_outside_blackbox_files_and_in_vendored_files_is_not_judged(repo):
    _add(repo, "agent/host_notes.md", "Quexa\n", "docs: a Hermes note")
    _add(repo, "plugins/blackbox/kernel/public_suffix/public_suffix_list.dat", "// Submitted by Quexa\n",
         "chore: the public suffix list")
    assert _git(repo, "push", "origin", "main").returncode == 0


def test_a_label_already_published_in_a_file_never_blocks_a_later_change_to_it(repo):
    _add(repo, "plugins/blackbox/docs/notes.md", "Written with Zorblat.\n", "docs: notes")
    assert _git(repo, "push", "--no-verify", "origin", "main").returncode == 0     # already public
    _add(repo, "plugins/blackbox/docs/notes.md", "Written with Zorblat.\nA plain second line.\n", "docs: more")
    assert _git(repo, "push", "origin", "main").returncode == 0


def test_only_a_capitalised_whole_word_is_a_label():
    labels = frozenset({"Quexa", "Zorblat"})
    assert message_labels.labels_in("merge eng/parser-quexa-2; Zorblatish; QUEXA", labels) == []
    assert message_labels.labels_in("Quexa's review, then Zorblat and Quexa again", labels) == ["Quexa", "Zorblat"]


def test_the_labels_are_read_from_the_directory_text_one_per_persons_line():
    assert message_labels.labels_from_directory_text(DIRECTORY_TEXT) == frozenset({"Zorblat", "Quexa"})


def test_without_a_label_list_the_push_is_refused_as_unchecked(repo, monkeypatch):
    monkeypatch.delenv("BLACKBOX_TEAM_LABELS_FILE")
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))                                  # a port nothing listens on
    monkeypatch.setenv("FOREMAN_DAEMON_URL", f"http://127.0.0.1:{closed.getsockname()[1]}")
    try:
        _commit(repo, "fix: a plain message")
        checked = subprocess.run([sys.executable, str(SCRIPT), "--check", "origin/main..HEAD"], cwd=repo,
                                 capture_output=True, text=True, encoding="utf-8", check=False)
    finally:
        closed.close()
    assert checked.returncode == 2
    assert "not checked" in checked.stderr


def test_the_hook_runs_its_own_copy_so_a_branch_without_the_tool_still_pushes(repo):
    _git(repo, "checkout", "-q", "--orphan", "older")
    _git(repo, "rm", "-rq", "--cached", ".")
    for path in sorted(repo.rglob("*"), reverse=True):
        if ".git" not in path.parts and path.is_file():
            path.unlink()
    _commit(repo, "chore: a branch from before the tool")
    assert not (repo / "plugins").exists() or not any((repo / "plugins").rglob("*.py"))
    assert _git(repo, "push", "origin", "older").returncode == 0
    _commit(repo, "chore: and one for Zorblat")
    pushed = _git(repo, "push", "origin", "older")
    assert pushed.returncode != 0 and "names: Zorblat" in pushed.stderr


class _Directory:
    """A stand-in for Foreman's team directory on a loopback port, answering DIRECTORY_TEXT."""

    def __init__(self):
        import http.server
        import threading

        class Answer(http.server.BaseHTTPRequestHandler):
            def do_GET(self):                                          # the stdlib names it so
                body = DIRECTORY_TEXT.encode("utf-8")
                self.send_response(200)
                self.send_header("content-type", "text/plain; charset=utf-8")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Answer)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def test_the_live_directory_is_kept_and_used_when_it_later_does_not_answer(repo, monkeypatch):
    monkeypatch.delenv("BLACKBOX_TEAM_LABELS_FILE")
    directory = _Directory()
    monkeypatch.setenv("FOREMAN_DAEMON_URL", directory.url)
    _commit(repo, "fix: a plain message")
    assert _git(repo, "push", "origin", "main").returncode == 0           # read live, and kept
    directory.close()                                                     # Foreman away now
    _commit(repo, "fix: what Quexa asked for")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0 and "names: Quexa" in pushed.stderr
    assert "checked against the labels last read" in pushed.stderr


#: A stand-in for a pre-push hook another program installed first, shaped like scripts/check's
#: (its marker line and its loop over the refs on stdin). It records its arguments and every
#: local sha it was handed, then exits with ``$PRIOR_EXIT``.
PRIOR_HOOK = """#!/usr/bin/env bash
# hermes-agent scripts/check hook (`scripts/check --install-hook`; skip once with --no-verify)
echo "args: $*" >> "$PRIOR_LOG"
while read -r _ local_sha _ _; do echo "sha: $local_sha" >> "$PRIOR_LOG"; done
exit "${PRIOR_EXIT:-0}"
"""


def _hooks(repo: Path) -> Path:
    hooks = Path(_git(repo, "rev-parse", "--git-path", "hooks").stdout.strip())
    return hooks if hooks.is_absolute() else repo / hooks


def _install(repo: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(SCRIPT), "--install-hook"], cwd=repo, capture_output=True,
                          text=True, encoding="utf-8", check=False)


@pytest.fixture
def chained(repo, tmp_path, monkeypatch):
    """The repo with the guard uninstalled, the prior hook in place, then the guard installed again."""
    assert subprocess.run([sys.executable, str(SCRIPT), "--uninstall-hook"], cwd=repo, capture_output=True,
                          text=True, encoding="utf-8", check=False).returncode == 0
    prior = _hooks(repo) / "pre-push"
    prior.write_text(PRIOR_HOOK, encoding="utf-8")
    prior.chmod(0o755)
    log = tmp_path / "prior.log"
    monkeypatch.setenv("PRIOR_LOG", str(log))
    installed = _install(repo)
    assert installed.returncode == 0, installed.stdout
    return log


def test_installing_keeps_the_hook_that_was_there_and_runs_it_with_the_same_refs(repo, chained):
    assert (_hooks(repo) / push_hook.CHAINED_HOOK).read_text(encoding="utf-8") == PRIOR_HOOK
    _commit(repo, "fix: a plain message")
    head = _git(repo, "rev-parse", "HEAD").stdout.strip()
    assert _git(repo, "push", "origin", "main").returncode == 0
    lines = chained.read_text(encoding="utf-8").splitlines()
    assert lines[0].startswith("args: origin ") and lines[1:] == [f"sha: {head}"]


def test_the_kept_hook_refusing_refuses_the_push(repo, chained, monkeypatch):
    monkeypatch.setenv("PRIOR_EXIT", "1")
    before = _remote_head(repo)
    _commit(repo, "fix: a plain message")
    assert _git(repo, "push", "origin", "main").returncode != 0
    assert _remote_head(repo) == before


def test_a_refused_label_stops_the_push_before_the_kept_hook_runs(repo, chained):
    _commit(repo, "fix: what Quexa asked for")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0 and "names: Quexa" in pushed.stderr
    assert not chained.exists()


def test_installing_again_keeps_the_chain_and_uninstalling_puts_the_hook_back(repo, chained):
    assert _install(repo).returncode == 0
    assert (_hooks(repo) / push_hook.CHAINED_HOOK).read_text(encoding="utf-8") == PRIOR_HOOK
    removed = subprocess.run([sys.executable, str(SCRIPT), "--uninstall-hook"], cwd=repo, capture_output=True,
                             text=True, encoding="utf-8", check=False)
    assert removed.returncode == 0
    assert (_hooks(repo) / "pre-push").read_text(encoding="utf-8") == PRIOR_HOOK
    assert not (_hooks(repo) / push_hook.CHAINED_HOOK).exists()


def test_two_other_hooks_are_both_kept_and_nothing_is_moved(repo, chained):
    hooks = _hooks(repo)
    (hooks / "pre-push").write_text("#!/bin/sh\necho a third program\n", encoding="utf-8")
    installed = _install(repo)
    assert installed.returncode == 1
    assert (hooks / "pre-push").read_text(encoding="utf-8") == "#!/bin/sh\necho a third program\n"
    assert (hooks / push_hook.CHAINED_HOOK).read_text(encoding="utf-8") == PRIOR_HOOK


#: A first push this long once took one git process per commit and held the push for minutes.
MANY_COMMITS = 500
#: The ``git log`` commands one judgement may start for one pushed ref, however many commits it
#: reads: one for the messages, one for the added text. WHY a count and not a time: a count does
#: not move with the machine.
LOG_CALLS_PER_REF = 2


def test_a_first_push_of_many_commits_is_judged_with_two_git_logs(repo, tmp_path, monkeypatch):
    stream = []
    for number in range(MANY_COMMITS):
        message = "chore: one of many for Zorblat" if number == 7 else f"chore: one of many, {number}"
        stream.append(f"commit refs/heads/many\ncommitter Test <test@example.invalid> {1700000000 + number} +0000\n"
                      f"data {len(message)}\n{message}\n" + ("" if number else "deleteall\n"))
    imported = subprocess.run(["git", "fast-import", "--quiet"], cwd=repo, input="".join(stream), text=True,
                              encoding="utf-8", capture_output=True, check=False)
    assert imported.returncode == 0, imported.stderr
    _git(repo, "update-ref", "-d", "refs/remotes/origin/main")       # no remote branch: every commit is new
    trace = tmp_path / "git-trace.log"
    monkeypatch.setenv("GIT_TRACE", str(trace))        # git logs every git command it starts, children too
    pushed = _git(repo, "push", "origin", "many")
    monkeypatch.delenv("GIT_TRACE")
    assert pushed.returncode != 0 and "names: Zorblat" in pushed.stderr
    reads = [line for line in trace.read_text(encoding="utf-8").splitlines()
             if "built-in: git log" in line or "built-in: git rev-list" in line]
    assert len(reads) <= LOG_CALLS_PER_REF, f"{len(reads)} git log / rev-list calls for one ref"


def test_a_commit_message_naming_a_private_product_is_refused(repo):
    before = _remote_head(repo)
    _commit(repo, f"feat: what the {PRODUCT} build needs\n\nDirected-By: human")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0 and "names: product name" in pushed.stderr
    assert _remote_head(repo) == before


def test_an_added_line_naming_a_private_product_or_the_founder_is_refused(repo):
    _add(repo, "plugins/blackbox/docs/addons.md", f"Works with {PRODUCT}.\n", "docs: add-ons")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0
    assert "plugins/blackbox/docs/addons.md" in pushed.stderr and "product name" in pushed.stderr
    _git(repo, "reset", "-q", "--hard", "origin/main")
    _add(repo, "docs/credits.md", f"Decided by {FOUNDER}.\n", "docs: credits")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0 and "founder's name" in pushed.stderr


def test_a_vendored_file_is_read_for_private_products_only(repo):
    vendored = "plugins/blackbox/kernel/public_suffix/public_suffix_list.dat"
    _add(repo, vendored, f"// Submitted by {FOUNDER}\n", "chore: the public suffix list")
    assert _git(repo, "push", "origin", "main").returncode == 0
    _add(repo, vendored, f"// Submitted by {FOUNDER}\n// for {PRODUCT}\n", "chore: the list again")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0 and "product name" in pushed.stderr


def test_one_install_guards_a_push_from_every_worktree(repo, tmp_path):
    other = tmp_path / "other-worktree"
    assert _git(repo, "worktree", "add", "-q", "-b", "elsewhere", str(other)).returncode == 0
    _commit(other, "fix: what Quexa asked for")
    pushed = _git(other, "push", "origin", "elsewhere")
    assert pushed.returncode != 0 and "names: Quexa" in pushed.stderr
    assert _git(repo, "ls-remote", "origin", "refs/heads/elsewhere").stdout == ""


def test_commits_already_on_the_hermes_upstream_are_not_judged(repo, tmp_path):
    upstream = tmp_path / "hermes.git"
    subprocess.run(["git", "init", "-q", "--bare", str(upstream)], check=True)
    _git(repo, "remote", "add", "hermes", str(upstream))
    _git(repo, "checkout", "-q", "-b", "sync")
    _commit(repo, f"feat: the {private_names._APP} app's window, by Quexa")    # Hermes's own history
    assert _git(repo, "push", "--no-verify", "hermes", "sync:main").returncode == 0
    _git(repo, "fetch", "-q", "hermes")
    assert _git(repo, "push", "origin", "sync").returncode == 0


def test_a_hook_copy_without_the_private_name_rule_refuses_as_unchecked(repo):
    (_hooks(repo) / push_hook.COPIES["private_names.py"]).unlink()
    before = _remote_head(repo)
    _commit(repo, "fix: a plain message")
    pushed = _git(repo, "push", "origin", "main")
    assert pushed.returncode != 0 and "not checked" in pushed.stderr
    assert _remote_head(repo) == before
