#!/usr/bin/env python3
"""Refuse a push whose new commit messages, or the text it adds to Blackbox's files, name a team label.

The people and agents who build Blackbox go by short internal labels (one capitalised word
each). Those labels are how the team talks among itself. They never belong in a commit
message on a public branch, nor in Blackbox's code, docs or generated files (a docstring can
reach the public API spec the SDK generator writes). This is a pre-push guard. It sits beside
the private-name guard (``tests/plugins/test_blackbox_no_private_products.py``), which keeps
private product names out of the files.

Two things are judged in each commit the remote does not have yet: its message, and every line
it adds under :data:`TEXT_PATHS` (Blackbox's own files). Only added lines are read, so a label
already published in a file never blocks a later change to that file: what is on a remote
stays as it is, as for messages.

Usage::

    python3 plugins/blackbox/devtools/message_labels.py --install-hook   # once per clone
    python3 plugins/blackbox/devtools/message_labels.py --uninstall-hook # and back
    python3 plugins/blackbox/devtools/message_labels.py --check <rev-range> [--labels-file F]

As a pre-push hook, git runs it with the remote's name and URL as arguments, and one line per
ref on stdin (``<local ref> <local sha> <remote ref> <remote sha>``). A pre-push hook that was
there first (scripts/check's, lefthook's) is kept, unchanged, and run after this guard with the
same arguments and refs (see :func:`install_hook`). It checks every commit
being pushed that the remote does not already have, on the ref it updates or on any other of
its branches (so landing a branch that is already on the remote judges nothing again). A deleted
ref is skipped. Commits already pushed are never judged again: what is on a remote stays as it is.

Where the labels come from (WHY: the list is never committed, because this repository is
public and the team changes):

1. ``--labels-file`` or ``BLACKBOX_TEAM_LABELS_FILE``: one label per line, ``#`` comments.
2. Otherwise the live team directory, from the local Foreman at ``FOREMAN_DAEMON_URL``
   (default ``http://127.0.0.1:4100``), ``GET /api/team/directory``, asked for the main
   checkout. WHY the main checkout: Foreman knows a project by it and answers at once, while a
   worktree's path can take seconds, or get no answer for a folder Foreman does not know. The
   answer is text meant for people: one line per person, ``<Label> — <role>``. The parser
   keeps the one-word, capitalised names at the start of such a line.

A label matches as a whole, capitalised word. The match is case-sensitive, so a lower-case
word that happens to spell a label (a branch suffix, a setting called ``max``) is not a
label. Each list the directory gives is kept in the clone's hooks folder (inside ``.git``). When
the directory does not answer in time, the push is checked against that last list and says so.
WHY: Foreman can be busy for a minute, and the team changes far more slowly than that. A guard
with no list at all has NOT checked the push: it refuses and says why (the project's standard for
a check that cannot read its input). ``git push --no-verify`` skips it once, as with every git
hook.

Exit status: 0 when nothing names a label. 1 when a message names one (each commit and word
is listed). 2 when the label list could not be read. Stdlib only, and nothing in the plugin
imports it.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Iterable, Optional, Sequence

#: The all-zero object id git sends for a ref that does not exist on one side.
ZERO_SHA = "0" * 40
#: Foreman's address when ``FOREMAN_DAEMON_URL`` is not set.
DEFAULT_FOREMAN = "http://127.0.0.1:4100"
#: How long one git command may take (a hook must never hang a push).
GIT_TIMEOUT_SECONDS = 60
#: How long the directory read may take before the push is refused as unchecked.
DIRECTORY_TIMEOUT_SECONDS = 10
#: The last list the directory gave, kept in the clone's hooks folder (inside ``.git``, never
#: committed) for a push made while Foreman is slow or away.
LAST_LABELS = "blackbox-team-labels.txt"
#: A label: one capitalised word of letters.
LABEL_SHAPE = re.compile(r"^[A-Z][a-z]{1,30}$")
#: One person's line in the directory text: an indented label (optionally after ``YOU ARE``
#: or before `` (you)``), then an em dash.
DIRECTORY_LINE = re.compile(r"^\s+(?:YOU ARE )?([A-Z][a-z]{1,30})(?: \(you\))? \u2014 ", re.MULTILINE)
#: The mark that tells this guard's own hook file from another program's.
HOOK_MARK = "# blackbox message-labels guard"
#: The guard's own copy beside the hook. WHY a copy: a push from a branch cut before this tool
#: existed has no script in its tree, and a hook that called the tree's copy would then fail
#: every such push. ``--install-hook`` again refreshes the copy.
HOOK_COPY = "blackbox-message-labels.py"
#: Where a pre-push hook that was there first is kept, unchanged, and run after this guard.
#: Not a name git runs by itself. ``--uninstall-hook`` moves it back.
CHAINED_HOOK = "pre-push.before-blackbox"
#: WHY stdin is read once and handed to both: git writes the pushed refs to the hook's stdin a
#: single time, and the chained hook (scripts/check's, lefthook's) reads the same lines.
HOOK_BODY = f"""#!/bin/sh
{HOOK_MARK} (plugins/blackbox/devtools/message_labels.py --install-hook; skip once with --no-verify)
here="$(dirname "$0")"
refs="$(cat)"
feed() {{ if [ -n "$refs" ]; then printf '%s\\n' "$refs"; fi; }}
feed | python3 "$here/{HOOK_COPY}" "$@" || exit $?
if [ -e "$here/{CHAINED_HOOK}" ]; then
  feed | "$here/{CHAINED_HOOK}" "$@" || exit $?
fi
exit 0
"""


class LabelsUnavailable(Exception):
    """The label list could not be read, so nothing was checked."""


def labels_from_directory_text(text: str) -> frozenset[str]:
    """The labels in Foreman's directory text: the capitalised one-word names that open a line."""
    return frozenset(DIRECTORY_LINE.findall(text))


def labels_from_file(path: Path) -> frozenset[str]:
    """The labels in a file of one label per line. Blank lines and ``#`` comments are ignored."""
    words = (line.split("#", 1)[0].strip() for line in path.read_text(encoding="utf-8-sig").splitlines())
    return frozenset(word for word in words if word)


def labels_from_foreman(base_url: str, repo: Path) -> frozenset[str]:
    """Read the live team directory from the local Foreman. Raises :class:`LabelsUnavailable`."""
    query = urllib.parse.urlencode({"path": str(repo)})
    # WHY no proxy: Foreman is on this machine, and a proxy named in the environment would see the
    # request, the repository's path included (the rule kernel.local_http keeps for the plugin).
    direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with direct.open(f"{base_url.rstrip('/')}/api/team/directory?{query}",
                         timeout=DIRECTORY_TIMEOUT_SECONDS) as answer:
            text = answer.read().decode("utf-8", errors="replace")
    except OSError as failure:
        raise LabelsUnavailable(f"the team directory at {base_url} did not answer ({failure})") from None
    labels = labels_from_directory_text(text)
    if not labels:
        raise LabelsUnavailable(f"the team directory at {base_url} listed no labels")
    return labels


def _from_file(path: Path) -> frozenset[str]:
    try:
        return labels_from_file(path)
    except OSError as failure:
        raise LabelsUnavailable(f"the labels file {path} could not be read ({failure})") from None


def _from_directory(directory_path: Path, kept: Path) -> frozenset[str]:
    """The live directory's labels, kept for next time; the last kept list when it does not answer."""
    try:
        labels = labels_from_foreman(os.environ.get("FOREMAN_DAEMON_URL", DEFAULT_FOREMAN), directory_path)
    except LabelsUnavailable as why:
        if not kept.is_file():
            raise
        print(f"note: {why}; checked against the labels last read from it ({kept})", file=sys.stderr)
        return _from_file(kept)
    # WHY os.replace and not kernel.bounded_files.atomic_write: the hook's copy runs from .git/hooks
    # without the plugin on its path (MAY_REPLACE in tests/plugins/test_blackbox_atomic_write.py).
    staged = kept.with_name(kept.name + ".new")
    staged.write_text("".join(f"{label}\n" for label in sorted(labels)), encoding="utf-8")
    os.replace(staged, kept)
    return labels


def load_labels(labels_file: Optional[str], repo: Path) -> frozenset[str]:
    """The labels to refuse: from the named file when given, else from the live directory."""
    named = labels_file or os.environ.get("BLACKBOX_TEAM_LABELS_FILE", "")
    if named:
        labels = _from_file(Path(named))
    else:
        labels = _from_directory(main_checkout(repo), _hooks_dir(repo) / LAST_LABELS)
    malformed = sorted(label for label in labels if not LABEL_SHAPE.match(label))
    if malformed:
        raise LabelsUnavailable(f"these entries are not one capitalised word: {', '.join(malformed)}")
    return labels


def labels_in(message: str, labels: frozenset[str]) -> list[str]:
    """The labels a message names, each once, in the order they first appear."""
    found: list[str] = []
    for word in re.findall(r"[A-Za-z]+", message):
        if word in labels and word not in found:
            found.append(word)
    return found


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, timeout=GIT_TIMEOUT_SECONDS,
                          text=True, encoding="utf-8", errors="replace").stdout


def main_checkout(repo: Path) -> Path:
    """The main checkout of *repo* (itself when it is not a linked worktree): the folder Foreman knows."""
    common = Path(_git(repo, "rev-parse", "--git-common-dir").strip())
    common = common if common.is_absolute() else repo / common
    return common.resolve().parent


#: Separators for one ``git log`` over many commits: a record per commit, sha then message.
#: git writes them from its ``%x`` placeholders (an argument can not carry a NUL byte).
_RECORD, _FIELD = "\x1e", "\x00"
_LOG_FORMAT = "--format=%H%x00%B%x1e"


def pushed_ranges(remote: str, stdin_lines: Iterable[str]) -> list[list[str]]:
    """The ``git log`` revision arguments for each pushed ref: what the remote does not have yet."""
    ranges = []
    for line in stdin_lines:
        parts = line.split()
        if len(parts) != 4 or parts[1] == ZERO_SHA:          # a malformed line, or a deleted ref
            continue
        local_sha, remote_sha = parts[1], parts[3]
        # WHY every remote branch, not only the one updated: landing a branch already on the remote
        # (a merge into the land branch) brings commits the remote already has under another name.
        already = [f"^{remote_sha}"] if remote_sha != ZERO_SHA else []
        ranges.append([local_sha, *already, "--not", f"--remotes={remote}"])
    return ranges


def messages(repo: Path, ranges: Sequence[Sequence[str]]) -> list[tuple[str, str]]:
    """(sha, full message) of every commit in the ranges, each once.

    WHY one ``git log`` per range and not one per commit: a first push of a long-lived branch
    (or to a remote with no branches yet) can hold thousands of commits, and a process each
    would hold the push for minutes.
    """
    seen: set[str] = set()
    found = []
    for revisions in ranges:
        out = _git(repo, "log", _LOG_FORMAT, *revisions)
        for record in out.split(_RECORD):
            sha, _, message = record.strip("\n").partition(_FIELD)
            if sha and sha not in seen:
                seen.add(sha)
                found.append((sha, message))
    return found


def findings(commits: Iterable[tuple[str, str]], labels: frozenset[str]) -> list[tuple[str, str, list[str]]]:
    """(short sha, subject, labels named) for each commit whose full message names a label."""
    found = []
    for sha, message in commits:
        named = labels_in(message, labels)
        if named:
            found.append((sha[:10], message.splitlines()[0] if message else "", named))
    return found


#: Blackbox's own files, whose added text is judged (git pathspecs; the rest is the Hermes host).
TEXT_PATHS = ("plugins/blackbox", "tests/plugins/test_blackbox_*", "tests/test_blackbox_*",
              "scripts/blackbox-*", "README.md")
#: Files kept as their authors publish them. The names in them are theirs, not the team's.
THIRD_PARTY = (
    # Mozilla's Public Suffix List, vendored whole: each entry names who submitted it.
    "plugins/blackbox/kernel/public_suffix/public_suffix_list.dat",
)


def added_text(repo: Path, ranges: Sequence[Sequence[str]]) -> list[tuple[str, str, str]]:
    """(sha, path, added line) for every line the ranges' commits add to :data:`TEXT_PATHS`.

    One ``git log -p`` per range, as for messages. A binary file shows no lines, and a merge
    commit shows none of its own (what it brings in is judged in the commits it brings).
    """
    pathspecs = [*TEXT_PATHS, *(f":(exclude){path}" for path in THIRD_PARTY)]
    found: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for revisions in ranges:
        out = _git(repo, "log", "-p", "-U0", "--no-color", "--no-ext-diff", "--format=%x1e%H", *revisions,
                   "--", *pathspecs)
        for record in out.split(_RECORD)[1:]:
            sha, _, patch = record.partition("\n")
            if sha in seen:
                continue
            seen.add(sha)
            path = ""
            for line in patch.splitlines():
                if line.startswith("+++ "):
                    path = line[6:] if line.startswith("+++ b/") else ""
                elif line.startswith("+") and path:
                    found.append((sha, path, line[1:]))
    return found


def text_findings(lines: Iterable[tuple[str, str, str]], labels: frozenset[str]) -> list[tuple[str, str, list[str]]]:
    """(short sha, path, labels named) for each file a commit adds label-naming text to."""
    named: dict[tuple[str, str], list[str]] = {}
    for sha, path, line in lines:
        for label in labels_in(line, labels):
            words = named.setdefault((sha[:10], path), [])
            if label not in words:
                words.append(label)
    return [(short, path, words) for (short, path), words in named.items()]


def _hooks_dir(repo: Path) -> Path:
    hooks = Path(_git(repo, "rev-parse", "--git-path", "hooks").strip())
    return hooks if hooks.is_absolute() else repo / hooks


def _is_ours(hook: Path) -> bool:
    return hook.is_file() and HOOK_MARK in hook.read_text(encoding="utf-8-sig", errors="replace")


def install_hook(repo: Path) -> int:
    """Write the pre-push hook and its own copy of this script, keeping any hook that was there.

    A pre-push hook another program installed first (scripts/check's, lefthook's) is moved,
    unchanged, to :data:`CHAINED_HOOK`. The new hook runs this guard, then that hook, with the
    same arguments and the same refs on stdin; either refusing refuses the push. Installing
    again only refreshes the copy. If a kept hook is already there and yet another program's
    hook now sits in front of it, nothing is moved: both are kept and the clash is reported.
    """
    hooks = _hooks_dir(repo)
    hook, chained = hooks / "pre-push", hooks / CHAINED_HOOK
    if hook.exists() and not _is_ours(hook):
        if chained.exists():
            print(f"not installed: {hook} is another program's hook, and {chained} already holds one; "
                  "keep one of them, then install again")
            return 1
        os.replace(hook, chained)                    # a true rename: that hook's bytes and mode stay as they were
        print(f"kept the existing hook as {chained}; it runs after this guard")
    hooks.mkdir(parents=True, exist_ok=True)
    (hooks / HOOK_COPY).write_bytes(Path(__file__).read_bytes())
    hook.write_text(HOOK_BODY, encoding="utf-8")
    hook.chmod(0o755)
    print(f"installed {hook}")
    return 0


def uninstall_hook(repo: Path) -> int:
    """Remove this guard's hook and copy, and put back the hook it kept (if any)."""
    hooks = _hooks_dir(repo)
    hook, chained = hooks / "pre-push", hooks / CHAINED_HOOK
    if not _is_ours(hook):
        print(f"not removed: {hook} is not this guard's hook")
        return 1
    hook.unlink()
    (hooks / HOOK_COPY).unlink(missing_ok=True)
    if chained.exists():
        os.replace(chained, hook)
        print(f"removed this guard; {hook} is the hook that was there before")
    else:
        print(f"removed {hook}")
    return 0


def _report(found: list[tuple[str, str, list[str]]], in_text: list[tuple[str, str, list[str]]]) -> int:
    if not found and not in_text:
        return 0
    if found:
        print("Push refused: these commit messages name the team's internal labels.", file=sys.stderr)
        for short, subject, named in found:
            print(f"  {short} {subject}\n           names: {', '.join(named)}", file=sys.stderr)
    if in_text:
        print("Push refused: these commits add text naming the team's internal labels.", file=sys.stderr)
        for short, path, named in in_text:
            print(f"  {short} {path}\n           names: {', '.join(named)}", file=sys.stderr)
    print("Reword them (git commit --amend, or a new branch), then push again.", file=sys.stderr)
    return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("remote", nargs="?", help="the remote's name (given by git as a pre-push hook)")
    parser.add_argument("url", nargs="?", help="the remote's URL (given by git; unused)")
    parser.add_argument("--labels-file", help="one label per line, instead of the live team directory")
    parser.add_argument("--check", metavar="REV_RANGE", help="judge the commits of a range, e.g. origin/main..HEAD")
    parser.add_argument("--install-hook", action="store_true", help="install this guard as the clone's pre-push hook")
    parser.add_argument("--uninstall-hook", action="store_true", help="remove it and put back the hook it kept")
    options = parser.parse_args(argv)
    repo = Path(_git(Path.cwd(), "rev-parse", "--show-toplevel").strip())
    if options.install_hook:
        return install_hook(repo)
    if options.uninstall_hook:
        return uninstall_hook(repo)
    try:
        labels = load_labels(options.labels_file, repo)
    except LabelsUnavailable as why:
        print(f"Push refused: the commit messages were not checked for team labels: {why}.\n"
              "Start Foreman, or pass --labels-file / set BLACKBOX_TEAM_LABELS_FILE; "
              "git push --no-verify skips this check once.", file=sys.stderr)
        return 2
    ranges = [[options.check]] if options.check else pushed_ranges(options.remote or "origin", sys.stdin)
    return _report(findings(messages(repo, ranges), labels), text_findings(added_text(repo, ranges), labels))


if __name__ == "__main__":
    sys.exit(main())
