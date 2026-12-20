"""Judging a path reads the disk once per path, and never a folder the Mac mounts on demand.

``cat /home/ubuntu/x`` on a Mac (a server's path, named in an ordinary command) was looked up once per protected
pattern: thousands of directory-service questions, about 25 s for one call, past the time an agent waits for its
hook. ``/net/<host>`` can ask a server on the network, which the check between an agent and its action never may.
Contracts: the number of lookups does not grow with the number of protected patterns; an on-demand folder is
judged by its text; links and protected places are still found.
"""

from __future__ import annotations

import collections
import os
import pwd
import random

import pytest

from plugins.blackbox.detection import detect_custom_fileaccess, protected_path_touches
from plugins.blackbox.detection.paths.protected import matching, rule
from plugins.blackbox.kernel import path_spelling

ON_DEMAND = ("/home", "/net", "/Network/Servers")


@pytest.fixture
def looked_up(monkeypatch):
    """Every path and user name the checks look up, counted."""
    seen: collections.Counter[str] = collections.Counter()
    real_lstat, real_stat, real_user = os.lstat, os.stat, pwd.getpwnam

    def counted(real, name):
        seen[str(name)] += 1
        return real(name)
    monkeypatch.setattr(os, "lstat", lambda path, *a, **k: (seen.update([str(path)]), real_lstat(path, *a, **k))[1])
    monkeypatch.setattr(os, "stat", lambda path, *a, **k: (seen.update([str(path)]), real_stat(path, *a, **k))[1])
    monkeypatch.setattr(pwd, "getpwnam", lambda name: counted(real_user, name))
    return seen


def _touches(command: str, patterns: list[str]) -> list[str]:
    return [touch.pattern for touch in protected_path_touches("terminal", {"command": command}, patterns)]


MANY = [f"~/kept-{number}/*" for number in range(40)]


@pytest.mark.parametrize("word,name", [("{folder}/plain/x.txt", "{folder}/plain"), ("~nobody-by-this-name/x", "nobody-by-this-name")])
def test_a_path_is_looked_up_the_same_number_of_times_for_one_pattern_and_for_forty(looked_up, tmp_path, word, name):
    folder = os.path.realpath(tmp_path)
    (tmp_path / "plain").mkdir()
    word, name = word.format(folder=folder), name.format(folder=folder)
    counts = []
    for patterns in (MANY[:1], MANY):
        looked_up.clear()
        assert _touches(f"cat {word}", patterns) == []
        counts.append(looked_up[name])
    assert counts[0] == counts[1] <= 4, counts


@pytest.mark.parametrize("path", ["/home/ubuntu/app/x", "/net/some-host/x", "/Network/Servers/h/x", "/home/ubuntu/*.pem", "/System/Volumes/Data/home/u/x"])
def test_a_folder_mounted_on_demand_is_looked_up_once_with_a_time_limit_and_never_listed(looked_up, monkeypatch, path):
    monkeypatch.setattr(path_spelling, "ON_DEMAND", ON_DEMAND, raising=False)
    monkeypatch.setattr(path_spelling, "_mounted", lambda _root: True)
    listed = []
    monkeypatch.setattr(matching.glob, "iglob", lambda *a, **k: listed.append(a) or iter(()))
    path_spelling._kept.clear()
    looked_up.clear()
    _touches(f"cat {path}", MANY)
    protected_path_touches("read_file", {"path": path}, MANY)
    far = sum(count for each, count in looked_up.items() if path_spelling.compared(path_spelling.absolute(each)).startswith(("/home/", "/net/", "/network/", "/system/volumes/data/home/")))
    assert far <= 32 and listed == []   # one lookup per spelling (a few steps each), never one per pattern: 1,707 for 40 patterns before


def test_a_share_that_does_not_answer_is_judged_by_name_in_time(monkeypatch):
    import threading
    monkeypatch.setattr(path_spelling, "ON_DEMAND", ON_DEMAND, raising=False)
    monkeypatch.setattr(path_spelling, "_mounted", lambda _root: True)
    hangs = threading.Event()
    real = os.path.realpath
    monkeypatch.setattr(os.path, "realpath", lambda each, *a, **k: hangs.wait(30) and real(each) if each.startswith("/net/") else real(each, *a, **k))
    path_spelling._kept.clear()
    try:
        for _ in range(20):   # one lookup is under way; the rest do not wait for it
            assert path_spelling.resolved("/net/h/x") == "/net/h/x"
        assert path_spelling.resolved("/net/h/../x") != ""   # a path with ``..`` is looked up as any other
    finally:
        hangs.set()


def test_only_a_real_automount_counts_and_never_a_path_that_climbs_or_ones_own_home(monkeypatch, tmp_path):
    monkeypatch.setattr(path_spelling, "ON_DEMAND", ON_DEMAND, raising=False)
    monkeypatch.setattr(path_spelling, "FOLDS_CASE", True)   # /home and /net mount on demand on a Mac, whose disk folds case
    path_spelling._mounted.cache_clear()
    monkeypatch.setattr(path_spelling, "_mounted", lambda root: root == "/home")
    assert path_spelling.on_demand("/home/u/x") and path_spelling.on_demand("/HOME/u/x") and not path_spelling.on_demand("/net/h/x")
    assert not path_spelling.on_demand("/home/u/../../etc/x") and not path_spelling.on_demand("/home/u/link/../x")
    monkeypatch.setenv("HOME", "/home/Me")
    assert not path_spelling.on_demand("/home/me/x") and not path_spelling.on_demand("/HOME/ME")


def test_a_protected_place_there_is_still_judged_by_its_text(monkeypatch):
    monkeypatch.setattr(path_spelling, "ON_DEMAND", ON_DEMAND, raising=False)
    assert _touches("cat /home/me/secret/key", ["/home/me/secret/*"]) and _touches("tar czf x.tgz /home/me", ["/home/me/secret/*"])
    assert detect_custom_fileaccess("read_file", {"path": "/home/me/secret/../secret/key"}, ["/home/me/secret/*"])
    assert _touches("cat server.k* /home/x/.env*", [".env"])


def test_a_home_that_is_itself_mounted_there_keeps_every_protection(monkeypatch, tmp_path):
    """Some companies mount people's homes under ``/home`` on a Mac: the person's own home is looked up as any home."""
    root = os.path.realpath(tmp_path)
    home = tmp_path / "me"
    (home / "kept").mkdir(parents=True)
    (home / "kept" / "key").write_text("x", encoding="utf-8")
    (home / "link").symlink_to(home / "kept")
    (tmp_path / "meg").mkdir()
    monkeypatch.setenv("HOME", f"{root}/me")
    monkeypatch.setattr(path_spelling, "ON_DEMAND", (root,), raising=False)
    monkeypatch.setattr(path_spelling, "_mounted", lambda _root: True)
    for command in ("cat ~/link/key", f"cat {root}/me/link/key", "cat ~/ke*/k*", "cat ~/kept/key"):
        assert _touches(command, ["~/kept/*"]) == ["~/kept/*"], command
    assert path_spelling.on_demand(f"{root}/meg/x") and path_spelling.on_demand(f"{root}/other") and not path_spelling.on_demand("~/x")


def test_links_wildcards_and_the_home_sign_still_lead_to_the_protected_file(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "kept").mkdir()
    (tmp_path / "kept" / "key").write_text("x", encoding="utf-8")
    (tmp_path / "link").symlink_to(tmp_path / "kept")
    for command in ("cat ~/link/key", f"cat {tmp_path}/ke*/k*", "cat ~/kept/../kept/key", f"cp -r {tmp_path}/link /tmp/x"):
        assert _touches(command, ["~/kept/*"]) == ["~/kept/*"], command


def test_a_home_or_a_variable_that_changes_is_never_judged_by_what_it_was(monkeypatch, tmp_path):
    """What a path's text means is kept between calls, but never past a change of the home or of a variable."""
    for name in ("one", "two"):
        monkeypatch.setenv("HOME", str(tmp_path / name))
        monkeypatch.setenv("PLACE", str(tmp_path / name / "kept"))
        for path in (f"{tmp_path}/{name}/kept/key", "~/kept/key", "$PLACE/key"):
            assert detect_custom_fileaccess("read_file", {"path": path}, ["~/kept/*"]), (name, path)
    assert not detect_custom_fileaccess("read_file", {"path": f"{tmp_path}/one/kept/key"}, ["~/kept/*"])


def test_a_word_no_pattern_can_name_is_not_compared_with_each_of_them(monkeypatch):
    asked: list[str] = []
    real = rule._protects
    monkeypatch.setattr(rule, "_protects", lambda path, *rest: (asked.append(path), real(path, *rest))[1])
    assert _touches("\n".join(f"cp in/{number}.txt out/{number}.txt" for number in range(50)), MANY) == []
    assert asked == []
    assert _touches("cp ~/kept-7/x out/", MANY) == ["~/kept-7/*"] and asked


def _tree(root) -> None:
    """A home with protected places, links into them from beside and above, and folders in other letter cases."""
    for folder in (".ssh", ".aws", "secrets/deep", "work/proj", "Work", "share/mounted"):
        (root / folder).mkdir(parents=True, exist_ok=True)
    for name, text in ((".ssh/id_rsa", "k"), (".aws/credentials", "k"), ("secrets/deep/key.pem", "k"), ("work/.env", "k"), ("work/notes.md", "n")):
        (root / name).write_text(text, encoding="utf-8")
    for link, target in (("work/proj/up", ".."), ("work/keys", ".ssh"), ("share/mounted/home", "."), ("lnk", "secrets"), ("work/proj/aws", ".aws")):
        (root / link).symlink_to(target if target in ("..", ".") else root / target)


PATTERNS = ["~/.ssh/*", "~/.aws/", "~/secrets/", "~/secrets", ".env", "*.pem", "~/.ssh/id_rsa", "~/work/*.md", "~/.AWS/credentials"]
PARTS = ["~", "{root}", "..", ".", "work", "proj", "up", "keys", "aws", "lnk", "share", "mounted", "home", ".ssh", ".SSH", ".aws", "secrets",
         "deep", "id_rsa", "credentials", "key.pem", ".env", "notes.md", "x*", "*", "k*", "Work", "e\u0301", ""]
MODES = ["read", "write", "copy", "tree", "copy-names:*.pem", "copy-names:notes.md"]


def test_the_matcher_answers_as_it_did_before_its_cost_was_cut(monkeypatch, tmp_path):
    """Equal to the frozen matcher on seeded random paths: links, ``..``, trailing slashes, letter case, relative paths
    with and without a known working folder — and with the folders above treated as mounted on demand."""
    from plugins.blackbox.kernel import action_context
    import _blackbox_old_protected_matching as old
    root = os.path.realpath(tmp_path)
    _tree(tmp_path)
    monkeypatch.setenv("HOME", root)
    source, differ, matched = random.Random(20261218), [], 0
    for round_ in range(4000):
        on_demand = round_ % 2 == 1
        monkeypatch.setattr(path_spelling, "ON_DEMAND", (root + "/share", root + "/work") if on_demand else (), raising=False)
        monkeypatch.setattr(path_spelling, "_mounted", lambda _root: True)
        words = [source.choice(PARTS).format(root=root) for _ in range(source.randint(1, 5))]
        path = "/".join(words) + ("/" if source.random() < 0.2 else "")
        mode, folder = source.choice(MODES), source.choice(["", root + "/work/proj", root + "/share/mounted"])
        with action_context.working_in(folder):
            new = [pattern for pattern in PATTERNS if matching._protects(path, matching._candidates(path), mode, pattern)]
            before = [pattern for pattern in PATTERNS if old._protects(path, mode, pattern)]
            quick = matching.could_reach(matching._candidates(path), mode, tuple(PATTERNS))
        if new != before and not (on_demand and path_spelling.on_demand(os.path.join(folder, os.path.expanduser(path)))):
            differ.append((path, mode, folder, before, new))
        assert quick or not new, (path, mode)
        matched += bool(before)
    assert differ == []
    assert matched > 400   # protected places were really reached
