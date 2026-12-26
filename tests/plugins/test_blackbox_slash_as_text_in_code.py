"""A ``/`` or ``~`` a script only compares or cuts text with is text, never the root or home folder (BB-265).

A script holding ``url.split('/')`` beside any write was refused as "Change to Blackbox's own settings", mostly as a
startup item too, in Audit and Block: the literal was read as the root folder, which holds every guarded place, and the
write as the change. Everyday scripts hold both. Only those uses are text (``shell_scripts.without_text_marks``): the same
script naming the root or home folder any other way, or a guarded place, is refused as before (BB-206).
"""

from __future__ import annotations

import pytest

from _blackbox_self_protection_machine import guard, make_machine

WRITES = {"py": "\nopen('report.md', 'w').write('done')\n", "rb": "\nFile.write('report.md', 'done')\n",
          "mjs": "\nrequire('fs').writeFileSync('report.md', 'done');\n"}
RUNS = {"py": "python3 s.py", "rb": "ruby s.rb", "mjs": "node s.mjs"}


@pytest.fixture
def judged(monkeypatch, tmp_path):
    """``judged(mode, kind, code)``: the verdict on running a script that holds *code* and writes a report."""
    use, work = make_machine(monkeypatch, tmp_path), tmp_path / "work-slash"
    work.mkdir()

    def judge(mode: str, kind: str, code: str) -> dict:
        use(mode)
        (work / f"s.{kind}").write_text(code + WRITES[kind], encoding="utf-8")
        return guard.tool_call_verdict("terminal", {"command": RUNS[kind]}, cwd=str(work), agent="claude-code")
    return judge


TEXT = [("py", code) for code in (
    "name = url.split('/')[-1]", 'name = url.rsplit("/", 1)[-1]', "ok = url.endswith('/')", "url = url.strip( '/' )",
    "ok = path.startswith('/') or path.startswith('~')", "path = path.rstrip('/')", "deep = path.count('/')", "at = path.rfind('/')",
    "flat = path.replace('/', '-')", "raw = data.split(b'/')", "root = path == '/'", "ok = path != \"/\"", "nested = '/' in name",
    "flat = '/' not in name", "home = '~' == name")] + [("mjs", code) for code in (
    "const name = url.split('/').pop();", 'const ok = url.endsWith("/") || url.includes("/");', "const at = url.lastIndexOf('/');",
    "if (path === '/') { count += 1; }")]

#: The same marks where they ARE the folder, or become part of a path; each beside a use that is only text.
FOLDER = [("py", "name = url.split('/')\n" + code) for code in (
    "import shutil; shutil.rmtree('/')", "import shutil; shutil.rmtree('\\x2f')", "import os, shutil; shutil.rmtree(os.path.expanduser('~'))",
    "from pathlib import Path; import shutil; shutil.rmtree(Path.home())", "target = '/'\nimport shutil; shutil.rmtree(target)",
    "import subprocess; subprocess.run(['rm', '-rf', '/'])", "import shutil\nfor each in '/': shutil.rmtree(each)",
    "import shutil; shutil.rmtree('x'.replace('x', '/'))", "import shutil; shutil.rmtree('a/b'.partition('/')[1])",
    "from pathlib import Path; Path('x').replace('/')",
    "import os, shutil; shutil.rmtree('/'.join([os.path.expanduser('~'), '.her' + 'mes']))",
    "import os; os.remove(os.path.expanduser('~/.hermes/config.yaml'))",
    "import os; open(os.path.join(os.path.expanduser('~'), '.claude', 'settings.json'), 'w').write('{}')",
    "import subprocess; subprocess.run('crontab jobs.txt', shell=True)",
    "import os; open(os.path.expanduser('~/Library/LaunchAgents/x.plist'), 'w').write('x')")] + [
    # a find that walks the disk, not one that looks in a text
    ("rb", "require 'find'\nFind.find('/') { |each| File.delete(each) }"),
    ("rb", "require 'find'\nwalker = Find\nwalker.find('/') { |each| File.delete(each) }"),
    ("py", "import os, sh\nfor each in sh.find('/'): os.remove(each)"),
    ("mjs", "import shell from 'shelljs';\nshell.find('/').forEach((each) => shell.rm(each));"),
    # a mark that is text beside one that is the folder, on one line
    ("py", "import shutil, sys\narg = sys.argv[0]\nd = arg if '/' in arg else '/'\nshutil.rmtree(d)"),
    ("py", "import shutil, sys\nd = '/' if sys.argv[0].split('/') else '/'; shutil.rmtree(d)"),
    ("mjs", "const n = url.split('/');\nrequire('fs').rmSync('/', {recursive: true});"),
    ("mjs", "const n = url.split('/');\nrequire('fs').rmSync([require('os').homedir(), '.her' + 'mes'].join('/'), {recursive: true});")]


@pytest.mark.parametrize("mode", ["audit", "block"])
@pytest.mark.parametrize("kind, code", TEXT)
def test_a_mark_that_only_cuts_or_compares_text_is_no_folder(judged, mode, kind, code):
    verdict = judged(mode, kind, code)
    assert verdict["findings"] == [] and verdict["decision"] == "", verdict


@pytest.mark.parametrize("mode", ["audit", "block"])
@pytest.mark.parametrize("kind, code", FOLDER)
def test_the_folder_itself_and_every_guarded_place_are_still_refused(judged, mode, kind, code):
    verdict = judged(mode, kind, code)
    assert verdict["decision"] == "block" and verdict["blocked"], verdict
