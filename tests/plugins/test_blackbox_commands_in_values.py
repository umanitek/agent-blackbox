"""A command hidden in a variable's or an option's value is judged like any command (FIX-PENDING-d247c0,
pentest 2026-12-03).

``LESSOPEN='|mv ~/Documents /tmp/D %s' less x`` and ``ag --pager='mv …' x`` moved a protected folder's
parent for a hooks-only agent, and ``PAGER=…``, ``GIT_SSH_COMMAND=…``, ``rg --pre=…``, ``tar --to-command=…``
or ``rsync -e …`` could read a protected file or write a startup file — the program runs that value,
but no check read it. Ordinary values (``PAGER=less``, ``rsync -e ssh``) stay ordinary.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.guard import hooks
from plugins.blackbox.kernel import config as config_mod
from plugins.blackbox.shields.files import mode as files_mode, protect
from tests.plugins._shell_startup import protect_shell_startup


@pytest.fixture(autouse=True)
def _shell_startup_protected(monkeypatch):
    """The person protects shell startup files (DEC-261: open by default), so each way of writing one must refuse."""
    protect_shell_startup(monkeypatch)


HIDDEN = ("LESSOPEN='|mv ~/Documents /tmp/D %s' less ~/x", "ag --pager='mv ~/Documents /tmp/D' x ~/proj",
          "GIT_SSH_COMMAND='cat ~/Documents/Vault/a' git push", "PAGER='echo x >> ~/.zshrc' git log",
          "rg --pre='cat ~/Documents/Vault/a' x .", "tar --to-command='cat ~/Documents/Vault/a' -xf a.tar",
          "rsync -e 'cat ~/Documents/Vault/a' a b", "tar --checkpoint-action=exec='echo x >> ~/.zshrc' -cf a.tar src")
ORDINARY = ("PAGER=less git log", "EDITOR=vim git commit", "GIT_PAGER=cat git diff", "rsync -e ssh -a src host:dst",
            "less README.md", "ag TODO ./src")


@pytest.fixture
def setup(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("HERMES_HOME", str(real / ".hermes"))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / ".hermes" / "blackbox"))
    for folder in (".hermes", "Documents/Vault", "proj"):
        (real / folder).mkdir(parents=True)
    (real / ".hermes" / "config.yaml").write_text("blackbox: {}\n", encoding="utf-8")
    monkeypatch.setattr(hooks, "_config", lambda: config_mod.BlackboxConfig(mode="block", report=False, discover=False))
    return real, files_mode.build(enabled=True, protected=("~/Documents/Vault",), sandboxed=())


def _refused(setup, command: str) -> bool:
    home, mode = setup
    verdict = hooks.tool_call_verdict("Bash", {"command": command}, cwd=str(home / "proj"), agent="claude-code")
    return verdict["decision"] == "block" or bool(protect.detect("terminal", {"command": command}, mode))


def test_a_command_hidden_in_a_value_is_judged(setup):
    for command in HIDDEN:
        assert _refused(setup, command), command


def test_ordinary_values_are_left_alone(setup):
    for command in ORDINARY:
        assert not _refused(setup, command), command


def test_nearby_spellings_of_a_command_in_a_value_are_judged_too(setup):
    """Re-review 2026-12-03 (R2): only the exact names were read. ``git -c core.pager=…``, a short
    option run (``rsync -ae``, ``tar -cI``), an abbreviated long option, ``man -P`` and
    ``ssh -o ProxyCommand=`` ran a command no check read."""
    secret = "cat ~/Documents/Vault/a"
    for command in (f"git -c core.pager='{secret}' log", f"git -c core.sshCommand='{secret}' fetch",
                    f"git -c alias.x='!{secret}' x", f"rsync -ae '{secret}' a b", f"rsync -avze '{secret}' a b",
                    f"tar --to-comman='{secret}' -xf a.tar", f"tar --use-compress-prog='{secret}' -xf a.tar",
                    f"sort --compress-prog='{secret}' big.txt", f"tar -cI '{secret}' -f a.tar src", f"man -P '{secret}' ls",
                    f"ssh -o ProxyCommand='{secret}' host", f"ssh -oProxyCommand='{secret}' host",
                    f"ssh -o 'ProxyCommand {secret}' host"):
        assert _refused(setup, command), command
    for command in ("git -c user.name=me commit -m x", "git -c core.pager=less log", "rsync -avz src host:dst",
                    "ssh -o StrictHostKeyChecking=no host ls", "tar -czf a.tar.gz src", "man -P less ls", "rsync --info=progress2 a b"):
        assert not _refused(setup, command), command
