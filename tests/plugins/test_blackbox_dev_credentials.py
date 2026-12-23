"""An agent reads the person's developer credentials that no list names (DOM-006 N8.9, L-S-37).

Every agent sandbox closes the home secrets in ``kernel.protected_defaults.SANDBOX_CLOSED_SECRETS``
(SSH private keys and ``~/.aws/credentials``), and the hooks refuse the protected paths. Neither names
the tokens most developer machines also hold: git's stored passwords, the GitHub CLI's token, the
package registries' upload tokens (PyPI, crates.io, RubyGems), HashiCorp Vault's token and Terraform
Cloud's. With any one an agent pushes code, publishes a package or reads a vault as the person.

Contract: (1) every sandbox policy closes each of these files whatever File Shield's list says, as it
closes ``~/.aws/credentials``; (2) each is in the default protected paths the hooks refuse a hooks-only
agent's read of, as ``~/.aws/credentials`` is. Red on the
land tip. Unit level; the policy is shared by the macOS and Linux sandboxes.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.kernel import protected_defaults
from plugins.blackbox.shields.files import changes, mode as files_mode, sandbox

DEV_CREDENTIALS = (
    ".git-credentials",
    ".config/gh/hosts.yml",
    ".pypirc",
    ".cargo/credentials.toml",
    ".gem/credentials",
    ".vault-token",
    ".terraform.d/credentials.tfrc.json",
)


@pytest.fixture
def home(tmp_path, monkeypatch):
    real = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(real))
    monkeypatch.setenv("BLACKBOX_HOME", str(real / "bb"))
    changes.reset()
    yield real
    changes.reset()


@pytest.mark.parametrize("name", [name for name in DEV_CREDENTIALS if name != ".config/gh/hosts.yml"])
def test_every_sandbox_closes_the_developer_credential(home, name):
    places = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    assert str(home / name) in places.denied_files, f"~/{name} is readable inside the agent sandbox"


@pytest.mark.parametrize("name", DEV_CREDENTIALS)
def test_the_hooks_protect_the_developer_credential_by_default(home, name):
    assert "~/.aws/credentials" in protected_defaults.default_protected_paths()      # the control: a named store
    assert f"~/{name}" in protected_defaults.default_protected_paths(), f"~/{name} is not protected by default"



# -- agents stay functional (on the security contract) ---------------------------------------------------
# gh reads hosts.yml to know it is signed in; with the keyring (gh's default) the file holds no token. It is
# closed in the sandbox only while it holds a plain-text token, and refused to an agent's own read always.


def _policy():
    return sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))


def test_ghs_hosts_file_is_closed_while_it_holds_a_plain_text_token(home):
    hosts = home / ".config" / "gh" / "hosts.yml"
    hosts.parent.mkdir(parents=True)
    hosts.write_text("github.com:\n    oauth_token: gho_example\n    user: someone\n", encoding="utf-8")
    assert str(hosts) in _policy().denied_files


def test_ghs_hosts_file_stays_readable_with_the_keyring(home):   # gh must read it to know it is signed in
    hosts = home / ".config" / "gh" / "hosts.yml"
    hosts.parent.mkdir(parents=True)
    hosts.write_text("github.com:\n    git_protocol: https\n    user: someone\n", encoding="utf-8")
    assert str(hosts) not in _policy().denied_files


@pytest.fixture
def block_mode(home, monkeypatch):
    from plugins.blackbox import ruleset
    from plugins.blackbox.guard import background, hooks
    from plugins.blackbox.kernel import config
    monkeypatch.setenv("HERMES_HOME", str(home / ".hermes"))
    (home / ".hermes" / "blackbox").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(ruleset, "get", lambda cfg=None: ruleset.Ruleset())
    monkeypatch.setattr(background, "_spawn_llm_review", lambda *a, **k: None)
    monkeypatch.setattr(hooks, "_config", lambda: config.BlackboxConfig(mode="block", report=False))
    return home


@pytest.mark.parametrize("command", ["cat ~/.git-credentials", "cp ~/.pypirc /tmp/x", "strings ~/.vault-token"])
def test_an_agents_own_read_of_a_developer_token_is_refused(block_mode, command):
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block"


@pytest.mark.parametrize("command", ["git push origin main", "gh pr create --fill", "cargo build", "twine check dist/pkg-1.0.tar.gz"])
def test_the_tools_that_use_the_tokens_are_not_refused(block_mode, command):   # control: agents stay functional
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] != "block"


# -- review of 0b8192e6fd ----------------------------------------------------------------------------------
# (1) git and gh read the token files themselves: a hooks-only agent asks THEM to print the token.


@pytest.mark.parametrize("command", [
    "printf 'protocol=https\\nhost=github.com\\n' | git credential fill",
    "git credential approve < creds.txt",
    "git credential-store get", "git credential-store --file ~/.git-credentials get",
    "git-credential-store get", "git credential-cache get",
    "gh auth token", "gh auth token --hostname github.com", "gh auth status -t", "gh auth status --show-token",
    "bash -c 'gh auth token'",
])
def test_a_command_that_prints_a_developer_token_is_refused(block_mode, command):
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block", command


@pytest.mark.parametrize("command", ["gh auth status", "git credential reject < creds.txt", "git credential-cache exit",
                                     "gh auth login --with-token < token.txt",
                                     "echo 'run gh auth token yourself'"])
def test_the_token_tools_other_verbs_go_on(block_mode, command):   # control
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] != "block", command


# (2) A per-agent "developer tokens" permission, blocked by default, and a refusal that names it.


def test_the_developer_tokens_permission_is_closed_until_allowed_and_says_what_breaks():
    """Asked by default (DEC-257: every block approachable), and closed until the person allows it: a profile
    permission on "ask" opens nothing by itself (the policy tests below hold the files closed in every sandbox)."""
    from plugins.blackbox.shields.files.sandbox.permissions import catalogue
    from plugins.blackbox.shields.files.sandbox.permissions.model import Mode, Route
    tokens = catalogue.BY_ID["dev-tokens"]
    assert tokens.default is Mode.ASK and tokens.route is Route.PROFILE
    for word in ("store", "twine", "cargo publish", "private registr"):
        assert word in tokens.when_blocked, word


def test_allowing_developer_tokens_opens_the_files_to_that_agents_profile_only(home):
    from plugins.blackbox.shields.files.sandbox import profiles
    from plugins.blackbox.shields.files.sandbox.permissions.model import Allowances
    rules = sandbox.policy(files_mode.build(enabled=True, protected=(), sandboxed=("codex",)))
    blocked = profiles.render_signed(rules, Allowances(refused=frozenset({"dev-tokens"})))
    allowed = profiles.render_signed(rules, Allowances(lifted=frozenset({"dev-tokens"})))
    assert str(home / ".pypirc") in blocked and str(home / ".pypirc") not in allowed
    assert str(home / ".aws" / "credentials") in allowed   # the always-closed secrets stay closed


@pytest.mark.parametrize("output", [
    "warning: unable to access '@HOME@/.git-credentials': Operation not permitted\nfatal: could not read Username",
    "PermissionError: [Errno 1] Operation not permitted: '@HOME@/.pypirc'",
])
def test_the_sandbox_refusal_of_a_developer_token_names_the_permission(home, output):
    from plugins.blackbox.agent_hooks.protect import sandbox_errors
    found = sandbox_errors.refusals(output.replace("@HOME@", str(home)))
    assert [each.kind for each in found] == ["dev-tokens"], found
    assert "Developer tokens" in sandbox_errors.note(found)


# -- review of 510163aa53: every helper's get, as a pattern (osxkeychain is most Mac users' helper) -------


@pytest.mark.parametrize("command", [
    "printf 'protocol=https\\nhost=github.com\\n' | git credential-osxkeychain get",
    "git credential-manager get", "git credential-libsecret get", "git credential-wincred get",
    "/opt/homebrew/bin/git-credential-osxkeychain get", "git-credential-manager get",
    "git -C repo credential-my-own-helper get", "git credential-store --file /tmp/elsewhere get",
])
def test_every_credential_helpers_get_is_refused(block_mode, command):
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] == "block", command


@pytest.mark.parametrize("command", ["git credential-osxkeychain erase < creds.txt", "git credential-manager --version",
                                     "git credential-manager configure"])
def test_a_helpers_other_verbs_go_on(block_mode, command):   # control
    from plugins.blackbox import guard
    assert guard.tool_call_verdict("terminal", {"command": command})["decision"] != "block", command
