"""A provider token glued to the letter before it is still redacted, in every redacted field and at the size cap
(security finding 2026-12-23 "redaction misses a secret glued to a preceding letter").

The token shapes began with a word boundary, so a token written right after a letter — ``x`` or ``é`` before a GitHub
token, a name run together with its key — matched nothing and reached the audit log, a finding's conversation and its
tool result whole; and where such a token crossed a field's cap, its raw first part was kept. Contracts:
- each provider token with a distinctive prefix is redacted after any letter, ASCII or not, as it is after a space
  (and a signed web token, and the providers that had no shape before: npm, PyPI, Slack app and refresh tokens,
  Stripe webhook secrets, DigitalOcean tokens, OpenAI service-account and admin keys);
- a glued token that crosses the cap leaves none of itself behind;
- ordinary words that merely end in a prefix's letters ("task-…", "laughs_counter_…") are kept: the glued shapes are
  each provider's own exact form (its prefix and its length);
- detection is unchanged: a glued shape is a redaction rule only, never a finding by itself.
The tokens are made up here from repeated characters; none is a real secret.
"""

from __future__ import annotations

import pytest

from plugins.blackbox.audit import redaction as audit_redaction
from plugins.blackbox.kernel import redaction

TOKENS = {
    "github classic": "ghp_" + "Ab1" * 12,
    "github fine-grained": "github_pat_" + "Ab1_" * 21,
    "anthropic": "sk-ant-" + "Ab1-" * 8,
    "openai project": "sk-proj-" + "Ab1_" * 8,
    "openai legacy": "sk-" + "Ab1" * 16,
    "aws": "AKIA" + "AB12" * 4,
    "gitlab": "glpat-" + "Ab1-" * 6,
    "slack": "xoxb-" + "1234-" * 4,
    "google": "AIza" + "Ab1_-" * 7,
    "stripe": "sk_live_" + "Ab1" * 8,
    "huggingface": "hf_" + "Ab1" * 12,
    "jwt": "eyJ" + "Ab1_-" * 3 + ".eyJ" + "Cd2_-" * 3 + "." + "Ef3_-" * 3,
    "openai service account": "sk-svcacct-" + "Ab1-" * 8,
    "openai admin": "sk-admin-" + "Ab1_" * 8,
    "npm": "npm_" + "Ab1" * 12,
    "pypi": "pypi-AgEI" + "Ab1_-" * 10,
    "slack app": "xapp-1-" + "A1b2-" * 4,
    "slack refresh": "xoxe.xoxp-1-" + "Ab12" * 5,
    "stripe webhook": "whsec_" + "Ab1" * 11,
    "digitalocean": "dop_v1_" + "a1" * 32,
}


def _left_of(token: str, text: str) -> bool:
    """Whether any 8 characters of *token* past its prefix survive in *text*."""
    body = token[len(token) // 3:]
    return any(body[i:i + 8] in text for i in range(len(body) - 7))


@pytest.mark.parametrize("glue", ["x", "é", "Z9", "key"])
@pytest.mark.parametrize("name", sorted(TOKENS))
def test_a_token_glued_to_a_letter_is_redacted(name, glue):
    token = TOKENS[name]
    for text in (f"{glue}{token}", f"echo {glue}{token} done", f"value={glue}{token}"):
        assert not _left_of(token, redaction.redact_secret_values(text)), (name, text)
        assert not _left_of(token, audit_redaction.sanitize_text(text)), (name, text)


@pytest.mark.parametrize("name", ["jwt", "github classic"])
def test_a_token_after_a_url_encoded_equals_sign_is_redacted(name):
    """The realistic glued case: a query string's ``token%3D<token>`` (review of 37c8beb45c, AM1)."""
    token = TOKENS[name]
    for text in (f"https://x.example/cb?token%3D{token}", f"a%3D{token}&b=1", f"id=7token{token}"):
        assert not _left_of(token, redaction.redact_secret_values(text)), (name, text)


@pytest.mark.parametrize("name", ["github classic", "anthropic", "aws"])
def test_a_glued_token_across_the_cap_leaves_none_of_itself(name):
    token = TOKENS[name]
    cap = 200
    text = "a" * (cap - len(token) // 2) + "x" + token + " and more"
    kept = audit_redaction.sanitize_text(text, cap)
    assert not _left_of(token, kept) and token[:12] not in kept


@pytest.mark.parametrize("words", ["task-" + "abcdefgh" * 3, "laughs_counter_" + "abcdefgh" * 3,
                                   "dask-ant-" + "plain", "mighty_" + "x" * 40, "chief_" + "y" * 40,
                                   "npm_config_cache_" + "folder", "whsec_short", "dop_v1_" + "notahexvalue" * 3])
def test_ordinary_words_ending_in_a_prefixs_letters_are_kept(words):
    assert redaction.redact_secret_values(f"run {words} now") == f"run {words} now"


def test_a_glued_token_is_a_redaction_rule_only_never_a_finding():
    text = "x" + TOKENS["github classic"]
    assert not any(pattern.search(text) for _kind, _severity, pattern in redaction.SECRET_VALUE_RULES)
