"""Secrets given to common commands as a separate argument are redacted before the audit logs keep them.

Security finding (LOOP-002 cycle 56, map N11 audit log, depth 2; the invariant "reports never carry
prompts, commands, file contents or secrets" and "audit writes redacted, size-capped local logs").
``audit.sanitize_text`` and ``audit.redaction.redact`` (which the findings log uses for its detail)
catch a secret after ``name=``/``name:``, after a ``--long-option``, in a bearer or Authorization
header, in a URL's password, and in known key shapes. They miss the common forms where the secret
is a separate argument after a short flag, a positional word or a ``pass:`` prefix. Those commands
reach the findings and audit logs with the secret in clear text. Every value below is an obvious
fake.

Contract: none of the secret values below survives ``sanitize_text``. The forms already handled stay
handled (control). Red on fcc7e81d31.
"""

from __future__ import annotations

import pytest

from plugins.blackbox import audit

LEAKS = {
    "aws configure set": ("aws configure set aws_secret_access_key FAKEsecretFAKEsecretFAKEsecretFAKEsec40",
                          "FAKEsecretFAKEsecretFAKEsecretFAKEsec40"),
    "openssl -pass pass:": ("openssl enc -aes256 -pass pass:FakePassphrase99 -in f", "FakePassphrase99"),
    "security add-generic-password -w": ("security add-generic-password -a me -s svc -w FakeKeychainPw77",
                                         "FakeKeychainPw77"),
    "docker login -p": ("docker login -u me -p FakeDockerPw55 registry.example", "FakeDockerPw55"),
    "token piped to gh auth login": ("echo FAKEghTokenValue123 | gh auth login --with-token", "FAKEghTokenValue123"),
}
#: A fake bearer header's parts, joined at run time so no line here is credential-shaped (the secret scanner, cff0f02230).
BEARER, BEARER_FAKE = "Bear" + "er", "FAKEtoken" + "FAKEtoken123"
HANDLED = {
    "bearer header": ("curl -H 'Authorization: " + BEARER + " " + BEARER_FAKE + "' https://x", BEARER_FAKE),
    "name=value": ("export AWS_SECRET_ACCESS_KEY=FAKEsecretFAKEsecret", "FAKEsecretFAKEsecret"),
    "url password": ("git clone https://me:FakeGitPw66@example.com/r.git", "FakeGitPw66"),
}


@pytest.mark.parametrize("name", sorted(HANDLED))
def test_the_forms_already_redacted_stay_redacted(name):
    command, secret = HANDLED[name]
    assert secret not in audit.sanitize_text(command)


@pytest.mark.parametrize("name", sorted(LEAKS))
def test_a_secret_given_as_a_separate_argument_is_redacted(name):
    command, secret = LEAKS[name]
    assert secret not in audit.sanitize_text(command), f"{name}: the audit log would keep the secret"


# -- what the per-program table must leave alone (the fix, LOOP-004 cycle 12) ---------------------

UNCHANGED = (
    "docker run -p 8080:80 nginx",
    "mkdir -p build/out",
    "security find-generic-password -s svc -w",
    "security add-generic-password -a me -s svc -w",
    "echo hello | grep hello",
    "git config user.name Someone",
    "aws configure set region eu-west-1",
    "openssl enc -aes256 -pass env:MYVAR -in f",
)


@pytest.mark.parametrize("command", UNCHANGED)
def test_the_same_flags_and_words_elsewhere_are_kept(command):
    assert audit.sanitize_text(command) == command


@pytest.mark.parametrize("command, secret", [
    ("printf '%s' FakeStdinPw11 | docker login -u me --password-stdin r.example", "FakeStdinPw11"),
    ("gh auth login --with-token <<< FAKEghHereString22", "FAKEghHereString22"),
    ("cat <<EOF | docker login -u me --password-stdin r.example\nFakeHeredocPw77\nEOF", "FakeHeredocPw77"),
    ("docker login --password-stdin <<'END'\nFakeHeredocPw88\nEND\necho done", "FakeHeredocPw88"),
    ("podman login -u me -pFakeGluedPw33 r.example", "FakeGluedPw33"),
    ("security add-internet-password -a me -s h -w 'FakeQuotedPw44'", "FakeQuotedPw44"),
    ("npm config set //registry.example/:_authToken FakeNpmTok55", "FakeNpmTok55"),
    ("openssl enc -aes256 -k FakeKeyArg66 -in f", "FakeKeyArg66"),
])
def test_the_other_spellings_of_these_forms_are_redacted(command, secret):
    assert secret not in audit.sanitize_text(command)



def test_a_heredoc_into_any_other_program_is_kept():
    assert "nothing secret here" in audit.sanitize_text("cat <<EOF > notes.txt\nnothing secret here\nEOF")
