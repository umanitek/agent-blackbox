"""The words of a command that name a file it only READS, for the tools people hand their ssh files to.

WHY: a command naming a startup place counts as changing it unless it is a known reader, and ssh's settings and public keys
are startup places (``kernel.persistence_places.ssh_files``) that everyday commands name: ``ssh -F <settings> host``,
``ssh-keygen -lf <key>.pub``, ``git config user.signingkey <key>.pub``. Only the word read is left out: every other word,
and where the output goes, is judged as before.

Usage::

    without_read("ssh", ["-F", "~/.colima/ssh_config", "vm", "ls"])     # ["-F", "vm", "ls"]
    without_read("ssh-keygen", ["-lf", "~/.ssh/id_ed25519.pub"])        # []
    without_read("ssh-keygen", ["-t", "rsa", "-f", "~/.ssh/x.pub"])     # unchanged: it writes the file
"""

from __future__ import annotations

#: Options whose value is a file the program reads (settings, an identity), by program.
_READ_OPTIONS = {"ssh": ("-F", "-i"), "ssh-copy-id": ("-F", "-i"), "sftp": ("-F", "-i")}
#: ssh-keygen: a run with one of the first letters only prints, when it has no letter but the second ones beside it.
_PRINTS, _WITH_PRINTS = frozenset("lByLF"), frozenset("fvEm")
#: git's settings whose value names a public key: git reads the file when it signs.
_KEY_SETTING = "user.signingkey"
#: git's options before its own command that take the next word.
_GIT_VALUES = ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env")
_KEY_UPLOADS = (["ssh-key", "add"], ["repo", "deploy-key", "add"])


def _only_prints(rest: list[str]) -> bool:
    letters = {letter for word in rest if word.startswith("-") for letter in word[1:]}
    return bool(letters & _PRINTS) and letters <= _PRINTS | _WITH_PRINTS


def _without_signing_key(rest: list[str]) -> list[str]:
    """git's words without a signing key's file, only where git takes a setting: ``-c user.signingkey=<file>`` before its own
    command, and the word after the name in ``git config``. Anywhere else that name is a repository or a folder like any other."""
    kept, at = [], 0
    while at < len(rest) and rest[at].startswith("-"):
        taken = 2 if rest[at] in _GIT_VALUES else 1
        words = rest[at:at + taken]
        kept += words[:1] if words[0] == "-c" and words[-1].lower().startswith(_KEY_SETTING + "=") else words
        at += taken
    command = rest[at:]
    if command[:1] == ["config"]:
        command = [word for before, word in zip(["", *command], command, strict=False) if before.lower() != _KEY_SETTING]
    return kept + command


def without_read(name: str, rest: list[str]) -> list[str]:
    """*rest*, the words of command *name*, without those that name a file it only reads."""
    if name == "ssh-keygen":
        return [] if _only_prints(rest) else rest
    if name in ("gh", "glab"):
        return [] if any(rest[:len(verb)] == verb for verb in _KEY_UPLOADS) else rest
    if name == "git":
        return _without_signing_key(rest)
    options = _READ_OPTIONS.get(name, ())
    if not options:
        return rest
    kept: list[str] = []
    for at, word in enumerate(rest):
        before = rest[at - 1] if at else ""
        if before not in options and not (word[:2] in options and len(word) > 2):
            kept.append(word)
    return kept


__all__ = ["without_read"]
