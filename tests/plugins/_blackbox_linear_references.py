"""The expressions that were replaced because their cost grew faster than their text, kept as the answer key.

Each :class:`Same` holds the expression as it was (*before*), what answers now (*now*) and the pieces short texts
are made of. On short texts the old form is fast, so both can be asked and must agree. Test support only.
"""

from __future__ import annotations

import re
from typing import Any, Callable, NamedTuple

from plugins.blackbox.agent_hooks import state_secrets, versions
from plugins.blackbox.agent_hooks.observe import asker
from plugins.blackbox.agent_hooks.protect import sandbox_errors
from plugins.blackbox.detection import content_scanners, elevation, hidden_commands, hook_switches, shell_shapes
from plugins.blackbox.detection.app_runners import backup_exclusion, quarantine, shortcuts
from plugins.blackbox.detection.command_line import dependency_installs, heredocs, parameters, quoted
from plugins.blackbox.detection.manifests import npm_text, patches, python_files
from plugins.blackbox.detection.paths import firewall, guard_commands, guard_patch, guard_paths, guard_settings, shell_scripts
from plugins.blackbox.detection.paths.firewall import forms
from plugins.blackbox.detection.script_files import shell_writes
from plugins.blackbox.detection.secrets_handled import sending
from plugins.blackbox.detection.transactions import script_forms
from plugins.blackbox.kernel import redaction, shell_path, threat_ids
from plugins.blackbox.kernel.threat_ids import versions as npm_versions
from plugins.blackbox.kernel.crypto_secrets import solana_key
from plugins.blackbox.shields.files.sandbox import packages
from plugins.blackbox.shields.files.sandbox.packages import jobs

I, M, S = re.IGNORECASE, re.MULTILINE, re.DOTALL


class Same(NamedTuple):
    name: str
    before: Callable[[str], Any]
    now: Callable[[str], Any]
    pieces: str          # separated by "¦"


def held(source: str, flags: int = 0) -> Callable[[str], bool]:
    return lambda text: re.search(source, text, flags) is not None


def found(source: str | re.Pattern[str], flags: int = 0) -> Callable[[str], Any]:
    """Every match's groups, in order."""
    return lambda text: [match.groups() for match in re.finditer(source, text, flags)]


def whole(source: str | re.Pattern[str], flags: int = 0) -> Callable[[str], Any]:
    """The groups of a match at the start of the text."""
    def groups(text: str) -> Any:
        match = re.match(source, text, flags)
        return match and match.groups()
    return groups


def fully(source: str | re.Pattern[str]) -> Callable[[str], Any]:
    """The groups of a match of the whole text."""
    def groups(text: str) -> Any:
        match = re.fullmatch(source, text)
        return match and match.groups()
    return groups


def asks(searcher: Any) -> Callable[[str], bool]:
    return lambda text: bool(searcher.search(text))


_PATCH = (r"(?m)^(?P<head>[^\n]*?(?<![\w./-])(?:\S*/)?apply_patch\b[^\n]*?<<-?[ \t]*(?P<quote>['\"]?)(?P<tag>\w+)(?P=quote)[^\n]*)\n"
          r"(?P<body>.*?)\n[ \t]*(?P=tag)(?P<close>['\"]?)[ \t]*$")
_ARGUMENT = (r"(?m)^(?P<head>[^\n]*?(?<![\w./-])(?:\S*/)?apply_patch)(?:[ \t]+|[ \t]*\n)(?P<quote>['\"]?)"
             r"(?P<body>\*\*\* Begin Patch[ \t]*\n.*?\n\*\*\* End Patch)[ \t]*\n?(?P=quote)(?P<close>['\"]?)[ \t]*$")
_MESSAGE = (r"(?m)^(?P<head>(?:[^\n]*?(?:&&|\|\||;)[ \t]*)?[ \t]*git(?:[ \t]+-[Cc][ \t]+[^\s;&|<>]+)?[ \t]+(?:commit|tag)\b"
            r"[^\n;&|<>]*?(?:-F|--file)[ =]?-(?=[ \t])[^\n;&|<>]*<<-?[ \t]*"
            r"(?P<quote>['\"]?)(?P<tag>\w+)(?P=quote)[^\n]*)\n(?P<body>.*?)\n[ \t]*(?P=tag)[ \t]*$")
_WRITTEN = (r"(?m)^(?P<head>(?:[^\n]*?(?:&&|;)[ \t]*)?[ \t]*cat[ \t]*(?:>>?[ \t]*(?P<target>[^\s|;&<>]+)[ \t]*)?<<-?[ \t]*"
            r"(?P<quote>['\"]?)(?P<tag>\w+)(?P=quote)"
            r"[ \t]*(?:>>?[ \t]*(?P<after>[^\s|;&<>]+)[ \t]*)?)\n(?P<body>.*?)\n[ \t]*(?P=tag)[ \t]*$")
_INTERPRETED = (r"(?m)^[^\n]*?\b(?P<interpreter>python[23]?|node|ruby|perl|php|bun)\b[^\n]*<<-?[^\S\n]*(?P<quote>['\"]?)(?P<tag>\w+)(?P=quote)"
                r"[^\n]*\n(?P<body>.*?)\n\s*(?P=tag)\s*$")
_LITERAL = r"""(['"`])((?:\\.|(?!\1).){1,1024}?)\1"""
_DECODE = (r"""\batob\s*\(\s*b?(?P<quote>['"`])(?P<data>(?:\\.|(?!(?P=quote)).){1,16384}?)(?P=quote)"""
           r"""(?P<rest>\s*,[^()]{0,40})?\)(?:\s*\.\s*(?:decode|toString)\(\s*(?:['"][\w-]{0,16}['"])?\s*\))?""")
_JOINED = r"""(['"`])((?:\\.|(?!\1)[^\\\n]){0,1024})\1\s*([+./])\s*(['"`])((?:\\.|(?!\4)[^\\\n]){0,1024})\4"""
_LOOP = r"\b(?:for|select)\s+([A-Za-z_]\w*)\s+in\s+([^;\n]*?)\s*[;\n]\s*do\s+(.*?)\s*;?\s*\bdone\b"
_PARAMETER = r"\$\{(!?)([A-Za-z_][A-Za-z0-9_]*)(\[[^]]*\])?([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*|[1-9])"
_SWITCH_OFF = (r"\bplugins?\s+(?:disable|remove|uninstall|rm|delete)\b"
               r"|\bconfig\s+(?:set|unset|edit|delete|remove)\b[^|;&\n]*(?:blackbox|plugins)"
               r"|\bblackbox\s+(?:detach|uninstall|settings|approve|rules\s+(?:unblock|allow|override|remove))\b"
               r"|\bblackbox\s+(?:attach|setup)\b[^|;&\n]*--no-(?:auto|protect)"
               r"|\bblackbox\s+report\b[^|;&\n]*\s--(?:en|con|rest)[\w-]*"
               r"|\b(?:pip3?|uv\s+pip|uv\s+tool|pipx)\s+uninstall\b[^|;&\n]*hermes")
_INIT = r"(?:stop|restart|force-stop|force-reload|condrestart|try-restart|zap)"
_NFT = r"\bnft\b[^|;&\n]*\b(?:flush|delete|destroy|reset)\b[^|;&\n]*(?:\bruleset\b|blackbox)"
_SERVICE = (r"\blaunchctl\s+(?:bootout|unload|remove|disable|kill|stop)\b[^|;&\n]*\bai\.umanitek\.blackbox"
            r"|\bsystemctl\b[^|;&\n]*\b(?:" + "|".join(sorted(guard_commands._UNIT_VERBS)) + r")\b[^|;&\n]*\bblackbox"
            r"|\b(?:service|rc-service|invoke-rc\.d)\s+[^|;&\n]*\bblackbox[^|;&\n]*\b" + _INIT + r"\b"
            r"|/(?:init\.d|rc\.d)/[^\s|;&]*blackbox[^\s|;&]*\s+[^|;&\n]*\b" + _INIT + r"\b"
            r"|" + _NFT + r"|\b(?:service|rc-service)\s+--(?:full-restart|status-all)\b[^|;&\n]*\bblackbox"
            r"|\bsystemctl\b[^|;&\n]*--user\b[^|;&\n]*\b(?:exit|isolate|halt|poweroff|reboot|kexec|switch-root|emergency|rescue)\b"
            r"|\bloginctl\s+(?:terminate-user|kill-user|disable-linger)\b"
            r"|\blaunchctl\s+(?:reboot\b|bootout\s+(?:gui|user)/\d+\s*(?:$|[|;&\n]))")
_ENVIRONMENT = (r"\bBLACKBOX_[A-Z0-9_]+['\"\]\s]*=(?!=)|\b(?:putenv|setdefault)\(\s*['\"]BLACKBOX_"
                r"|\b(?:setenv|unsetenv|export|set)\s+-?[a-z]*\s*BLACKBOX_[A-Z0-9_]+|\bdefaults\s+write\s+ai\.umanitek"
                r"|\b(?:HERMES_HOME|OPENCLAW_(?:CONFIG_PATH|STATE_DIR|HOME))\s*=[^|;&\n]*\b(?:hermes|openclaw)\b")
_LOOPBACK = r"(?:127\.[\d.]+|localhost|\[::1\]|0\.0\.0\.0|0x7f[0-9a-f]*|2130706433|//):9700(?!\d)"
_OPENS = r"\bopen\(.*['\"][wax][+bt]?['\"]"
_SEND = (r"(?:^|[|;&(`\n]|\$\(|\b(?:sudo|env|xargs|nohup|time|exec|command)\s)\s*(?:[\w./-]*/)?"
         r"(?:curl|wget|https?|nc|ssh|gh|openssl)(?=\s|$)|\bgit\s+(?:-\S+\s+)*push\b")


def _heredocs(source: str, *names: str) -> Callable[[str], Any]:
    return lambda text: [(match.start(), match["body"].strip(), *(match[name] for name in names))
                         for match in re.finditer(source, text, S)]


def _now(reader: Callable[[str], Any], *names: str) -> Callable[[str], Any]:
    return lambda text: [(each.start, each.body.strip(), *(getattr(each, name) for name in names)) for each in reader(text)]


def _assigned(text: str) -> Any:
    values = re.findall(r"(?<![\w$.])x\s*(?::\s*[^=\n]+?)?=(?![=>])\s*([^\n;]+)", text)
    return values[-1].strip() if values else None


def _inner(text: str) -> str | None:
    """What an argument wrapped in one call names, when that is a plain name."""
    wrapped = re.fullmatch(r"[\w$.]+\(\s*(.+?)\s*\)", text)
    return wrapped[1] if wrapped and script_forms._IDENTIFIER.fullmatch(wrapped[1]) else None


def _inner_now(text: str) -> str | None:
    wrapped = script_forms._WRAPPED.fullmatch(text)
    return wrapped[1].strip() if wrapped and script_forms._IDENTIFIER.fullmatch(wrapped[1].strip()) else None


def _first_join(text: str) -> Any:
    joined = re.search(_JOINED, text)
    return joined and (joined.start(), joined.end(), joined[2], joined[3], joined[5])


def _loops(text: str) -> Any:
    return [(name, words.split(), body) for name, words, body in re.findall(_LOOP, text, S)] if "done" in text else []


def _is_push(text: str) -> bool:
    return bool(sending._NETWORK_COMMAND_RE.search(text)) or any(each["push"] for each in sending._GIT_RE.finditer(text))


def _put_in(text: str) -> str:
    return re.sub(_PARAMETER, lambda match: repr(match.groups()), text)


def _unplugged(text: str) -> bool:
    return bool(guard_commands._SWITCH_OFF.search(text) or guard_commands._PLUGIN_OFF.search(text))


_ARGV_BEFORE = r"""\b(?:run|call|check_call|check_output|Popen|getoutput|exec[lv]p?e?|spawn[lv]p?e?)\s*\(\s*\[(?P<items>[^\]]{1,2000})\]"""
_SPAWN_BEFORE = r"""\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(\s*(?P<first>(['"`])(?:\\.|(?!\2)[^\\]){1,256}\2)\s*,\s*\[(?P<items>[^\]]{0,2000})\]"""


def _argv_before(text: str) -> Any:
    return [(match.groupdict().get("first"), match["items"]) for source in (_ARGV_BEFORE, _SPAWN_BEFORE) for match in re.finditer(source, text)]


def _argv_now(text: str) -> Any:
    return [(match.groupdict().get("first"), listed) for match, listed in hidden_commands._argv_lists(text)]


GROUPS: tuple[Same, ...] = (
    Same("profile flag", lambda t: found(r"(?:^|\s)(--user-data-dir|--profile|-profile|-P)(?:=|\s+)(.+?)(?=\s+--?[A-Za-z]|$)")(t.rstrip()),
         lambda t: found(asker._PROFILE)(t.rstrip()), " ¦  ¦=¦--profile¦-P¦a¦-x¦/b c"),
    Same("app open refused", held(r"LSOpenURLs\w*\(\) failed.*?error -54", I), asks(sandbox_errors._OPEN),
         "LSOpenURLs¦WithRole¦() failed¦ error -54¦ ¦\n¦with "),
    Same("docker refused", held(sandbox_errors._DOCKER.pattern.replace("(?:docker", r"[\w./-]*(?:docker", 1), I), asks(sandbox_errors._DOCKER),
         "docker¦.sock¦/¦ permission denied¦ ¦\n¦connect to the docker api"),
    Same("saved variable", found(r"^\s*(?:export\s+|declare\s+-x\s+|set\s+-x\s+)?([A-Za-z_][A-Za-z0-9_]{0,80})=[\"']?([^\s\"']*)", M),
         found(state_secrets._ASSIGNMENT), "export¦declare¦ -x¦ ¦\n¦A¦=¦'b'¦set"),
    Same("version", lambda t: (re.search(r"\d+(?:\.\d+){1,3}", t) or [""])[0], versions.parse, "1¦22¦.¦.3¦a¦ "),
    Same("backup exclusion", held(r"\btmutil\b[^|;&\n]*\baddexclusion\b"), asks(backup_exclusion._ADDEXCLUSION_IN_TEXT), "tmutil¦addexclusion¦ ¦;¦\n¦x"),
    Same("quarantine mark", held(r"\bxattr\b[^|;&\n]*\s-\w*[dcw]", I), asks(quarantine._XATTR_IN_TEXT), "xattr¦ -d¦ -rx¦ ¦;¦\n¦c¦-"),
    Same("shortcuts app", found(shortcuts._SHORTCUTS_ADDRESSED.pattern.replace("*+", "*"), I), found(shortcuts._SHORTCUTS_ADDRESSED),
         "application¦ ¦id¦(¦\"¦'¦Shortcuts¦ Events¦\n"),
    Same("requirement", whole(dependency_installs._REQUIREMENT.pattern.replace("*+", "*")), whole(dependency_installs._REQUIREMENT), "a¦-¦.¦ ¦[x]¦==1¦;¦\n¦@"),
    Same("requirement line", whole(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$"), whole(python_files._REQUIREMENT), "a¦-¦.¦ ¦[x]¦==1¦\n¦!"),
    Same("ignore instructions", held(content_scanners._INJECTION_HEURISTICS[1][2].pattern.replace("preceding)", r"preceding|prior\s+)"), I),
         asks(content_scanners._INJECTION_HEURISTICS[1][2]), "ignore¦ ¦all¦prior¦previous¦instructions¦rule¦\n"),
    Same("admin group", held(r"dseditgroup\b[^|;&\n]*\badmin\b|dscl\b[^|;&\n]*/Groups/admin|usermod\b[^|;&\n]*-a?G\s*\S*\b(?:sudo|wheel|admin)\b"
                             r"|gpasswd\b[^|;&\n]*\b(?:sudo|wheel|admin)\b|net\s+localgroup\s+administrators\b[^|;&\n]*/add", I),
         asks(elevation._ADMIN_GROUP), "dscl¦usermod¦gpasswd¦ ¦-aG¦-G¦sudo¦admin¦a,¦/Groups/¦;¦\n¦net localgroup administrators¦/add"),
    Same("setuid", held(r"\bchmod\b[^|;&\n]*\s(?:[ugoa]*\+[rwxXt]*s[rwxXt]*|[2467][0-7]{3})(?:\s|$)"), asks(elevation._SETUID), "chmod¦ ¦u+s¦4755¦755¦;¦\n¦x"),
    Same("system service", held(r"launchctl\s+(?:bootstrap|enable|load)\s+(?:-w\s+)?system\b|(?:>|>>|\btee\b|\bcp\b|\bmv\b|\binstall\b|\bln\b)"
                                r"[^|;&\n]*(?:/Library/LaunchDaemons/|/etc/systemd/system/)"), asks(elevation._SYSTEM_SERVICE),
         "launchctl¦ load¦ -w¦ system¦>¦cp¦ ¦/etc/systemd/system/¦/Library/LaunchDaemons/¦;¦\n¦x"),
    Same("sudo rules", held(r"(?:>|>>|\btee\b|\bcp\b|\bmv\b|\binstall\b|\bsed\b[^|;&\n]*\s-i|\bchmod\b|\bln\b)"), asks(elevation._SUDOERS_WRITE), "sed¦ ¦-i¦-n¦;¦tee¦x¦\n"),
    Same("argv lists", _argv_before, _argv_now, "run(¦[¦]¦spawn(¦'a'¦\\¦'¦,¦ ¦a¦execv(p, ¦spawnSync(\"b\",¦x"),
    Same("decode at run time", held(r"\bopenssl\s+(?:enc|base64)\b[^|;&]*\s-d\b|\brev\b|\bxxd\s+-r"), asks(hidden_commands._DYNAMIC_DECODE), "openssl¦ enc¦ ¦-d¦-a¦;¦\n¦xxd¦ -r¦x"),
    Same("env -C", lambda t: re.sub(r"\benv\b((?:\s+-[^C\s-]\S*)*)\s+(?:-C\s*|--chdir[=\s]\s*)(\S+)", lambda m: f"cd {m[2]} && env{m[1]}", t),
         hook_switches._with_env_chdir_as_cd, "env¦ ¦-C¦-a¦-i¦--chdir=¦/d¦\n¦x"),
    Same("pnpm key", whole(r"^  '?/?((?:@[^/@\s']+/)?[^/@\s'(]+)[@/]([0-9][^()\s':]*)[^:]*'?:\s*$"), whole(npm_text._PNPM_KEY),
         "  ¦  a@1¦  '/@a/b@1¦'¦/¦@¦a¦1¦.2¦(¦)¦:¦ ¦\n"),
    Same("yarn dependency", whole(r'^    "?((?:@[^@\s"]+/)?[^@\s":]+)"?:?\s+"?([^"\s]+)"?\s*$'), whole(npm_text._YARN_DEPENDENCY), "    ¦\"¦@¦/¦a¦:¦ ¦1.2¦b"),
    Same("patch header", whole(r"^\*\*\* (?P<verb>Add File|Update File|Delete File): (?P<path>.+?)[ \t]*$"), whole(patches._HEADER), "*** Add File: ¦ ¦\t¦a¦b.c¦\n"),
    Same("patch file header", whole(r"(?m)^\*\*\* (?P<verb>Add File|Update File|Delete File|Move to): (?P<path>[^\n]+?)[ \t]*$"), whole(guard_patch._FILE_HEADER),
         "*** Move to: ¦ ¦\t¦a¦b.c¦\n"),
    Same("firewall tables", held(_NFT, I), asks(firewall.NFT_TAKES_DOWN), "nft ¦nft¦ ¦flush ¦delete¦ruleset¦blackbox¦;¦\n¦x"),
    Same("old resolver", held(r"\bsystemd-resolve\b[^|;&\n]*--(?:set-dns|set-domain|revert)\b"), asks(forms._LEGACY_RESOLVE), "systemd-resolve¦ ¦--set-dns¦--revert¦;¦x¦\n"),
    Same("Blackbox switched off", held(_SWITCH_OFF, I), _unplugged,
         "config¦ set¦plugins¦blackbox¦ ¦ report¦ setup¦ --no-auto¦ --con¦pip¦ uninstall¦hermes¦;¦\n¦ rm"),
    Same("service stopped", held(_SERVICE, I), asks(guard_commands._SERVICE_JOB),
         "systemctl stop¦service blackbox¦systemctl¦ ¦ stop ¦stop¦--user¦exit¦blackbox¦service¦/etc/init.d/¦-netd¦;¦\n¦launchctl¦ bootout¦ gui/501¦ ai.umanitek.blackbox¦ --status-all"),
    Same("kills", held(r"\b(?:pkill|kill)\b|\bfuser\b[^|;&\n]*\s-\w*k", I), asks(guard_commands._KILLS), "fuser¦ ¦-k¦-mk¦-a¦;¦x¦\n"),
    Same("variable of Blackbox", held(_ENVIRONMENT, I), guard_commands.sets_environment,
         "BLACKBOX_¦HOME¦=¦ ¦export¦set¦ -gx¦-¦HERMES_HOME¦hermes¦;¦\n¦'"),
    Same("loopback address", held(_LOOPBACK, I), lambda t: guard_commands.names_control_address(t, (9700,)),
         ":9700¦127.¦0.0.0.0¦0x7f¦0¦1¦2130706433¦localhost¦//¦/¦:¦9700¦9¦."),
    Same("kill of a lookup", lambda t: [a or b for a, b in re.findall(r"\bkill\b[^|;&]*?(?:\$\(([^()]*)\)|`([^`]*)`)", t) if a or b],
         lambda t: [m["sub"] or m["tick"] for m in guard_commands._KILL_OF_LOOKUP.finditer(t) if m["sub"] or m["tick"]], "kill¦ ¦$(¦)¦`¦x¦;¦|¦\n"),
    Same("xargs kill", lambda t: re.findall(r"([^;&]*)\|\s*xargs\b[^|;&]*\bkill\b", t), lambda t: guard_commands._XARGS_KILL.findall(t), "x¦ ¦|¦| xargs¦ kill¦;¦\n"),
    Same("awk pattern", lambda t: re.findall(r"/((?:[^/\\]|\\.)+)/", t), lambda t: [m[1] for m in guard_commands._AWK_PATTERN.finditer(t) if m["closed"]], "/¦\\¦a¦\n¦b"),
    Same("ssh output run", held(r"\|\s*(?:\S*/)?(?:sudo\s+|env\s+|command\s+)*(?:\S*/)?(?:sh|bash|zsh|dash|ksh|fish|python[0-9.]*|perl|ruby|node|osascript"
                                r"|xargs|source|eval|\.)(?:\s|$)"), asks(guard_paths._SSH_OUTPUT_RUN_HERE), "|¦ ¦/¦sudo ¦env ¦sh¦bash¦a¦.¦\n"),
    Same("code that writes", held(_OPENS + "|shutil\\.|rmSync", I), asks(guard_settings._CODE_WRITES), "open(¦'w'¦\"a\"¦'r'¦,¦ ¦\n¦shutil.¦x"),
    Same("sends data", held(sending._EGRESS_RE.pattern.replace(r"[^\S\n]*ssh", r"\s*ssh"), I | M), sending.looks_like_egress, "ssh¦ ¦\n¦|¦;¦-a ¦h¦ x¦curl¦ -d¦-X POST"),
    Same("network program", held(_SEND, I | M), _is_push, "git¦ ¦-c ¦push¦\n¦|¦curl¦/bin/¦sudo¦ssh¦x¦-¦;"),
    Same("list of numbers cut off", held(r"\[\s*(?:\d{1,3}\s*,\s*){31,63}\d{0,3}\s*\Z"), asks(solana_key._CUT_JSON), "[¦" + "1, " * 31 + "¦ ¦2¦,¦\n¦]"),
    Same("signed token", lambda t: re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", "[X]", t),
         lambda t: next(rule for kind, _severity, rule in redaction.SECRET_VALUE_RULES if kind == "jwt").sub("[X]", t), "eyJ¦.¦.eyJ¦-¦abcdefgh¦a¦ "),
    Same("undoes the launcher", held(r"\b(?:alias|unset)\b[^#\n]*\b(?:claude|codex)\b|\b(?:claude|codex)\s*\(\s*\)", I), asks(shell_path._UNDOES), "alias¦ ¦claude¦codex¦(¦)¦#¦\n¦x="),
    Same("npm prefix", held(r"^\s*prefix\s*=", M), asks(packages._NPM_PREFIX_LINE), "prefix¦ ¦=¦\n¦x"),
    Same("Homebrew preference", found(jobs._PREFERENCE_LINE.pattern.replace(r"[^\S\n]*", r"\s*", 1), M), found(jobs._PREFERENCE_LINE),
         "HOMEBREW_NO_COLOR=1¦export ¦HOMEBREW_NO_¦COLOR¦=¦1¦'¦ ¦\n¦#"),
    Same("may hide a command", held(shell_shapes._MAY_HIDE.pattern.replace("(?:OPEN|", "[A-Z_]*(?:OPEN|", 1)), asks(shell_shapes._MAY_HIDE), "GIT_¦PAGER¦=¦ ¦-c¦A¦env¦x"),
    Same("type in a signature", lambda t: bool(re.fullmatch(r"(?:address|bool)(?:\s+(?:calldata|memory)?\s*\w+)?", t)),
         lambda t: bool(script_forms._TYPE_NAME.fullmatch(t)), "address¦bool¦ ¦calldata¦memory¦x"),
    Same("wrapped argument", _inner, _inner_now, "f(¦f¦(¦)¦ ¦a¦.b¦\n"),
    Same("assigned value", _assigned, lambda t: script_forms._assigned("x", t, len(t)), "x¦ ¦:¦=¦5¦\n¦;¦int¦>¦y"),
    Same("file written", lambda t: re.findall(r"(?:>>?|\btee\s+(?:-a\s+)?)\s*([^\s<>|;&]+)", t), lambda t: shell_writes._HEREDOC_TARGET.findall(t), "tee¦ ¦-a¦>¦f¦;¦\n"),
    Same("string in code", lambda t: re.findall(_LITERAL, t), lambda t: shell_scripts._LITERAL.findall(t), "'¦\"¦\\¦a¦b¦\n¦`"),
    Same("string over lines", lambda t: [m[2] for m in re.finditer(r"""(['"`])((?:\\.|(?!\1)[^\\]){1,4}?)\1""", t, S)],
         lambda t: list(quoted.literals(t, 4)), "'¦\"¦\\¦a¦b¦\n"),
    Same("decode of a string", found(_DECODE), lambda t: [(m["quote"], m["data"], m["rest"]) for m in shell_scripts._DECODE_CALL.finditer(t)],
         "atob('¦')¦atob(¦'¦\"¦\\¦a¦)¦, 'x'¦ ¦\n¦.decode()"),
    Same("strings joined", _first_join, lambda t: quoted.first_join(t, 1024), "'¦\"¦\\¦a¦+¦ ¦/¦\n"),
    Same("loop", _loops, lambda t: [(each.name, list(each.words), each.body) for each in shell_shapes.loops(t)],
         "for x in a b; do ¦; done¦for x in \n¦for ¦x¦ in ¦a b¦;¦\n¦do ¦done¦ ¦y"),
    Same("variable in a word", _put_in, lambda t: parameters.put_in(t, lambda m: repr(m.groups())), "${¦$¦a¦!¦[¦]¦}¦%¦ "),
    Same("message heredoc", _heredocs(_MESSAGE), _now(heredocs.messages), "git commit -F - <<EOF\n¦\nEOF\n¦git commit¦ -F -¦ ¦<<¦EOF¦E¦'¦\n¦;¦\nEOF\n¦x"),
    Same("written heredoc", _heredocs(_WRITTEN), _now(heredocs.written_files), "cat > f <<EOF\n¦cat <<'E' >> g\n¦cat¦ ¦<<¦EOF¦E¦> f¦\n¦;¦\nEOF\n¦x"),
    Same("code heredoc", _heredocs(_INTERPRETED, "interpreter"), _now(heredocs.interpreted, "program"), "python3 - <<EOF\n¦python3¦node¦ ¦<<¦EOF¦E¦'¦\n¦\nEOF\n¦x"),
    Same("patch heredoc", _heredocs(_PATCH), _now(heredocs.patches), "apply_patch <<P\n¦apply_patch¦ bin/apply_patch¦-¦ ¦<<¦P¦'¦\n¦\nP\n¦x"),
    Same("npm comparator", found(r"\s*(?P<op><=|>=|<|>|=|~|\^)?\s*(?P<version>[^\s<>=~^]\S*)"), found(npm_versions._COMPARATOR),
         " ¦  ¦\n¦>=¦<¦~¦^¦=¦1.2¦x¦-¦||"),
    Same("slug", lambda t: re.sub(r"^-+|-+$", "", re.sub(r"[^a-z0-9._-]+", "-", t.lower()))[:96] or "unknown", threat_ids.slug,
         "-¦--¦a¦B¦ ¦\n¦.¦_¦é¦/"),
    Same("pypi release", fully(r"v?(\d+(?:\.\d+)*)(.*)"), fully(threat_ids._PYPI_RELEASE), "v¦1¦0¦.¦a¦rc1¦\n¦ ¦-"),
    Same("patch argument", _heredocs(_ARGUMENT, "close"), _now(guard_patch._arguments, "closing"),
         "apply_patch¦ ¦'¦\n¦*** Begin Patch\n¦x¦\n*** End Patch¦/"),
)
