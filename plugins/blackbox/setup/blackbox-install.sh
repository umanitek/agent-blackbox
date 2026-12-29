#!/usr/bin/env bash
# ============================================================================
# Agent Blackbox — one-command installer (macOS / Linux)
# ============================================================================
# A thin, guided wrapper around the Hermes Agent dev setup that adds the
# Blackbox threat-graph layer: it wires up the plugin, installs the OriginTrail
# DKG node CLI, bootstraps a mainnet node, enables the plugin, and writes
# sensible config defaults — so onboarding is one command and dead simple.
#
# Usage:
#   curl -fsSL https://blackbox.umanitek.ai | bash
#   # or, from a clone:
#   ./scripts/blackbox-install.sh [--help]
#
# Idempotent: safe to re-run. If the DKG node or initial threat-graph sync
# cannot complete, the installer exits non-zero and prints clear next steps
# instead of claiming Blackbox is fully ready with an empty ruleset.
# ============================================================================

set -euo pipefail

# ── Configuration (override via env) ────────────────────────────────────────
REPO_URL="${BLACKBOX_REPO_URL:-https://github.com/umanitek/agent-blackbox.git}"
REPO_BRANCH="${BLACKBOX_REPO_BRANCH:-main}"
# Setup-only mode: Blackbox is already installed as a plugin (the Hermes plugin catalog),
# and `hermes blackbox setup` runs this script for everything after Hermes — the DKG
# node, the graphs, attach, sync, dashboard and services — in the Hermes it runs in.
# The caller passes HERMES_BIN, VENV_DIR (that Hermes's Python environment),
# BLACKBOX_INSTALL_DIR, BLACKBOX_HELPER_DIR (the plugin's copies of the helper scripts),
# BLACKBOX_PLUGIN_DIR and BLACKBOX_REVISION (the plugin's pinned commit).
BLACKBOX_SETUP_ONLY="${BLACKBOX_SETUP_ONLY:-false}"
REPO_DIR=""   # set by resolve_repo; setup-only mode has no checkout
HERMES_HOME="${HERMES_HOME:-$HOME/.hermes}"
# Run a command, giving up after SECONDS (macOS has no timeout(1)). Returns its exit code,
# or non-zero when it had to be stopped (and then says so on stderr: "blackbox: stopped after …").
run_with_timeout() {
    local seconds="$1" pid watcher rc
    shift
    "$@" &
    pid=$!
    # The watcher takes its sleep down with it when it is stopped: a sleep left behind would keep a
    # caller's $(…) or pipe open for the whole limit after the command had already finished.
    ( trap 'kill "$sleeper" 2>/dev/null; exit 0' TERM
      sleep "$seconds" >/dev/null 2>&1 & sleeper=$!
      wait "$sleeper"
      kill "$pid" 2>/dev/null && echo "blackbox: stopped after ${seconds}s: $1" >&2 ) >/dev/null &
    watcher=$!
    wait "$pid"
    rc=$?
    kill "$watcher" 2>/dev/null
    wait "$watcher" 2>/dev/null
    return "$rc"
}

# How long a hermes command may take to say where it is installed.
BLACKBOX_HERMES_ANSWER_SECONDS=30

# The folder the hermes command $1 says it is installed in (`--version`: "Install directory: …");
# nothing when it fails, says nothing or does not answer in time.
hermes_install_dir() {
    local answer
    answer="$(mktemp)" || return 0
    run_with_timeout "$BLACKBOX_HERMES_ANSWER_SECONDS" "$1" --version </dev/null >"$answer" 2>/dev/null || true
    sed -n -e '/^Install directory: */{' -e 's///p' -e 'q' -e '}' "$answer"
    rm -f "$answer"
}

# ── Reading a command file without running it ────────────────────────────────────────────────
# Hermes and this installer write launchers of one shape only, and only that shape is read:
#
#     #!/bin/sh                      (or bash, or either through /usr/bin/env)
#     unset PYTHONPATH               (Hermes until 2026-09; PYTHONHOME too)
#     exec <program> <fixed words> "$@"
#
# Every word is fixed text, so nothing but <program> can run. A file with anything else in it — a
# condition, a second command, a variable, a comment — is the person's own and is never read as a
# launcher. Pip's console scripts (a Python shebang and pip's own lines) are the one other shape.
LAUNCHER_REST=""      # what is still to be read
LAUNCHER_WORD=""      # the word just read, its quotes taken away
LAUNCHER_PROGRAM=""   # launcher_read's answer: the program, as an absolute path
LAUNCHER_CODE=""      # … and the Python code handed to it with -c, when it is given any

# Reads one fixed shell word and the space after it off LAUNCHER_REST; fails on anything the shell
# would expand or act on.
launcher_next_word() {
    local LC_ALL=C rest="$LAUNCHER_REST" part
    LAUNCHER_WORD=""
    while :; do
        case "$rest" in
            \'*\'*) rest="${rest#?}"; part="${rest%%\'*}"; rest="${rest#*\'}" ;;
            \"*\"*)
                rest="${rest#?}"; part="${rest%%\"*}"; rest="${rest#*\"}"
                case "$part" in *[\$\`\\]*) return 1 ;; esac ;;
            [A-Za-z0-9_@%+=:,./-]*) part="${rest%%[!A-Za-z0-9_@%+=:,./-]*}"; rest="${rest#"$part"}" ;;
            *) break ;;
        esac
        LAUNCHER_WORD="$LAUNCHER_WORD$part"
    done
    [ "$rest" != "$LAUNCHER_REST" ] && [ "${rest# }" != "$rest" ] || return 1
    LAUNCHER_REST="${rest# }"
}

# Reads the command file $1 into LAUNCHER_PROGRAM and LAUNCHER_CODE; fails, leaving both empty,
# when it is not exactly one of the shapes above.
launcher_read() {
    local text first previous="" program="" code=""
    LAUNCHER_PROGRAM="" LAUNCHER_CODE=""
    [ -f "$1" ] && [ ! -L "$1" ] && [ -r "$1" ] || return 1
    text="$(LC_ALL=C head -c 65536 "$1" 2>/dev/null | LC_ALL=C tr -d '\000'; printf .)"   # the dot keeps the last line end
    text="${text%.}"
    first="${text%%$'\n'*}"
    LAUNCHER_REST="${text#*$'\n'}"
    case "$first" in
        '#!/bin/sh'|'#!/bin/'bash|'#!/usr/bin/env sh'|'#!/usr/bin/env bash') ;;
        '#!/bin/'*|'#!/usr/bin/'*) return 1 ;;   # the system's own python3, env …: says nothing
        '#!/'*)
            launcher_is_console_script "$LAUNCHER_REST" || return 1
            LAUNCHER_PROGRAM="${first#\#!}"
            return 0 ;;
        *) return 1 ;;
    esac
    while :; do
        case "$LAUNCHER_REST" in
            $'unset PYTHONPATH\n'*|$'unset PYTHONHOME\n'*) LAUNCHER_REST="${LAUNCHER_REST#*$'\n'}" ;;
            'exec /'*|'exec "/'*|"exec '/"*) LAUNCHER_REST="${LAUNCHER_REST#exec }"; break ;;
            *) return 1 ;;
        esac
    done
    while [ "$LAUNCHER_REST" != $'"$@"\n' ] && [ "$LAUNCHER_REST" != '"$@"' ]; do
        launcher_next_word || return 1
        [ -n "$program" ] || program="$LAUNCHER_WORD"
        [ "$previous" != -c ] || code="$LAUNCHER_WORD"
        previous="$LAUNCHER_WORD"
    done
    LAUNCHER_PROGRAM="$program" LAUNCHER_CODE="$code"
    [ -n "$program" ]
}

# Whether the text $1 is what pip or uv write under the shebang of a hermes console script: only
# their lines, and the import of Hermes's own entry point among them.
launcher_is_console_script() {
    grep -qxE 'from (hermes_cli\.main|acp_adapter\.entry) import main' <<<"$1" &&
        ! grep -qvxE "from (hermes_cli\.main|acp_adapter\.entry) import main|import (re|sys)|# -\*- coding: utf-8 -\*-|if __name__ == ['\"]__main__['\"]:| +(el)?if sys\.argv\[0\]\.endswith\(\"(-script\.pyw|\.exe)\"\):| +sys\.argv\[0\] = (sys\.argv\[0\]\[:-(11|4)\]|re\.sub\(r'\(-script\\\.pyw\|\\\.exe\)\?\\$', '', sys\.argv\[0\]\))| +sys\.exit\(main\(\)\)|" <<<"$1"
}

# PATH with the links of its existing folders resolved; a part that does not exist stays as written.
real_path_of() {
    local path="$1" rest=""
    while [ "$path" != / ] && [ "$path" != . ] && [ ! -d "$path" ]; do
        rest="/$(basename "$path")$rest"
        path="$(dirname "$path")"
    done
    path="$(cd "$path" 2>/dev/null && pwd -P || printf '%s' "$path")"
    printf '%s\n' "${path%/}$rest"
}

# The program the command file or link $1 runs, as an absolute path; nothing when that is not certain.
launcher_program() {
    local path="$1" target hops=0
    if [ -L "$path" ]; then
        while [ -L "$path" ] && [ "$hops" -lt 40 ]; do
            target="$(readlink "$path")"
            [ "${target#/}" != "$target" ] || target="$(dirname "$path")/$target"
            path="$target"
            hops=$((hops + 1))
        done
        real_path_of "$path"
    elif launcher_read "$path"; then
        printf '%s\n' "$LAUNCHER_PROGRAM"
    fi
}

# The checkout an earlier Hermes launcher loads: those run the store's Python, which outlives the
# checkout, with `sys.path.insert(0, '<checkout>')` in their code. Nothing for any other file.
launcher_loaded_checkout() {
    launcher_read "$1" && [ -n "$LAUNCHER_CODE" ] || return 0
    LC_ALL=C sed -n -e "s/.*sys\.path\.insert(0, '\(\/[^']*\)').*/\1/p" \
        -e 's/.*sys\.path\.insert(0, "\(\/[^"]*\)").*/\1/p' <<<"$LAUNCHER_CODE" | sed -n 1p
}

# The folder the live launcher $1 belongs to, or its program when that is in no Hermes layout.
launcher_owner() {
    local program owner part
    owner="$(launcher_loaded_checkout "$1")"
    program="$(launcher_program "$1")"
    for part in /.hermes/bin/ /.venv/bin/ /venv/bin/; do
        [ -n "$owner" ] || [ "${program%"$part"*}" = "$program" ] || owner="${program%"$part"*}"
    done
    printf '%s\n' "${owner:-$program}"
}

# Whether the folder $1 is an Agent Blackbox checkout, whole or damaged. Blackbox's own files say so; any
# Hermes may have a folder of that name.
is_blackbox_checkout() {
    [ -f "$1/plugins/blackbox/plugin.yaml" ] || [ -d "$1/plugins/blackbox/kernel" ]
}

# The Blackbox checkout the command $1 leads to, read from the command itself, so it counts whatever its
# state: a link whose program is missing, a file that is no program any more. A link is judged at each
# step as written, because a checkout's venv can itself be a link into Hermes's environment store.
# Fails when it leads nowhere certain or that checkout is gone.
launcher_blackbox_checkout() {
    local path="$1" target owner part hops=0
    while [ -L "$path" ] && [ "$hops" -lt 40 ]; do
        target="$(readlink "$path")"
        [ "${target#/}" != "$target" ] || target="$(dirname "$path")/$target"
        path="$target"
        hops=$((hops + 1))
        for part in /.hermes/bin/ /.venv/bin/ /venv/bin/; do
            owner="${path%"$part"*}"
            [ "$owner" != "$path" ] && is_blackbox_checkout "$owner" || continue
            real_path_of "$owner"
            return 0
        done
    done
    owner="$(launcher_owner "$1")"
    [ -n "$owner" ] && is_blackbox_checkout "$owner" || return 1
    printf '%s\n' "$owner"
}

# A name beside $1 that nothing has: "$1<suffix>", then "$1<suffix>.2", …
free_name_beside() {
    local name="$1$2" number=2
    while install_path_exists "$name"; do
        name="$1$2.$number"
        number=$((number + 1))
    done
    printf '%s\n' "$name"
}

# The Hermes this installer put here earlier (an Agent Blackbox checkout behind ~/.local/bin/hermes).
our_installed_hermes_dir() {
    local launcher="$HOME/.local/bin/hermes" dir=""
    [ -x "$launcher" ] || return 1
    dir="$(hermes_install_dir "$launcher")"
    [ -n "$dir" ] && [ -f "$dir/plugins/blackbox/plugin.yaml" ] || return 1
    printf '%s\n' "$dir"
}

# The checkout a re-run installs into: the one that answers, or the one a hermes command that does
# not answer leads to — a broken Blackbox is repaired where it is, never replaced or handed over —
# when this installer can prove it made it.
installed_blackbox_checkout() {
    local launcher="$HOME/.local/bin/hermes" dir=""
    if ! dir="$(our_installed_hermes_dir)"; then
        dir=""
        [ ! -x "$launcher" ] || dir="$(hermes_install_dir "$launcher")"
        [ -z "$dir" ] || [ ! -d "$dir" ] || return 1   # it answers: another Hermes
        dir="$(launcher_blackbox_checkout "$launcher")" || return 1
    fi
    # The command only points there; a developer's own clone has one too. Only the installer's proof counts.
    installer_made_checkout "$dir" || return 1
    printf '%s\n' "$dir"
}

# Written into an install's own checkout when it is done (inside .git: no file of the checkout changes),
# and, while Blackbox moves onto another Hermes, the folder it is leaving: proof that they are ours.
BLACKBOX_CHECKOUT_MARK=".git/blackbox-installed"
blackbox_moving_from_file() { printf '%s\n' "${BLACKBOX_HOME:-$HERMES_HOME/blackbox}/moving-from"; }

# Whether an earlier run of this installer put the folder $1 there. Only proof counts: the mark, the install
# manifest, a move it had begun, or a service of Blackbox's that leads into it. That it
# holds Blackbox's source proves nothing: it can be the person's own clone, with work in it.
installer_made_checkout() {
    local dir="$1" real home="${BLACKBOX_HOME:-$HERMES_HOME/blackbox}" name file
    [ -d "$dir" ] || return 1
    real="$(real_path_of "$dir")"
    [ ! -e "$dir/$BLACKBOX_CHECKOUT_MARK" ] || return 0
    for name in "$dir" "$real"; do
        ! grep -qxF -- "$(printf 'host\t%s' "$name")" "$home/install-manifest/manifest.tsv" 2>/dev/null || return 0
        ! grep -qxF -- "$name" "$(blackbox_moving_from_file)" 2>/dev/null || return 0
        for file in "$HOME"/Library/LaunchAgents/ai.umanitek.blackbox-*.plist "$HOME"/.config/systemd/user/blackbox-*.service \
            /etc/systemd/system/blackbox-*.service; do
            ! grep -qF -- "$name/" "$file" 2>/dev/null || return 0
        done
    done
    # A hermes command that leads into it is not proof: a clone's own ./setup-hermes.sh makes one.
    return 1
}

# Whether nothing is in the way at $1: no such path, or an empty folder.
install_place_is_free() {
    { [ ! -e "$1" ] && [ ! -L "$1" ]; } || { [ -d "$1" ] && [ -z "$(ls -A "$1" 2>/dev/null)" ]; }
}

# Sets BLACKBOX_INSTALL_ROOT, the checkout this run installs into: the folder the person named; else a
# Blackbox of ours right here; else the one already installed; else a new ./agent-blackbox. A folder that is
# there without proof that it is ours is left alone (BLACKBOX_LEFT_ALONE, said by main), and Blackbox goes
# to the installed one, or to a free place in the home folder.
BLACKBOX_LEFT_ALONE=""
choose_install_root() {
    local here="$PWD/agent-blackbox"
    BLACKBOX_LEFT_ALONE=""
    if [ -n "${BLACKBOX_INSTALL_DIR:-}" ]; then
        BLACKBOX_INSTALL_ROOT="$BLACKBOX_INSTALL_DIR"
        return 0
    fi
    if [ -f "$PWD/pyproject.toml" ] && [ -d "$PWD/plugins/blackbox" ]; then
        here="$PWD"
    elif [ -n "$BLACKBOX_INSTALLED_CHECKOUT" ]; then
        BLACKBOX_INSTALL_ROOT="$BLACKBOX_INSTALLED_CHECKOUT"
        return 0
    fi
    if install_place_is_free "$here" || installer_made_checkout "$here"; then
        BLACKBOX_INSTALL_ROOT="$here"
        return 0
    fi
    BLACKBOX_LEFT_ALONE="$here"
    if [ -n "$BLACKBOX_INSTALLED_CHECKOUT" ]; then
        BLACKBOX_INSTALL_ROOT="$BLACKBOX_INSTALLED_CHECKOUT"
    elif install_place_is_free "$HOME/agent-blackbox" || installer_made_checkout "$HOME/agent-blackbox"; then
        BLACKBOX_INSTALL_ROOT="$HOME/agent-blackbox"
    else
        BLACKBOX_INSTALL_ROOT="$(free_name_beside "$HOME/agent-blackbox" -installed)"
    fi
}

# The checkout an earlier run of this installer installed ("" = none): a re-run installs THERE.
BLACKBOX_INSTALLED_CHECKOUT=""
if [ "$BLACKBOX_SETUP_ONLY" != true ]; then
    BLACKBOX_INSTALLED_CHECKOUT="$(installed_blackbox_checkout || true)"
fi
# Keep the managed npm DKG package and node state inside the Agent Blackbox
# checkout. For a local script this is the current repository; when Blackbox is
# already installed it is that install's checkout, wherever this script runs
# from (KI-577: run from another folder, it cloned a second copy there and then
# failed in Hermes's launcher step); for a first curl | bash install the default
# is ./agent-blackbox beneath the directory where the user invoked the
# installer. BLACKBOX_INSTALL_DIR remains the explicit override.
choose_install_root
BLACKBOX_INSTALL_SCRIPT="${BASH_SOURCE[0]:-}"
if [ -n "$BLACKBOX_INSTALL_SCRIPT" ] && [ -f "$BLACKBOX_INSTALL_SCRIPT" ]; then
    _blackbox_script_root="$(cd "$(dirname "$BLACKBOX_INSTALL_SCRIPT")/.." && pwd)"
    if [ -f "$_blackbox_script_root/pyproject.toml" ] &&
        [ -d "$_blackbox_script_root/plugins/blackbox" ]; then
        BLACKBOX_INSTALL_ROOT="$_blackbox_script_root"
        BLACKBOX_LEFT_ALONE=""   # run from that checkout on purpose
    fi
    unset _blackbox_script_root
fi
DKG_NETWORK="${BLACKBOX_DKG_NETWORK:-mainnet-base}"   # a valid dkg mainnet (mainnet-base | mainnet-gnosis). Base uses ETH for gas. No testnet.
BLACKBOX_HOME="${BLACKBOX_HOME:-$HERMES_HOME/blackbox}"
BLACKBOX_SYSTEMD_DIR=/etc/systemd/system   # where system units go (node service units below)
# Present only while systemd runs as the init system (sd_booted(3)): a container, or WSL2 without
# [boot] systemd=true, has the systemctl command but no running systemd (KI-626).
BLACKBOX_SYSTEMD_RUNTIME_DIR=/run/systemd/system
BLACKBOX_BOOT_SERVICES=""   # "none" when this Linux cannot start Blackbox's services at boot (protection_summary)
BLACKBOX_DKG_LAUNCHD_LABEL=ai.umanitek.blackbox-dkg   # the node's LaunchAgent on macOS (register_boot_service)
# The system folders every service PATH carries after its own tools. /usr/sbin is not optional: the
# DKG node runs `lsof` to see who holds its store's LOCK and refuses to start when it cannot, and
# macOS (and RHEL-family Linux) keep lsof only in /usr/sbin — a LaunchAgent without it crash-looped
# at every login (KI-427).
BLACKBOX_SERVICE_SYSTEM_PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
BLACKBOX_LINGER_DIR=/var/lib/systemd/linger   # systemd-logind keeps one file per lingering user here
BLACKBOX_PTRACE_SCOPE_FILE=/proc/sys/kernel/yama/ptrace_scope   # read by register_key_console
BLACKBOX_DKG_PORT_EXPLICIT=false
[ -n "${BLACKBOX_DKG_PORT+x}" ] && BLACKBOX_DKG_PORT_EXPLICIT=true
BLACKBOX_DKG_STORE_URL_EXPLICIT=false
[ -n "${BLACKBOX_DKG_STORE_URL+x}" ] && BLACKBOX_DKG_STORE_URL_EXPLICIT=true
BLACKBOX_DKG_PORT="${BLACKBOX_DKG_PORT:-9320}"
# The Blazegraph container's port: `listed` is the first free one of the store's listed ports
# (sync/store_port). A container still on another port is recovered there, and moved at the end.
BLACKBOX_DKG_STORE_PORT="${BLACKBOX_DKG_STORE_PORT:-listed}"
BLACKBOX_DKG_STORE_URL="${BLACKBOX_DKG_STORE_URL:-}"
BLACKBOX_DKG_STORE_MANAGED_BY_DKG=false
BLACKBOX_DKG_STORE_NAMESPACE="agent-blackbox"
BLACKBOX_DKG_STORE_BACKEND="auto"
BLACKBOX_DKG_SELECTED_STORE_BACKEND=""
BLACKBOX_DOCKER_REQUIRED=false
BLACKBOX_DKG_ACCEPT_STORE_RESET=false
BLACKBOX_DKG_HOME="$BLACKBOX_INSTALL_ROOT/.dkg"
BLACKBOX_DKG_CLI_DIR="$BLACKBOX_INSTALL_ROOT/dkg"
BLACKBOX_DKG_BIN="$BLACKBOX_DKG_CLI_DIR/node_modules/.bin/dkg"
# A folder at the front of the DKG node's PATH that holds an `oxigraph` only on a glibc Linux the
# node mistakes for musl (provide_dkg_oxigraph_on_path, BB-LINUX-052). Blackbox's own node
# restarts read the same folder name (sync/managed_node.py OXIGRAPH_PATH_FOLDER).
BLACKBOX_DKG_OXIGRAPH_PATH_DIR="$BLACKBOX_DKG_HOME/oxigraph-on-path"
# The DKG node release this Blackbox installs and the sha512 the downloaded package must
# have (`npm view <package> dist.integrity`). The hash is checked on the tarball npm will
# install, never on the registry's own claim about it. Another BLACKBOX_DKG_PACKAGE needs
# its own BLACKBOX_DKG_INTEGRITY, or BLACKBOX_DKG_INTEGRITY=unpinned to skip the check knowingly.
BLACKBOX_DKG_DEFAULT_PACKAGE="@origintrail-official/dkg@10.1.2"
BLACKBOX_DKG_DEFAULT_INTEGRITY="sha512-CC+d2hs7B7f3/arQryX1MMnCo5JGL2+22dxSkE2cWKW3EAMaxkVKZLG/DW/+VsBT8QMz6GGBX75OF8DvugFC5A=="
BLACKBOX_DKG_PACKAGE="${BLACKBOX_DKG_PACKAGE:-$BLACKBOX_DKG_DEFAULT_PACKAGE}"
BLACKBOX_DKG_INTEGRITY="${BLACKBOX_DKG_INTEGRITY:-}"
if [ -z "$BLACKBOX_DKG_INTEGRITY" ] && [ "$BLACKBOX_DKG_PACKAGE" = "$BLACKBOX_DKG_DEFAULT_PACKAGE" ]; then
    BLACKBOX_DKG_INTEGRITY="$BLACKBOX_DKG_DEFAULT_INTEGRITY"
fi
# Packages whose install scripts the DKG node needs (its sqlite runtime check, the better-sqlite3
# native build, a postinstall, and since DKG 10.1.2 esbuild's platform-binary check). Older npm
# ran every install script; npm 12 runs only those the project's package.json lists under
# "allowScripts" (its --allow-scripts flag is refused for a project install), and without the
# better-sqlite3 build the node crashes on every start.
# Exactly the tree's install scripts: tests/fixtures/blackbox_dkg_install_scripts.json, re-recorded on
# every DKG pin change.
BLACKBOX_DKG_ALLOW_SCRIPTS=(@origintrail-official/dkg better-sqlite3 @openuidev/lang-core esbuild)
BLACKBOX_DKG_DAEMON_URL="http://127.0.0.1:$BLACKBOX_DKG_PORT"
BLACKBOX_DKG_STORE_QUEUE_LIMIT="${BLACKBOX_DKG_STORE_QUEUE_LIMIT:-512}"
BLACKBOX_DKG_LIST_CONTEXT_GRAPHS_PROJECTION="${BLACKBOX_DKG_LIST_CONTEXT_GRAPHS_PROJECTION:-1}"
# The node's own sync defaults (DKG 10.0.25: 10 sync jobs, queue 20), so verified data and community
# data sync side by side. Was 1/0 from the original installer; with one slot the community catch-ups
# starved the verified download (bench 2026-10-22: 10 slots, community on from the start, full graph
# in about 30 min with no deferrals and no store recovery).
BLACKBOX_DKG_SYNC_GLOBAL_MAX_INFLIGHT="10"
BLACKBOX_DKG_SYNC_GLOBAL_QUEUE_LIMIT="20"
BLACKBOX_DKG_DURABLE_SYNC_ENABLED="${BLACKBOX_DKG_DURABLE_SYNC_ENABLED:-1}"
BLACKBOX_DKG_CATCHUP_MAX_CONCURRENT_PEERS="1"
BLACKBOX_DKG_STORE_QUEUE_WAIT_TIMEOUT_MS="300000"
BLACKBOX_DKG_NODE_OPTIONS=""
# DKG 10.0.21+ recovery speed-ups (KI-282), both off by default in the node. The exact
# batch stream is read ONLY from the environment, so every launch path below passes it.
BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED="${BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED:-1}"
BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED="${BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED:-1}"
NODE_MAJOR="${BLACKBOX_NODE_MAJOR:-22}"
# nvm's installer is run only after its bytes match this pinned sha256 (Hermes catalog review,
# 2026-10-16): a changed or tampered script never reaches bash. The hash is of
# https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh and equals install.sh in the
# v0.40.3 release archive. Moving to a new nvm release moves both lines together.
NVM_INSTALL_VERSION_PIN="v0.40.3"
NVM_INSTALL_SHA256="2d8359a64a3cb07c02389ad88ceecd43f2fa469c06104f92f98df5b6f315275f"
BLACKBOX_DEFAULT_CONTEXT_GRAPH_ID="0x37b1Fdfd134e2b17583bCBdD3034F91504cD9C70/agent-blackbox-vm"
BLACKBOX_CONTEXT_GRAPH_ID="${BLACKBOX_CONTEXT_GRAPH_ID:-$BLACKBOX_DEFAULT_CONTEXT_GRAPH_ID}"
BLACKBOX_GRAPH_PEER_ID="${BLACKBOX_GRAPH_PEER_ID:-12D3KooWBJskzr2unXQG9mR3LRZFUJoxWr1PN6hTbyWyKndHXjZM}"
BLACKBOX_DKG_CATCHUP_TIMEOUT="${BLACKBOX_DKG_CATCHUP_TIMEOUT:-3600}"
BLACKBOX_LLM_PROVIDER="${BLACKBOX_LLM_PROVIDER:-}"
BLACKBOX_LLM_MODEL="${BLACKBOX_LLM_MODEL:-}"
BLACKBOX_LLM_KEY_SOURCE="${BLACKBOX_LLM_KEY_SOURCE:-}"
BLACKBOX_LLM_API_KEY="${BLACKBOX_LLM_API_KEY:-}"
BLACKBOX_HERMES_SETUP="${BLACKBOX_HERMES_SETUP:-reuse}" # reuse | always | never
BLACKBOX_AUTO_DASHBOARD="${BLACKBOX_AUTO_DASHBOARD:-1}"
BLACKBOX_SYNC_MODE="${BLACKBOX_SYNC_MODE:-wait}" # retained for compatibility; sync is controlled
BLACKBOX_INSTALL_INCOMPLETE=false
BLACKBOX_THREAT_GRAPH_INCOMPLETE=false
BLACKBOX_DETACHED_PID=""
BLACKBOX_DKG_ALREADY_RUNNING=false
BLACKBOX_DKG_FRESH_STATE=false
BLACKBOX_DKG_FOREIGN_ENDPOINT=false
BLACKBOX_DKG_RESTART_REQUIRED=false
BLACKBOX_DKG_RUNTIME_MARKER="$BLACKBOX_DKG_HOME/.blackbox-runtime.sha256"
BLACKBOX_DKG_NODE_PATH_MARKER="$BLACKBOX_DKG_HOME/.blackbox-node-path"
BLACKBOX_DKG_STORE_RESET_MARKER="$BLACKBOX_DKG_HOME/.blackbox-store-reset-pending"
BLACKBOX_DKG_RUNTIME_FINGERPRINT=""
HERMES_API_KEY_VARS='OPENAI_API_KEY|ANTHROPIC_API_KEY|OPENROUTER_API_KEY|NOUS_API_KEY|ZAI_API_KEY|KIMI_API_KEY|KIMI_CN_API_KEY|MINIMAX_API_KEY|MINIMAX_CN_API_KEY|GOOGLE_API_KEY|GEMINI_API_KEY|MISTRAL_API_KEY|GROQ_API_KEY|TOGETHER_API_KEY|XAI_API_KEY'
HERMES_API_KEY_RE="^[[:space:]]*(${HERMES_API_KEY_VARS})[[:space:]]*=[[:space:]]*[^[:space:]#]+"

# ── Colors / echo helpers (DRY) ─────────────────────────────────────────────
# ANSI-C ($'...') quoting stores REAL escape bytes, so the codes render both
# via `echo` and inside `cat <<EOF` heredocs (a plain '\033' string does not).
if [ -t 1 ]; then
    GREEN=$'\033[0;32m'; YELLOW=$'\033[0;33m'; CYAN=$'\033[0;36m'
    RED=$'\033[0;31m'; MINT=$'\033[38;5;115m'; BOLD=$'\033[1m'; NC=$'\033[0m'
else
    GREEN=''; YELLOW=''; CYAN=''; RED=''; MINT=''; BOLD=''; NC=''
fi

step()    { echo "${CYAN}→${NC} $1"; }
ok()      { echo "${GREEN}✓${NC} $1"; }
warn()    { echo "${YELLOW}⚠${NC} $1"; }
err()     { echo "${RED}✗${NC} $1"; }
heading() { echo ""; echo "${MINT}${BOLD}$1${NC}"; }

run_detached() {
    local log_file="$1"
    shift
    local python_bin="${VENV_DIR:-}/bin/python"
    if [ -x "$python_bin" ]; then
        # macOS has no setsid(1). Python's start_new_session creates a real
        # session boundary, so an installer exiting non-zero cannot propagate a
        # terminal hangup to the dashboard it already reported as running.
        BLACKBOX_DETACHED_PID="$("$python_bin" -c '
import subprocess, sys
log = open(sys.argv[1], "ab", buffering=0)
proc = subprocess.Popen(
    sys.argv[2:],
    stdin=subprocess.DEVNULL,
    stdout=log,
    stderr=subprocess.STDOUT,
    start_new_session=True,
    close_fds=True,
)
print(proc.pid)
' "$log_file" "$@")"
    elif command -v setsid >/dev/null 2>&1; then
        nohup setsid "$@" </dev/null >"$log_file" 2>&1 &
        BLACKBOX_DETACHED_PID=$!
    else
        # macOS has no `setsid`.  Detach stdin as well as stdout/stderr and
        # remove the job from Bash's table; otherwise the installer shell can
        # propagate a hangup when it exits, killing a dashboard/sync child it
        # just reported as running.
        nohup "$@" </dev/null >"$log_file" 2>&1 &
        BLACKBOX_DETACHED_PID=$!
    fi
    disown "$BLACKBOX_DETACHED_PID" 2>/dev/null || true
    install_record_started_pid "$BLACKBOX_DETACHED_PID"
}

detached_process_survived_startup() {
    local pid="${1:-}"
    local grace_seconds="${2:-2}"
    [ -n "$pid" ] || return 1
    sleep "$grace_seconds"
    kill -0 "$pid" 2>/dev/null
}

# A helper script shipped beside this installer: scripts/ in a checkout, the plugin's
# setup/ folder in setup-only mode (BLACKBOX_HELPER_DIR).
blackbox_helper() {
    printf '%s/%s' "${BLACKBOX_HELPER_DIR:-$REPO_DIR/scripts}" "$1"
}

# The node unit's memory lines below 8 GB (empty on 8 GB and up): Oxigraph runs as the node's child,
# so the cap holds both and MemoryMax keeps a kill inside Blackbox's cgroup. No MemoryHigh: over it the
# kernel stalls node and store together until the node's supervisor kills the node (BB-LINUX-158,
# sync/process_limits.py). The cap is the backstop; the other lines make a kill rarer and cheaper (BB-028, round 6):
#   MALLOC_ARENA_MAX - the pinned Oxigraph (0.5.8, linux_gnu) allocates through glibc malloc, which
#     gives each of RocksDB's busy threads its own arena (up to 8 per core); freed memory stays in
#     them as anonymous memory. Two arenas hold the store's anonymous growth to what it uses.
#   OOMPolicy=continue - systemd's default (stop) ends the WHOLE unit when the kernel kills inside
#     it, so a store killed at the cap took the node down and its sync with it. With continue the
#     node lives, respawns its store (DKG's Oxigraph supervisor) and its durable sync resumes from
#     its checkpoints. A killed node still restarts (Restart=on-failure).
#   DKG_CATCHUP_MAX_CONCURRENT_PEERS - how many peers the node reads the graph's shared memory from at once.
#     The node reads it ONLY from the environment (default 4). Without this line the service ran 3 at a time:
#     they filled its sync slots, re-read up to 1.4 million rows into memory and timed out, while the verified
#     download waited with nothing running: about 120 of 2,815 assets an hour (4 GB, 2026-12-25). Holding shared
#     memory back is no way out: after a restart the node itself starts a catch-up that includes it.
blackbox_dkg_memory_cap_lines() {
    local malloc_arenas=2
    [ -n "${BLACKBOX_DKG_MEMORY_MAX_MB:-}" ] || return 0
    printf 'MemoryMax=%sM\nOOMPolicy=continue\nEnvironment=MALLOC_ARENA_MAX=%s\n' \
        "$BLACKBOX_DKG_MEMORY_MAX_MB" "$malloc_arenas"
    printf 'Environment=DKG_CATCHUP_MAX_CONCURRENT_PEERS=%s\n' "${BLACKBOX_DKG_CATCHUP_MAX_CONCURRENT_PEERS:-1}"
}

blackbox_store_port_tool() {
    printf '%s\n' "${BLACKBOX_PLUGIN_DIR:-$REPO_DIR/plugins/blackbox}/sync/store_port/port.py"
}

prepare_blackbox_dkg_process_environment() {
    local helper="$(blackbox_helper blackbox-dkg-runtime-fingerprint.py)"
    local heap_mb
    if [ ! -f "$helper" ]; then
        warn "DKG runtime settings helper is missing: $helper"
        return 1
    fi
    if ! heap_mb="$("$VENV_DIR/bin/python" "$helper" heap 8192)" ||
        ! [[ "$heap_mb" =~ ^[1-9][0-9]*$ ]]; then
        warn "Could not resolve a safe Node.js heap limit for the DKG daemon."
        return 1
    fi
    if ! BLACKBOX_DKG_NODE_OPTIONS="$("$VENV_DIR/bin/python" "$helper" node-options "$heap_mb" "${NODE_OPTIONS:-}")"; then
        warn "Could not prepare Node.js options for the DKG daemon."
        return 1
    fi
    # Sync transfers at once, by the machine's memory (sync/process_limits.sync_slots): the
    # node's own 10 from 8 GB, 4 below — the store shares the machine (bench 2026-10-22).
    local slots=""
    if slots="$("$VENV_DIR/bin/python" "$helper" sync-slots)" && [[ "$slots" =~ ^[0-9]+\ [0-9]+$ ]]; then
        BLACKBOX_DKG_SYNC_GLOBAL_MAX_INFLIGHT="${slots%% *}"
        BLACKBOX_DKG_SYNC_GLOBAL_QUEUE_LIMIT="${slots##* }"
    else
        warn "Could not size the node's sync slots for this machine; using the node's defaults."
    fi
    # The node's memory cap below 8 GB (sync/process_limits.memory_cap, BB-PENDING-980c58): the
    # systemd unit carries it, so the store's growth in a first sync is held inside Blackbox's cgroup.
    local cap=""
    BLACKBOX_DKG_MEMORY_MAX_MB=""
    if cap="$("$VENV_DIR/bin/python" "$helper" memory-cap)" && [[ "$cap" =~ ^[1-9][0-9]*$ ]]; then
        BLACKBOX_DKG_MEMORY_MAX_MB="$cap"
    fi
    # Record them so Blackbox's own node restarts (blackbox sync, the dashboard)
    # relaunch with the same limits (sync/process_limits.py). Not fatal: without
    # the record those restarts use the same defaults computed again.
    if ! "$VENV_DIR/bin/python" "$helper" write-limits "$BLACKBOX_DKG_HOME" "$BLACKBOX_DKG_NODE_OPTIONS" \
        "$BLACKBOX_DKG_STORE_QUEUE_LIMIT" >/dev/null; then
        warn "Could not record the DKG node limits; Blackbox restarts will recompute them."
    fi
    # The node's store listens only on a port from one list (sync/store_port/port.py). This puts the
    # part that moves it into the node's home and names it in the options every start of the node
    # gets; the port moves when the node next starts with them, never before. The same file lets
    # Blackbox's Blazegraph scripts (blackbox-blazegraph*.mjs) reach a listed port.
    if ! BLACKBOX_DKG_NODE_OPTIONS="$("$VENV_DIR/bin/python" -I "$(blackbox_store_port_tool)" prepare \
        "$BLACKBOX_DKG_HOME" "$BLACKBOX_DKG_NODE_OPTIONS")"; then
        warn "Could not prepare the DKG node's store port."
        return 1
    fi
    export BLACKBOX_STORE_PORT_PRELOAD="$BLACKBOX_DKG_HOME/blackbox-store-port.cjs"
    ok "DKG safety limits: V8 heap ${heap_mb}MB; $BLACKBOX_DKG_SYNC_GLOBAL_MAX_INFLIGHT syncs at once${BLACKBOX_DKG_MEMORY_MAX_MB:+; memory capped at ${BLACKBOX_DKG_MEMORY_MAX_MB}MB}"
}

blackbox_dkg() {
    local node_bin_dir="" node_program accept_store_reset=0
    # Node.js's folder only when found by an absolute path (BB-LINUX-057: `dirname ""` is ".").
    node_program="$(command -v node 2>/dev/null || true)"
    case "$node_program" in /*) node_bin_dir="$(dirname "$node_program")" ;; esac
    if [ "$BLACKBOX_DKG_ACCEPT_STORE_RESET" = true ] ||
        [ -f "$BLACKBOX_DKG_STORE_RESET_MARKER" ]; then
        accept_store_reset=1
    fi
    # Process-level guards intentionally wrap the DKG entrypoint, not a store
    # adapter, so Blazegraph and managed Oxigraph receive identical protection.
    # DKG_SYNC_TOTAL_TIMEOUT_MS and DKG_SWM_RECOVERY_TIMEOUT_MS have no effect: the
    # node reads neither (DKG 10.0.25 has its sync limits built in).
    PATH="${node_bin_dir:+$node_bin_dir:}$BLACKBOX_DKG_OXIGRAPH_PATH_DIR:$PATH" \
    DKG_HOME="$BLACKBOX_DKG_HOME" \
    DKG_ACCEPT_STORE_RESET="$accept_store_reset" \
    DKG_STORE_QUEUE_LIMIT="$BLACKBOX_DKG_STORE_QUEUE_LIMIT" \
    DKG_LIST_CONTEXT_GRAPHS_PROJECTION="$BLACKBOX_DKG_LIST_CONTEXT_GRAPHS_PROJECTION" \
    DKG_SYNC_ON_CONNECT_ENABLED="0" \
    DKG_SYNC_RECONCILER_ENABLED="0" \
    DKG_DURABLE_SYNC_ENABLED="$BLACKBOX_DKG_DURABLE_SYNC_ENABLED" \
    DKG_SYNC_GLOBAL_MAX_INFLIGHT="$BLACKBOX_DKG_SYNC_GLOBAL_MAX_INFLIGHT" \
    DKG_SYNC_GLOBAL_QUEUE_LIMIT="$BLACKBOX_DKG_SYNC_GLOBAL_QUEUE_LIMIT" \
    DKG_CATCHUP_MAX_CONCURRENT_PEERS="$BLACKBOX_DKG_CATCHUP_MAX_CONCURRENT_PEERS" \
    DKG_STORE_QUEUE_WAIT_TIMEOUT_MS="$BLACKBOX_DKG_STORE_QUEUE_WAIT_TIMEOUT_MS" \
    DKG_SYNC_TOTAL_TIMEOUT_MS="1800000" \
    DKG_SWM_RECOVERY_TIMEOUT_MS="3600000" \
    DKG_EXACT_BATCH_STREAM_ENABLED="$BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED" \
    DKG_VM_RECOVERY_PREFETCH_ENABLED="$BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED" \
    NODE_OPTIONS="$BLACKBOX_DKG_NODE_OPTIONS" \
    "$BLACKBOX_DKG_BIN" "$@"
}

# The service an earlier install registered to supervise the node (register_boot_service):
# "systemd" (system unit), "systemd-user", "launchd", or nothing — a first install, where the
# installer runs the node itself until the service is registered at the end.
blackbox_dkg_supervisor() {
    if command -v systemctl >/dev/null 2>&1; then
        if [ -f "$BLACKBOX_SYSTEMD_DIR/blackbox-dkg.service" ] &&
            systemctl is-enabled --quiet blackbox-dkg 2>/dev/null; then
            echo systemd
            return 0
        fi
        if [ -f "$HOME/.config/systemd/user/blackbox-dkg.service" ] &&
            systemctl --user is-enabled --quiet blackbox-dkg 2>/dev/null; then
            echo systemd-user
            return 0
        fi
    fi
    if [ "$(uname -s 2>/dev/null)" = Darwin ] && [ -f "$HOME/Library/LaunchAgents/$BLACKBOX_DKG_LAUNCHD_LABEL.plist" ]; then
        echo launchd
    fi
    return 0
}

# `blackbox_dkg_control start|stop|restart|reload` — through the supervising service when there is
# one. A supervised node stopped or started with `dkg stop`/`dkg start` behind the service's
# back makes the two fight: the service's node exits "failed", the service restarts it, and
# the unit's ExecStartPre `dkg stop` (the orphan guard) kills the copy the installer just
# started — the unit flaps, and the catch-up that follows fails "Daemon already running"
# (KI-414). The plugin restarts through the service for the same reason (FIX-0014). A stop
# through the service stays stopped (systemd does not restart a requested stop; launchd's
# job is unloaded) until the matching start. `reload` makes the service re-read its definition
# first: `restart` (kickstart) runs the definition launchd already HOLDS, so after a rollback
# put the previous plist back it would keep running the failed attempt's (E2E recheck
# 2026-11-21: exit 127, node down).
blackbox_dkg_control() {
    local action="$1" target
    case "$(blackbox_dkg_supervisor)" in
        systemd | systemd-user)
            local -a systemctl_cmd=(systemctl)
            [ "$(blackbox_dkg_supervisor)" = systemd-user ] && systemctl_cmd+=(--user)
            if [ "$action" = reload ]; then
                "${systemctl_cmd[@]}" daemon-reload || return 1
                action=restart
            fi
            "${systemctl_cmd[@]}" "$action" blackbox-dkg
            ;;
        launchd)
            target="gui/$(id -u)/$BLACKBOX_DKG_LAUNCHD_LABEL"
            case "$action" in
                reload) blackbox_launchd_reload "$BLACKBOX_DKG_LAUNCHD_LABEL" ;;
                stop) launchctl bootout "$target" 2>/dev/null || true ;;
                start | restart)
                    if launchctl print "$target" >/dev/null 2>&1; then
                        if [ "$action" = restart ]; then
                            launchctl kickstart -k "$target"
                        else
                            launchctl kickstart "$target"
                        fi
                    else
                        launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/$BLACKBOX_DKG_LAUNCHD_LABEL.plist"
                    fi
                    ;;
            esac
            ;;
        *)
            if [ "$action" = restart ] || [ "$action" = reload ]; then
                blackbox_dkg stop && blackbox_dkg start
            else
                blackbox_dkg "$action"
            fi
            ;;
    esac
}

# How long a restarted DKG node may take to answer again. An empty store starts in seconds, but
# a node holding the whole verified graph (~10M triples) spends ~100 s reopening its store, so a
# fixed 90 s rolled back every update of a synced install (KI-457). One setting, read by the
# installers and by Blackbox itself (sync/managed_node.py); the handover wait follows it.
BLACKBOX_DKG_RUNTIME_WAIT_SECONDS="${BLACKBOX_DKG_RUNTIME_WAIT_SECONDS:-300}"
BLACKBOX_DKG_HANDOVER_WAIT_SECONDS="${BLACKBOX_DKG_HANDOVER_WAIT_SECONDS:-$BLACKBOX_DKG_RUNTIME_WAIT_SECONDS}"
# A node that answers but is not the service's is given this long to be the service's own starting
# up, then stopped as a stray (at most this many times) during the handover (KI-529).
BLACKBOX_DKG_HANDOVER_STRAY_GRACE_SECONDS="${BLACKBOX_DKG_HANDOVER_STRAY_GRACE_SECONDS:-10}"
BLACKBOX_DKG_HANDOVER_STRAY_STOPS="${BLACKBOX_DKG_HANDOVER_STRAY_STOPS:-3}"

# The pid of the process the node's service runs (`dkg start --foreground`, the DKG CLI's own
# supervisor), or nothing when the service is not running it.
blackbox_dkg_service_pid() {
    local pid=""
    case "$1" in
        systemd) pid="$(systemctl show -p MainPID --value blackbox-dkg 2>/dev/null)" ;;
        systemd-user) pid="$(systemctl --user show -p MainPID --value blackbox-dkg 2>/dev/null)" ;;
        launchd)
            pid="$(launchctl print "gui/$(id -u)/$BLACKBOX_DKG_LAUNCHD_LABEL" 2>/dev/null |
                sed -nE 's/^[[:space:]]*pid = ([0-9]+).*/\1/p' | head -n 1)"
            ;;
    esac
    pid="$(printf '%s' "$pid" | tr -dc '0-9')"
    [ "$pid" = 0 ] && pid=""   # systemd's MainPID for a unit that is not running
    printf '%s' "$pid"
}

# The pid of the process serving the node's API port, or "" when that can not be read (no lsof,
# or nothing listens). WHY (KI-533, E2E full4 2026-11-22): the node answers before it writes
# daemon.pid, so judging by daemon.pid took the service's own, still-starting copy for a stray and
# stopped it three times on a fresh install (launchd started the node 4x in a minute).
blackbox_dkg_serving_pid() {
    local port
    port="$(printf '%s' "$BLACKBOX_DKG_DAEMON_URL" | sed -nE 's#^[a-z]+://[^/:]+:([0-9]+).*#\1#p')"
    [ -n "$port" ] && command -v lsof >/dev/null 2>&1 || return 0
    lsof -nP -iTCP:"$port" -sTCP:LISTEN -t 2>/dev/null | head -n 1 | tr -dc '0-9'
}

# Whether process $1 is $2 or runs under it (its parent, grandparent … at most 6 levels): the node
# daemon runs under the CLI the service started (`dkg start --foreground` -> daemon-foreground).
blackbox_dkg_descends_from() {
    local pid="$1" ancestor="$2" level=0
    while [ -n "$pid" ] && [ "$pid" != 0 ] && [ "$pid" != 1 ] && [ "$level" -lt 6 ]; do
        [ "$pid" = "$ancestor" ] && return 0
        pid="$(ps -o ppid= -p "$pid" 2>/dev/null | tr -dc '0-9')"
        level=$((level + 1))
    done
    return 1
}

# The pid serving the node: the API port's listener, else the pid the daemon wrote ("" = unknown).
blackbox_dkg_node_pid() {
    local pid
    pid="$(blackbox_dkg_serving_pid)"
    [ -n "$pid" ] || { [ -f "$BLACKBOX_DKG_HOME/daemon.pid" ] && pid="$(tr -dc '0-9' <"$BLACKBOX_DKG_HOME/daemon.pid")"; }
    printf '%s' "$pid"
}

# Whether the running node is the one the service *supervisor* runs: the process serving it is the
# service's own process or runs under it.
blackbox_dkg_owned_by() {
    local service_pid node_pid
    service_pid="$(blackbox_dkg_service_pid "$1")"
    [ -n "$service_pid" ] || return 1
    node_pid="$(blackbox_dkg_node_pid)"
    [ -n "$node_pid" ] || return 1
    blackbox_dkg_descends_from "$node_pid" "$service_pid"
}

# Whether a copy of the node that is NOT the service's is serving: a known serving pid that does
# not run under the service. Unknown (still starting, nothing readable) is never a stray.
blackbox_dkg_stray() {
    local service_pid node_pid
    blackbox_dkg_answers || return 1
    node_pid="$(blackbox_dkg_node_pid)"
    [ -n "$node_pid" ] || return 1
    service_pid="$(blackbox_dkg_service_pid "$1")"
    [ -n "$service_pid" ] && blackbox_dkg_descends_from "$node_pid" "$service_pid" && return 1
    return 0
}

# Where launchd keeps the node's error output: launchd has no journal, so without this a node
# that fails under the LaunchAgent leaves no trace. Errors only — the node writes its own log.
blackbox_dkg_launchd_error_log() {
    printf '%s/launchd-errors.log' "$BLACKBOX_DKG_HOME"
}

blackbox_dkg_answers() {
    curl -fsS --max-time 5 "$BLACKBOX_DKG_DAEMON_URL/api/status" >/dev/null 2>&1
}

# A first install has no service yet, so it runs the node itself (with install-only settings,
# e.g. sync-on-connect off). Registering the service does not move that node under it: launchd's
# copy exits "Daemon already running" and is relaunched for ever, systemd's is only enabled — so
# until a reboot nothing supervises the node and it keeps the install-only settings (KI-426).
# Hand it over: stop the installer's copy, start the node through its service, and confirm the
# service's process is the one serving. If the service does not take it, the node is started
# again directly so protection never drops, and the run says so.
# Stops this install's own unsupervised node copy (`dkg stop` acts only on this DKG home's
# daemon.pid) and waits until that process is gone, at most BLACKBOX_DKG_STOP_WAIT_SECONDS.
# WHY (KI-533, E2E full3 2026-11-22): `dkg stop` returns before the daemon exits; a service copy
# started in that window exits "Daemon already running" and launchd relaunches it.
BLACKBOX_DKG_STOP_WAIT_SECONDS="${BLACKBOX_DKG_STOP_WAIT_SECONDS:-30}"
blackbox_dkg_stop_and_wait() {
    local pid waited=0
    pid="$(tr -dc '0-9' <"$BLACKBOX_DKG_HOME/daemon.pid" 2>/dev/null || true)"
    blackbox_dkg stop >/dev/null 2>&1 || true
    [ -n "$pid" ] || return 0
    while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt "$BLACKBOX_DKG_STOP_WAIT_SECONDS" ]; do
        sleep 1
        waited=$((waited + 1))
    done
    return 0
}

hand_dkg_node_to_service() {
    local supervisor waited=0 since_restart=0 stray_stops=0
    supervisor="$(blackbox_dkg_supervisor)"
    [ -n "$supervisor" ] || return 0
    if blackbox_dkg_owned_by "$supervisor" && blackbox_dkg_answers; then
        ok "The DKG node already runs under its $supervisor service"
        return 0
    fi
    step "Handing the DKG node to its $supervisor service ..."
    # The service already runs its node, still starting (it answers after it opens its store): wait
    # for it — stopping it here and restarting it was a second, needless start (KI-541).
    if [ -z "$(blackbox_dkg_service_pid "$supervisor")" ] || blackbox_dkg_stray "$supervisor"; then
        blackbox_dkg_stop_and_wait   # the installer's own, unsupervised copy
        blackbox_dkg_control restart >/dev/null 2>&1 || true
    fi
    while [ "$waited" -lt "$BLACKBOX_DKG_HANDOVER_WAIT_SECONDS" ]; do
        if blackbox_dkg_owned_by "$supervisor" && blackbox_dkg_answers; then
            ok "The DKG node now runs under its $supervisor service"
            return 0
        fi
        # A node that answers but is not the service's is a stray copy of THIS install's node —
        # e.g. one something restarted behind the service while it was coming up (KI-529). The
        # service's copy cannot start while it lives ("Daemon already running"), so stop it
        # (`dkg stop` acts only on the daemon.pid in this install's DKG home, never another
        # program) and start the node through the service again — a bounded number of times.
        since_restart=$((since_restart + 1))
        if [ "$since_restart" -ge "$BLACKBOX_DKG_HANDOVER_STRAY_GRACE_SECONDS" ] \
            && [ "$stray_stops" -lt "$BLACKBOX_DKG_HANDOVER_STRAY_STOPS" ] && blackbox_dkg_stray "$supervisor"; then
            step "Another copy of the DKG node is running outside its $supervisor service; stopping it"
            blackbox_dkg_stop_and_wait
            blackbox_dkg_control restart >/dev/null 2>&1 || true
            stray_stops=$((stray_stops + 1))
            since_restart=0
        fi
        sleep 1
        waited=$((waited + 1))
    done
    warn "The $supervisor service did not take over the DKG node within ${BLACKBOX_DKG_HANDOVER_WAIT_SECONDS}s."
    if [ "$supervisor" = launchd ] && [ -s "$(blackbox_dkg_launchd_error_log)" ]; then
        warn "Its last errors ($(blackbox_dkg_launchd_error_log)):"
        tail -n 5 "$(blackbox_dkg_launchd_error_log)" | sed 's/^/    /'
    fi
    if ! blackbox_dkg_answers; then
        blackbox_dkg_control stop >/dev/null 2>&1 || true   # so it does not fight the direct copy
        blackbox_dkg start >/dev/null 2>&1 || true
    fi
    warn "The node runs without its service until the next reboot or login; re-run the installer to retry."
}

# A per-user systemd service runs only while its user has a login session: without lingering,
# logging out stops the node and a reboot does not start it until that user logs in again — on a
# server nobody logs in to, it never runs (KI-428). Lingering is systemd's documented switch for
# this; most systems let a user set it for themselves, otherwise it needs root once.
ensure_user_lingering() {
    command -v loginctl >/dev/null 2>&1 || return 0
    local user
    user="$(id -un)"
    [ -e "$BLACKBOX_LINGER_DIR/$user" ] && return 0
    if loginctl enable-linger "$user" >/dev/null 2>&1 || "$(system_sudo)" -n loginctl enable-linger "$user" >/dev/null 2>&1; then
        ok "Lingering on for $user: Blackbox's services keep running after logout and start at boot"
    else
        warn "Blackbox's services stop when $user logs out and start again only at the next login."
        warn "To keep them running: sudo loginctl enable-linger $user"
    fi
}

blackbox_has_dkg_state() {
    [ -f "$BLACKBOX_DKG_HOME/auth.token" ] || [ -f "$BLACKBOX_DKG_HOME/config.json" ]
}

prepare_blackbox_dkg_runtime_fingerprint() {
    local fingerprinter="$(blackbox_helper blackbox-dkg-runtime-fingerprint.py)"
    local node_bin
    local applied=""
    if [ ! -f "$fingerprinter" ]; then
        BLACKBOX_INSTALL_INCOMPLETE=true
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        warn "DKG runtime fingerprint helper is missing; loaded npm runtime cannot be verified."
        return 1
    fi
    node_bin="$(command -v node)"
    if ! BLACKBOX_DKG_RUNTIME_FINGERPRINT="$("$VENV_DIR/bin/python" "$fingerprinter" compute \
        "$BLACKBOX_DKG_CLI_DIR" "$BLACKBOX_DKG_HOME" "$node_bin" "$BLACKBOX_DKG_BIN" \
        "$BLACKBOX_DKG_STORE_QUEUE_LIMIT" "$BLACKBOX_DKG_LIST_CONTEXT_GRAPHS_PROJECTION" \
        "$BLACKBOX_DKG_SYNC_GLOBAL_MAX_INFLIGHT" "$BLACKBOX_DKG_NODE_OPTIONS" \
        "$BLACKBOX_DKG_CATCHUP_MAX_CONCURRENT_PEERS" \
        "$BLACKBOX_DKG_STORE_QUEUE_WAIT_TIMEOUT_MS")"; then
        BLACKBOX_INSTALL_INCOMPLETE=true
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        warn "Could not fingerprint the configured DKG runtime; setup is incomplete."
        return 1
    fi
    if [ -f "$BLACKBOX_DKG_RUNTIME_MARKER" ]; then
        applied="$(tr -d '\r\n' <"$BLACKBOX_DKG_RUNTIME_MARKER")"
    fi
    if [ "$applied" != "$BLACKBOX_DKG_RUNTIME_FINGERPRINT" ]; then
        BLACKBOX_DKG_RESTART_REQUIRED=true
    fi
}

record_blackbox_dkg_runtime_fingerprint() {
    local fingerprinter="$(blackbox_helper blackbox-dkg-runtime-fingerprint.py)"
    if [ -z "$BLACKBOX_DKG_RUNTIME_FINGERPRINT" ] ||
        ! "$VENV_DIR/bin/python" "$fingerprinter" record \
            "$BLACKBOX_DKG_RUNTIME_MARKER" "$BLACKBOX_DKG_RUNTIME_FINGERPRINT"; then
        BLACKBOX_INSTALL_INCOMPLETE=true
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        warn "DKG restarted, but its applied runtime fingerprint could not be recorded."
        return 1
    fi
    printf '%s\n' "$(command -v node)" >"$BLACKBOX_DKG_NODE_PATH_MARKER"
    return 0
}

# Why the node did not come up, from what its service recorded: launchd's last exit status and
# the last lines of the node's error log (E2E recheck 2026-11-21: "did not activate … within
# 300s" hid "env: node: No such file or directory"). Prints nothing it cannot read.
BLACKBOX_DKG_ERROR_LINES=8
explain_dkg_not_ready() {
    local log status
    if [ "$(blackbox_dkg_supervisor)" = launchd ]; then
        status="$(launchctl print "gui/$(id -u)/$BLACKBOX_DKG_LAUNCHD_LABEL" 2>/dev/null |
            awk -F'= ' '/last exit (code|status)/ { print $2; exit }')"
        [ -n "$status" ] && step "The node's service last exited with: $status"
    fi
    log="$(blackbox_dkg_launchd_error_log)"
    if [ -s "$log" ]; then
        step "The node's last errors ($log):"
        tail -n "$BLACKBOX_DKG_ERROR_LINES" "$log" | sed 's/^/    /'
    fi
    return 0
}

# How the node's start is waited for (KI-520/521, E2E recheck 2026-11-21: an update of a synced
# install failed on a fixed 300 s wait — the node needed ~6 min to reopen a store holding the
# whole graph — and rolled back a working install). DECISION: the wait follows the node's real
# progress, not a bigger number. Up to BLACKBOX_DKG_RUNTIME_WAIT_SECONDS it waits as before; past
# that it keeps waiting only while the node is ALIVE under the same pid and its daemon.log keeps
# advancing (a line within BLACKBOX_DKG_STALL_SECONDS), never past BLACKBOX_DKG_LOAD_CEILING_SECONDS.
# A node restarted by its service is waited through (said) and only BLACKBOX_DKG_RESTART_LIMIT
# restarts without an answer are a crash loop; a node with no live process fails once
# BLACKBOX_DKG_RUNTIME_WAIT_SECONDS have passed (a restart has a moment with no pid, so "gone"
# alone is never failed at once: BB-LINUX-070). Either way with its cause (explain_dkg_not_ready). An update is NOT committed while the node is still loading: the
# install is kept only once the new build is proven running; reopening the existing store is
# local work, not the network sync "no sync wait" is about, and Network Shield keeps its last
# lists meanwhile (keep_verified).
BLACKBOX_DKG_STALL_SECONDS="${BLACKBOX_DKG_STALL_SECONDS:-180}"
BLACKBOX_DKG_LOAD_CEILING_SECONDS="${BLACKBOX_DKG_LOAD_CEILING_SECONDS:-1800}"
BLACKBOX_DKG_WAIT_SLICE_SECONDS="${BLACKBOX_DKG_WAIT_SLICE_SECONDS:-15}"
# How many times the node may be started again (a new pid) during one wait before it is a crash
# loop. WHY not the first change (BB-LINUX-070, Linux round: 2 of 6 root re-installs rolled back):
# a re-install's own restart, or one service restart while the node reopens a big store, changes the
# pid once and the node then answers; the wait keys on the node's own answer, within the same ceilings.
BLACKBOX_DKG_RESTART_LIMIT="${BLACKBOX_DKG_RESTART_LIMIT:-3}"

# The pid in the node's daemon.pid when that process is alive, else nothing.
blackbox_dkg_live_pid() {
    local pid=""
    [ -f "$BLACKBOX_DKG_HOME/daemon.pid" ] && pid="$(tr -dc '0-9' <"$BLACKBOX_DKG_HOME/daemon.pid")"
    [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && printf '%s' "$pid"
    return 0
}

# The size of the node's daemon.log (0 when there is none): it grows while the node is working.
blackbox_dkg_log_size() {
    local log="$BLACKBOX_DKG_HOME/daemon.log"
    [ -f "$log" ] && wc -c <"$log" | tr -dc '0-9' || printf '0'
}
wait_for_blackbox_dkg_runtime() {
    local verifier="$(blackbox_helper blackbox-dkg-runtime-fingerprint.py)"
    local expected_commit started now pid last_pid="" restarts=0 size last_size progress why=""
    if ! expected_commit="$("$VENV_DIR/bin/python" "$verifier" commit \
        "$BLACKBOX_DKG_CLI_DIR")"; then
        BLACKBOX_INSTALL_INCOMPLETE=true
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        warn "Could not resolve the published DKG build commit."
        return 1
    fi
    step "Waiting for the DKG node to answer (a synced node reopens its threat graph in a few minutes) ..."
    started="$(date +%s)"; progress="$started"; last_size="$(blackbox_dkg_log_size)"
    while ! "$VENV_DIR/bin/python" "$verifier" wait \
        "$BLACKBOX_DKG_DAEMON_URL" "$expected_commit" "$BLACKBOX_DKG_WAIT_SLICE_SECONDS" >/dev/null 2>&1; do
        now="$(date +%s)"
        pid="$(blackbox_dkg_live_pid)"
        size="$(blackbox_dkg_log_size)"
        [ "$size" != "$last_size" ] && { progress="$now"; last_size="$size"; }
        if [ -n "$pid" ]; then
            if [ -n "$last_pid" ] && [ "$pid" != "$last_pid" ]; then
                restarts=$((restarts + 1)); progress="$now"
                step "  … the node was restarted (pid $last_pid → $pid); waiting for it to answer"
                if [ "$restarts" -ge "${BLACKBOX_DKG_RESTART_LIMIT:-3}" ]; then
                    why="the node was restarted $restarts times without answering (a crash loop)"
                fi
            fi
            last_pid="$pid"
        fi
        if [ -z "$why" ] && [ $((now - started)) -ge "$BLACKBOX_DKG_RUNTIME_WAIT_SECONDS" ]; then
            if [ -z "$pid" ]; then
                why="the node is not running"
            elif [ $((now - progress)) -ge "$BLACKBOX_DKG_STALL_SECONDS" ]; then
                why="the node has written nothing for $((now - progress))s"
            elif [ $((now - started)) -ge "$BLACKBOX_DKG_LOAD_CEILING_SECONDS" ]; then
                why="it was still starting after $((now - started))s"
            else
                step "  … the node is still loading its threat graph ($((now - started))s, pid $pid); Network Shield keeps its last lists meanwhile"
            fi
        fi
        if [ -n "$why" ]; then
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            warn "The DKG daemon did not activate npm build ${expected_commit:0:12}: $why."
            explain_dkg_not_ready
            return 1
        fi
    done
    ok "DKG daemon is ready on npm build ${expected_commit:0:12}"
}

# Whether the node's settings file $1 can be read whole; a missing one can (a new node). WHY before anything reads it
# (BB-INSTALL-007): a damaged or empty file was read as "no settings" and defaults were written over it, so the node's
# name, relays and store choice were lost. The node may be writing it right now, so it is read again for a few seconds.
node_settings_are_readable() {
    "$VENV_DIR/bin/python" - "$1" <<'PYEOF' && return 0
import json
import sys
import time
from pathlib import Path

for _ in range(10):
    try:
        if isinstance(json.loads(Path(sys.argv[1]).read_bytes().decode("utf-8-sig")), dict):
            raise SystemExit(0)
    except FileNotFoundError:
        raise SystemExit(0)
    except (OSError, ValueError):
        pass
    time.sleep(0.5)
raise SystemExit(1)
PYEOF
    err "The settings of Blackbox's DKG node can not be read: $1 is empty or damaged. It was not changed."
    step "Put a good copy of that file back, or move it away to start with new settings, then run this installer again."
    return 1
}

# The same for the person's Hermes settings (config.yaml). Whole = missing, or a mapping: the engine's own rule
# (kernel/yaml_files.load_for_edit). With no YAML library nothing here writes the file, so it passes.
hermes_settings_are_readable() {
    "$VENV_DIR/bin/python" - "$HERMES_HOME/config.yaml" <<'PYEOF' && return 0
import sys
import time
try:
    try:
        import hermes_yaml as yaml  # Hermes 0.21.7+
    except ImportError:
        import yaml
except Exception:
    raise SystemExit(0)

for _ in range(6):   # empty or half there: another program may be writing it this moment
    try:
        with open(sys.argv[1], encoding="utf-8-sig") as f:
            if isinstance(yaml.safe_load(f), dict):
                raise SystemExit(0)
    except FileNotFoundError:
        raise SystemExit(0)
    except Exception:
        pass
    time.sleep(0.5)
raise SystemExit(1)
PYEOF
    err "Your Hermes settings can not be read: $HERMES_HOME/config.yaml is empty or damaged. It was not changed."
    step "Put a good copy of that file back, or move it away to start with new settings, then run this installer again."
    return 1
}

migrate_legacy_blackbox_dkg_home() {
    local legacy_home="$HOME/.hermes/blackbox/dkg"
    local legacy_bin="$HOME/.hermes/blackbox/dkg-cli/node_modules/.bin/dkg"
    local legacy_pid=""
    [ "$(cd "$(dirname "$BLACKBOX_DKG_HOME")" 2>/dev/null && pwd -P)/$(basename "$BLACKBOX_DKG_HOME")" != \
        "$(cd "$(dirname "$legacy_home")" 2>/dev/null && pwd -P)/$(basename "$legacy_home")" ] || return 0
    [ -f "$legacy_home/config.json" ] || return 0
    if [ ! -e "$BLACKBOX_DKG_HOME" ] && ! node_settings_are_readable "$legacy_home/config.json"; then
        exit 1   # before its node is stopped or moved
    fi

    [ -f "$legacy_home/daemon.pid" ] && legacy_pid="$(tr -dc '0-9' <"$legacy_home/daemon.pid")"
    if [ -n "$legacy_pid" ] && kill -0 "$legacy_pid" 2>/dev/null; then
        if [ ! -x "$legacy_bin" ]; then
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            warn "The deprecated Blackbox DKG is running, but its stop command is missing: $legacy_bin"
            return 1
        fi
        step "Stopping the deprecated Blackbox DKG at $legacy_home ..."
        if ! DKG_HOME="$legacy_home" "$legacy_bin" stop; then
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            warn "Could not stop the deprecated Blackbox DKG safely."
            return 1
        fi
        if kill -0 "$legacy_pid" 2>/dev/null; then
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            warn "The deprecated Blackbox DKG did not stop; its state was not moved."
            return 1
        fi
    fi

    if [ ! -e "$BLACKBOX_DKG_HOME" ]; then
        if ! install_record_node_move "$legacy_home" "$BLACKBOX_DKG_HOME" ||
            ! move_node_folder "$legacy_home" "$BLACKBOX_DKG_HOME"; then
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            warn "The Blackbox DKG at $legacy_home could not be moved to $BLACKBOX_DKG_HOME; it is whole where it was, with its keys."
            return 1
        fi
        ok "Migrated the Blackbox DKG identity and graph state into this checkout"
    else
        warn "Deprecated DKG state remains at $legacy_home (stopped); current state is $BLACKBOX_DKG_HOME."
    fi
}

port_in_use() {
    "$VENV_DIR/bin/python" - "$1" <<'PYEOF'
import socket
import sys

port = int(sys.argv[1])
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.settimeout(0.5)
try:
    raise SystemExit(0 if sock.connect_ex(("127.0.0.1", port)) == 0 else 1)
finally:
    sock.close()
PYEOF
}

set_blackbox_dkg_port() {
    BLACKBOX_DKG_PORT="$1"
    BLACKBOX_DKG_DAEMON_URL="http://127.0.0.1:$BLACKBOX_DKG_PORT"
}

choose_blackbox_dkg_port() {
    local start="$BLACKBOX_DKG_PORT"
    local candidate
    for candidate in $(seq "$start" 9399); do
        if ! port_in_use "$candidate"; then
            set_blackbox_dkg_port "$candidate"
            ok "Using Blackbox DKG port $BLACKBOX_DKG_PORT"
            return 0
        fi
    done
    return 1
}

# The DKG-managed Oxigraph store listens on its own loopback port, 7878 unless the node's
# config.json names one (store.options.port). Another DKG node on this machine — a second
# product, a developer's own node — very likely holds 7878 already, and two stores cannot
# share a port: Blackbox's node would fail to start its store. So a Blackbox node whose
# config names no port gets the first free one from BLACKBOX_OXIGRAPH_FIRST_PORT, written
# into its config. Prints the port to write, or nothing to leave the config as it is (a
# configured port is kept; a Blackbox node already running holds its port itself).
# The search starts ABOVE 7878: "free" is only what this moment shows, and another node's
# store is briefly down whenever that node restarts — a Mac install probed inside such a
# 2-second gap, took 7878 and failed to start (2026-10-22). Blackbox never takes the default.
BLACKBOX_OXIGRAPH_FIRST_PORT=7879
BLACKBOX_OXIGRAPH_LAST_PORT=7978
choose_blackbox_oxigraph_port() {
    local candidate
    [ "$BLACKBOX_DKG_ALREADY_RUNNING" = true ] && return 0
    for candidate in $(seq "$BLACKBOX_OXIGRAPH_FIRST_PORT" "$BLACKBOX_OXIGRAPH_LAST_PORT"); do
        if ! port_in_use "$candidate"; then
            printf '%s' "$candidate"
            return 0
        fi
    done
    return 1
}

check_blackbox_dkg_port() {
    local port="$BLACKBOX_DKG_PORT"
    local url="$BLACKBOX_DKG_DAEMON_URL"
    if command -v curl >/dev/null 2>&1 && curl -fsS "$url/api/status" >/dev/null 2>&1; then
        if blackbox_has_dkg_state; then
            ok "Blackbox DKG endpoint already responds at $url"
            BLACKBOX_DKG_ALREADY_RUNNING=true
            return 0
        fi
        warn "Port $port already has a DKG endpoint, but $BLACKBOX_DKG_HOME has no Blackbox node state."
        BLACKBOX_DKG_FOREIGN_ENDPOINT=true
        if [ "$BLACKBOX_DKG_PORT_EXPLICIT" = true ]; then
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            step "Set BLACKBOX_DKG_PORT to a free port or stop the process on $url."
            return 1
        fi
        step "Choosing a different Blackbox-owned port so the existing DKG node is untouched."
        choose_blackbox_dkg_port || {
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            warn "Could not find a free Blackbox DKG port in 9320-9399."
            return 1
        }
        return 0
    fi
    if port_in_use "$port"; then
        warn "Port $port is already in use, but it did not answer as a DKG node at $url."
        if [ "$BLACKBOX_DKG_PORT_EXPLICIT" = true ]; then
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            step "Set BLACKBOX_DKG_PORT to a free port and re-run the installer."
            return 1
        fi
        step "Choosing a different Blackbox-owned port."
        choose_blackbox_dkg_port || {
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            warn "Could not find a free Blackbox DKG port in 9320-9399."
            return 1
        }
    fi
    return 0
}

docker_setup_hint() {
    heading "Docker is required for the Blazegraph store"
    case "$OS" in
        macos)
            err "Docker Desktop is not installed or its engine is not running."
            step "Install and start it, wait for Docker to report Ready, then re-run Blackbox:"
            echo ""
            echo "    brew install --cask docker && open -a Docker"
            echo ""
            step "Docker's official guide: https://docs.docker.com/desktop/setup/install/mac-install/"
            ;;
        linux)
            err "Docker Engine is not installed, running, or accessible to this user."
            step "Install and start it, then log out/in once so the docker group applies:"
            echo ""
            echo '    curl -fsSL https://get.docker.com | sudo sh && sudo systemctl enable --now docker && sudo usermod -aG docker "$USER"'
            echo ""
            step "Docker's official guide: https://docs.docker.com/engine/install/"
            ;;
    esac
    step "Verify Docker before retrying: docker info"
}

require_docker_for_blazegraph() {
    if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
        ok "Docker engine is ready for Blazegraph"
        return 0
    fi
    if [ "$OS" = "macos" ] && command -v docker >/dev/null 2>&1 &&
        [ -d "/Applications/Docker.app" -o -d "$HOME/Applications/Docker.app" ]; then
        # Only a Docker Desktop this run opens is this run's to close again; one the user
        # already had open (even with its engine stuck) is left as it is.
        if ! pgrep -f 'Docker.app/Contents/MacOS/' >/dev/null 2>&1; then
            BLACKBOX_OPENED_DOCKER_DESKTOP=true
        fi
        step "Docker Desktop's engine is not running; starting it now ..."
        open -gja Docker >/dev/null 2>&1 || true
        local waited=0
        while [ "$waited" -lt 120 ]; do
            if docker info >/dev/null 2>&1; then
                ok "Docker Desktop is ready for Blazegraph"
                return 0
            fi
            sleep 5
            waited=$((waited + 5))
            if [ $((waited % 15)) -eq 0 ]; then
                step "Waiting for Docker Desktop (${waited}s) ..."
            fi
        done
        warn "Docker Desktop did not become ready within 120 seconds."
        # This run opened it, so this run closes it again: a failed start must not leave
        # a half-started Docker Desktop behind on the machine.
        if [ "${BLACKBOX_OPENED_DOCKER_DESKTOP:-false}" = true ]; then
            osascript -e 'quit app "Docker"' >/dev/null 2>&1 || true
            BLACKBOX_OPENED_DOCKER_DESKTOP=false
        fi
    fi
    if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
        BLACKBOX_DOCKER_REQUIRED=true
        # With the store left to Blackbox ("auto"), no Docker is not a failure: the caller offers
        # the Oxigraph store, and shows how to get Docker only if the person declines it. A red
        # "✗ Docker Desktop is not installed" on that default path read as a failed install
        # (E2E 2026-11-21).
        if [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ]; then
            step "Docker is not running here; Blackbox can use its Oxigraph store instead (no Docker needed)."
        else
            docker_setup_hint
        fi
        return 1
    fi
    ok "Docker engine is ready for Blazegraph"
}

# Whether Docker can run the Blazegraph store RIGHT NOW (its engine answers). Setup-only mode
# (`hermes blackbox setup`) uses this to pick its store: a Docker Desktop that is installed but not
# running is not started for it, because Oxigraph needs no Docker and opening someone's
# Docker Desktop is not ours to do (2026-11-03: setup on Hermes Desktop launched it and waited 120 s).
# The Windows installer's setup-only check already asked only "is it running".
blackbox_docker_available() {
    command -v docker >/dev/null 2>&1 || return 1
    docker info >/dev/null 2>&1
}

use_blackbox_oxigraph() {
    BLACKBOX_DOCKER_REQUIRED=false
    BLACKBOX_DKG_SELECTED_STORE_BACKEND="oxigraph-server"
    BLACKBOX_DKG_STORE_URL=""
    BLACKBOX_DKG_STORE_MANAGED_BY_DKG=false
    warn "Using the DKG-managed Oxigraph store (no Docker container required)."
}

# Docker cannot run the Blazegraph store (not installed, its engine not answering, or the
# store's container failing to start — KI-313/KI-398): the install falls back to the
# DKG-managed Oxigraph store and never dead-ends (product decision, 2026-10-17). A person at a
# terminal is still asked, with yes as the default — Enter, or no answer within
# BLACKBOX_STORE_PROMPT_SECONDS, takes Oxigraph; only an explicit "n" stops the install
# (and the install record then removes everything this run did). With no terminal —
# an agent, a script, a server — Oxigraph is chosen automatically and the run says why.
BLACKBOX_STORE_PROMPT_SECONDS="${BLACKBOX_STORE_PROMPT_SECONDS:-30}"
confirm_oxigraph_fallback() {
    local reason="$1"
    local answer=""
    warn "$reason"
    # /dev/tty can exist and pass -r/-w while the piped `curl | bash`
    # process has no controlling terminal. Probe by opening it once and keep
    # that descriptor for both prompt and response so no shell-level
    # "Device not configured" errors leak into the install.
    if ! { exec 9<>/dev/tty; } 2>/dev/null; then
        step "No terminal to ask, so Blackbox uses the DKG-managed Oxigraph store (no Docker needed)."
        step "To move to Blazegraph later: make Docker work, then re-run the installer with --store blazegraph"
        return 0
    fi
    step "Blackbox can continue with the DKG-managed Oxigraph store, which needs no Docker."
    printf "Continue with Oxigraph? [Y/n] (yes in %ss) " "$BLACKBOX_STORE_PROMPT_SECONDS" >&9
    IFS= read -r -t "$BLACKBOX_STORE_PROMPT_SECONDS" answer <&9 || answer=""
    printf '\n' >&9
    exec 9>&-
    case "$answer" in
        n|N|no|NO|No)
            step "Stopping without installing. Make Docker work, then re-run the installer."
            return 1
            ;;
        *) return 0 ;;
    esac
}

blackbox_store_description() {
    case "$BLACKBOX_DKG_SELECTED_STORE_BACKEND" in
        oxigraph-server) echo "Oxigraph (DKG-managed local server)" ;;
        blazegraph) echo "Blazegraph at $BLACKBOX_DKG_STORE_URL" ;;
        *) echo "${BLACKBOX_DKG_STORE_URL:-not configured}" ;;
    esac
}

provision_blackbox_store() {
    local helper="$(blackbox_helper blackbox-blazegraph.mjs)"
    local existing_state namespace existing_backend existing_url existing_managed
    local provisioned parsed

    existing_state="$("$VENV_DIR/bin/python" - "$BLACKBOX_DKG_HOME" <<'PYEOF'
import json
import sys
from pathlib import Path

cfg = Path(sys.argv[1]).expanduser() / "config.json"
# Only a missing file is a new node; one that can not be read ends this (node_settings_are_readable said so before).
data = json.loads(cfg.read_bytes().decode("utf-8-sig")) if cfg.exists() else {}
store = data.get("store") if isinstance(data.get("store"), dict) else {}
options = store.get("options") if isinstance(store.get("options"), dict) else {}
print(data.get("name") or "agent-blackbox")
print(store.get("backend") or "")
print(options.get("url") or "")
print("true" if options.get("managedByDkg") is True else "false")
PYEOF
    )" || return 1
    namespace="$(printf '%s\n' "$existing_state" | sed -n '1p')"
    BLACKBOX_DKG_STORE_NAMESPACE="$namespace"
    existing_backend="$(printf '%s\n' "$existing_state" | sed -n '2p')"
    existing_url="$(printf '%s\n' "$existing_state" | sed -n '3p')"
    existing_managed="$(printf '%s\n' "$existing_state" | sed -n '4p')"

    if [ "$BLACKBOX_DKG_STORE_BACKEND" = "oxigraph" ]; then
        use_blackbox_oxigraph
        return 0
    fi
    if [ "$BLACKBOX_DKG_STORE_URL_EXPLICIT" = true ]; then
        BLACKBOX_DKG_SELECTED_STORE_BACKEND="blazegraph"
        BLACKBOX_DKG_STORE_MANAGED_BY_DKG=false
        step "Using operator-managed Blazegraph at $BLACKBOX_DKG_STORE_URL"
        check_blackbox_blazegraph
        return
    fi
    if [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] &&
        [ "$existing_backend" = "oxigraph-server" ]; then
        step "Preserving the existing DKG-managed Oxigraph store."
        use_blackbox_oxigraph
        return 0
    fi
    if [ "$existing_backend" = "blazegraph" ] &&
        [ "$existing_managed" != true ] && [ -n "$existing_url" ]; then
        BLACKBOX_DKG_SELECTED_STORE_BACKEND="blazegraph"
        BLACKBOX_DKG_STORE_URL="$existing_url"
        BLACKBOX_DKG_STORE_MANAGED_BY_DKG=false
        step "Reusing operator-managed Blazegraph at $BLACKBOX_DKG_STORE_URL"
        check_blackbox_blazegraph
        return
    fi
    if [ "$existing_backend" = "blazegraph" ] &&
        [ "$existing_managed" = true ] && [ -n "$existing_url" ]; then
        BLACKBOX_DKG_SELECTED_STORE_BACKEND="blazegraph"
        BLACKBOX_DKG_STORE_URL="$existing_url"
        BLACKBOX_DKG_STORE_MANAGED_BY_DKG=true
        if check_blackbox_blazegraph; then
            return 0
        fi
        if [ "$BLACKBOX_DKG_ALREADY_RUNNING" = true ]; then
            step "Pausing DKG so its overloaded store can pass recovery checks ..."
            if blackbox_dkg_control stop; then
                BLACKBOX_DKG_ALREADY_RUNNING=false
                if check_blackbox_blazegraph; then
                    return 0
                fi
                local managed_container="dkg-blazegraph-$namespace"
                local store_restarted=false
                step "Restarting the unresponsive managed Blazegraph container ..."
                if docker restart "$managed_container" >/dev/null 2>&1; then
                    store_restarted=true
                else
                    # A wedged JVM can make Docker's graceful restart return
                    # non-zero after it has nevertheless stopped the container.
                    # Starting that same container preserves its named volume
                    # and is safer than falling through to reprovisioning.
                    if [ "$(docker inspect -f '{{.State.Running}}' "$managed_container" 2>/dev/null)" = false ] &&
                        docker start "$managed_container" >/dev/null 2>&1; then
                        store_restarted=true
                    else
                        warn "Could not restart managed container $managed_container."
                    fi
                fi
                if [ "$store_restarted" = true ] && check_blackbox_blazegraph; then
                    return 0
                fi
            else
                warn "Could not pause the Blackbox DKG daemon before store recovery."
            fi
        fi
        warn "The managed Blazegraph endpoint is down; attempting Docker recovery."
    fi
    # `hermes blackbox setup` (a Hermes plugin-catalog install) needs no Docker: without it the store
    # is the DKG-managed Oxigraph, chosen here rather than asked about. The one-line installer keeps
    # asking first (founder decision 2026-10-14).
    if [ "$BLACKBOX_SETUP_ONLY" = true ] && [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] && ! blackbox_docker_available; then
        step "Docker is not available here, so setup uses the DKG-managed Oxigraph store (no Docker needed)."
        step "To move to Blazegraph later: install Docker, then run: hermes blackbox setup --store blazegraph"
        use_blackbox_oxigraph
        return 0
    fi
    if ! require_docker_for_blazegraph; then
        if [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] &&
            confirm_oxigraph_fallback "Blazegraph cannot be installed because Docker is unavailable."; then
            use_blackbox_oxigraph
            return 0
        fi
        [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] && docker_setup_hint   # declined Oxigraph: how to get Docker
        return 2
    fi
    if [ ! -f "$helper" ]; then
        warn "Blazegraph provisioner helper is missing: $helper"
        if [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] &&
            confirm_oxigraph_fallback "Blazegraph provisioning cannot continue without its helper."; then
            use_blackbox_oxigraph
            return 0
        fi
        return 1
    fi

    if [ "$BLACKBOX_DKG_STORE_PORT" = listed ] && [ "$existing_backend" = blazegraph ] &&
        [ "$(store_port_state)" = ordinary ]; then
        BLACKBOX_DKG_STORE_PORT=9999
    fi
    step "Provisioning Blazegraph through the DKG Docker provisioner ..."
    if ! provisioned="$(node "$helper" "$BLACKBOX_DKG_CLI_DIR" "$namespace" "$BLACKBOX_DKG_STORE_PORT")"; then
        if [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] &&
            confirm_oxigraph_fallback "Blazegraph provisioning failed even though Docker is available."; then
            use_blackbox_oxigraph
            return 0
        fi
        warn "Could not provision Blazegraph."
        return 1
    fi
    parsed="$("$VENV_DIR/bin/python" - "$provisioned" <<'PYEOF'
import json
import sys

result = json.loads(sys.argv[1])
print(f'{result["url"]}|{int(result["port"])}')
PYEOF
    )"
    IFS='|' read -r BLACKBOX_DKG_STORE_URL BLACKBOX_DKG_STORE_PORT <<< "$parsed"
    BLACKBOX_DKG_SELECTED_STORE_BACKEND="blazegraph"
    BLACKBOX_DKG_STORE_MANAGED_BY_DKG=true
    if check_blackbox_blazegraph; then
        return 0
    fi
    if [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] &&
        confirm_oxigraph_fallback "Blazegraph did not pass its SPARQL health check."; then
        use_blackbox_oxigraph
        return 0
    fi
    return 1
}

check_blackbox_blazegraph() {
    local helper="$(blackbox_helper blackbox-blazegraph.mjs)"
    local result
    step "Checking the Blazegraph SPARQL endpoint ..."
    if ! result="$(node "$helper" check "$BLACKBOX_DKG_CLI_DIR" "$BLACKBOX_DKG_STORE_URL")"; then
        err "Blazegraph is unavailable or returned an error at $BLACKBOX_DKG_STORE_URL."
        return 1
    fi
    ok "Blazegraph SPARQL endpoint is healthy at $BLACKBOX_DKG_STORE_URL"
}

reset_fresh_managed_blazegraph() {
    [ "$BLACKBOX_DKG_FRESH_STATE" = true ] || return 0
    [ "$BLACKBOX_DKG_SELECTED_STORE_BACKEND" = blazegraph ] || return 0
    [ "$BLACKBOX_DKG_STORE_MANAGED_BY_DKG" = true ] || return 0
    [ "$BLACKBOX_DKG_STORE_URL_EXPLICIT" = false ] || return 0
    if [ "$BLACKBOX_DKG_FOREIGN_ENDPOINT" = true ]; then
        err "Refusing to reset the Blackbox namespace while an unrelated DKG endpoint is running."
        step "Stop that DKG node or set BLACKBOX_DKG_STORE_URL to an operator-managed store."
        return 1
    fi
    local helper="$(blackbox_helper blackbox-blazegraph.mjs)"
    step "Clearing the installer-managed Blazegraph namespace for the fresh DKG identity ..."
    if ! node "$helper" reset "$BLACKBOX_DKG_CLI_DIR" \
        "$BLACKBOX_DKG_STORE_URL" "$BLACKBOX_DKG_STORE_NAMESPACE" >/dev/null; then
        err "Could not clear the stale installer-managed Blackbox namespace."
        return 1
    fi
    ok "Fresh Blackbox store is empty and ready for the new DKG identity"
}

# BB-020: a node set up from nothing has not said yet what it still has to fetch, and until it does
# a package the graph has no row for yet would read clean. Mark its graph's first load "loading"
# through the plugin's own record (ruleset.live.first_load: never over "loaded" proven on this same
# node — a reinstall that wiped the node starts a first load again — and expires unwatched).
# A failure is said and the install goes on: the dashboard's sync meter writes the same record.
mark_fresh_first_load() {
    [ "$BLACKBOX_DKG_FRESH_STATE" = true ] || return 0
    if BLACKBOX_HOME="$BLACKBOX_HOME" "$VENV_DIR/bin/python" - "${BLACKBOX_PLUGIN_DIR:-$REPO_DIR}" "$BLACKBOX_CONTEXT_GRAPH_ID" "$BLACKBOX_DKG_HOME" <<'PYEOF'
import importlib, importlib.util, os, sys
checkout, graph, dkg_home = sys.argv[1], sys.argv[2], sys.argv[3]
if os.path.isfile(os.path.join(checkout, "plugin.yaml")):
    # The plugin folder itself (setup-only mode): loaded under a private name, as Hermes' own
    # ``plugins`` package would shadow ours.
    spec = importlib.util.spec_from_file_location(
        "_installed_blackbox", os.path.join(checkout, "__init__.py"), submodule_search_locations=[checkout])
    package = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = package
    spec.loader.exec_module(package)
    first_load = importlib.import_module("_installed_blackbox.ruleset.live.first_load")
    store = importlib.import_module("_installed_blackbox.kernel.store")
else:
    sys.path.insert(0, checkout)
    from plugins.blackbox.kernel import store
    from plugins.blackbox.ruleset.live import first_load
sys.exit(0 if first_load.mark_fresh(graph, node=store.node_identity(dkg_home)) == first_load.LOADING else 1)
PYEOF
    then
        ok "The threat graph's first download is marked as loading: unlisted packages wait until it completes"
    else
        warn "Could not mark the threat graph's first download as loading; the dashboard marks it once it reads the node."
    fi
}

ensure_blackbox_dkg_config() {
    local config_state
    local oxigraph_port=""
    if [ "$BLACKBOX_DKG_SELECTED_STORE_BACKEND" = "oxigraph-server" ] &&
        ! oxigraph_port="$(choose_blackbox_oxigraph_port)"; then
        err "No free port for the Oxigraph store in $BLACKBOX_OXIGRAPH_FIRST_PORT-$BLACKBOX_OXIGRAPH_LAST_PORT."
        return 1
    fi
    config_state="$("$VENV_DIR/bin/python" - "$BLACKBOX_DKG_HOME" "$BLACKBOX_DKG_PORT" "$BLACKBOX_DKG_SELECTED_STORE_BACKEND" "$BLACKBOX_DKG_STORE_URL" "$BLACKBOX_DKG_STORE_MANAGED_BY_DKG" "$BLACKBOX_CONTEXT_GRAPH_ID" "$BLACKBOX_DEFAULT_CONTEXT_GRAPH_ID" "$oxigraph_port" "${BLACKBOX_DKG_SYNC_GLOBAL_MAX_INFLIGHT:-}" "${BLACKBOX_DKG_SYNC_GLOBAL_QUEUE_LIMIT:-}" <<'PYEOF'
import json
import os
import secrets
import shutil
import sys
from pathlib import Path

home = Path(sys.argv[1]).expanduser()
api_port = int(sys.argv[2])
store_backend = sys.argv[3]
store_url = sys.argv[4]
store_managed = sys.argv[5].lower() == "true"
context_graph_id = sys.argv[6]
# Absent (an older caller): no graph is treated as the default, so the
# steady profile stays exactly as before.
default_context_graph_id = sys.argv[7] if len(sys.argv) > 7 else ""
# The free port the installer chose for a DKG-managed Oxigraph store; used only when the
# config names none (empty = keep the config as it is).
oxigraph_port = int(sys.argv[8]) if len(sys.argv) > 8 and sys.argv[8] else 0
# Sync slots for this machine (sync/process_limits.sync_slots): 10/20 from 8 GB, 4/8 below.
sync_inflight = int(sys.argv[9]) if len(sys.argv) > 9 and sys.argv[9] else 10
sync_queue = int(sys.argv[10]) if len(sys.argv) > 10 and sys.argv[10] else 20
home.mkdir(parents=True, exist_ok=True)
cfg_path = home / "config.json"
# Only a missing file is a new node. One that can not be read whole ends the install with nothing written: never
# defaults over what the person set (BB-INSTALL-007).
held = cfg_path.read_bytes() if cfg_path.exists() else None
original, data = None, {}
if held is not None:
    try:
        original = held.decode("utf-8-sig")
        data = json.loads(original)
        if not isinstance(data, dict):
            raise ValueError("it holds no settings")
    except ValueError as why:
        raise SystemExit(f"{cfg_path} can not be read ({why}); it was not changed")


def swap_in(text):
    """The settings made whole beside and renamed into place, only while the file still holds what was read."""
    target = Path(os.path.realpath(cfg_path))
    staged = target.with_name(f".{target.name}.blackbox-{os.getpid()}")
    try:
        with open(staged, "w", encoding="utf-8") as file:
            file.write(text)
            file.flush()
            os.fsync(file.fileno())
        if held is not None:
            shutil.copymode(target, staged)
        if (target.read_bytes() if target.exists() else None) != held:
            raise SystemExit(f"{cfg_path} was changed by another program meanwhile; it was not changed. Run this again.")
        os.replace(staged, target)
    finally:
        staged.unlink(missing_ok=True)



data.setdefault("name", "agent-blackbox")
data["apiPort"] = api_port
data.setdefault("listenPort", 0)
data["nodeRole"] = "edge"
data.setdefault("DKG_Core_chain_cache", True)
data["networkConfig"] = "mainnet-base"
# Relay reachability: an edge node behind NAT must hold circuit-relay
# reservations so other members can dial it (and so it can dial them). DKG
# only builds its relay set from `relayPeers`; with that empty, the network-
# isolation gate denies EVERY relayed connection and the node holds 0
# reservations. Include the mainnet-base core relays so every install is reachable.
MAINNET_BASE_RELAYS = [
    "/ip4/178.104.98.10/tcp/9090/p2p/12D3KooWFWm8sg6dkitmdBd5Uxaqp3CDRL27mFcM7vEHK92Xapyy",
    "/ip4/168.119.127.54/tcp/9090/p2p/12D3KooWMasqzRrim48ZJM64UyTfHufDTmSG3n3jqwsS5phz8m91",
    "/ip4/178.156.237.133/tcp/9090/p2p/12D3KooWDgTunUpkGaE7dYCaDP1CCBT6Dm2HPMXSZhJn2KXYLH15",
    "/ip4/178.105.211.42/tcp/9090/p2p/12D3KooWCodgXHMwybaEe93rbKgWMfGXQvUb6cpT3VCrjCbbnyEu",
]
existing_relays = data.get("relayPeers") if isinstance(data.get("relayPeers"), list) else []
merged_relays = list(dict.fromkeys([*existing_relays, *MAINNET_BASE_RELAYS]))
data["relayPeers"] = merged_relays
data["relayReservationCount"] = int(data.get("relayReservationCount") or 4)
# Keep native durable reconciliation resumable from the first node start. The
# foreground pinned catch-up runs before a fresh install subscribes, while an
# upgrade must not interrupt an existing checkpointed transfer.
data["syncOnConnectEnabled"] = True
data["durableSyncEnabled"] = True
# Umanitek's default graph uses the DKG 10.0.21 native profile (KI-282, the same
# profile `blackbox sync` persists in sync/managed_node.py): the node's VM
# reconciler recovers the graph and the older sync reconciler stays off so it
# does not compete with that recovery. Any other graph keeps the steady one.
native_profile = context_graph_id == default_context_graph_id
data["syncReconcilerEnabled"] = not native_profile
if native_profile:
    data["vmReconcilerEnabled"] = True
    data["vmRecoveryPrefetchEnabled"] = True
data.pop("syncAgentsMeta", None)
data["syncGlobalMaxInflight"] = sync_inflight   # verified and community data side by side, sized for the machine
data["syncGlobalQueueLimit"] = sync_queue
data.pop("restrictAutoSubscribeContextGraphs", None)
# One graph (2026-10-16): community reports live in the shared memory of the
# verified graph; ones written while this node was offline come back on connect.
data["syncSharedMemoryOnConnect"] = True
priorities = data.get("syncContextGraphPriorities")
if not isinstance(priorities, dict):
    priorities = {}
priorities.update({context_graph_id: 100, "agents": -100, "ontology": -100})
data["syncContextGraphPriorities"] = priorities
# Auto-update off: it would replace the DKG release this installer checked by its sha512 with
# whatever the registry serves next. The node reads every entry but `enabled: false` as on, and
# nothing says who wrote one. So one found on is turned off ONCE, and said; the mark records that
# Blackbox did it. Found on again beside the mark, somebody turned it on since: their choice, kept.
# WHY "monorepo": with `enabled: false` alone DKG 10.1.2 still asks the npm registry for a newer version
# every 30 minutes; this source starts no check. Never "git": turned on later, it follows the DKG GitHub branch.
NO_VERSION_CHECK_SOURCE = "monorepo"
auto_update_mark = home / ".blackbox-auto-update-off"
auto_update = data.get("autoUpdate")
auto_update_settings = auto_update if isinstance(auto_update, dict) else {}
auto_update_on = auto_update is not None and auto_update_settings.get("enabled") is not False
if auto_update_on and auto_update_mark.exists():
    if auto_update_settings.get("source") == NO_VERSION_CHECK_SOURCE:
        del auto_update_settings["source"]   # ours: left in, updates would silently stay off
    print(f"The DKG node's auto-update stays on, as it was set in {cfg_path}.", file=sys.stderr)
else:
    data["autoUpdate"] = {**auto_update_settings, "enabled": False, "source": NO_VERSION_CHECK_SOURCE}
    if auto_update_on:
        print("The DKG node's auto-update is now off: Blackbox installs one DKG release and checks it. "
              f"To keep auto-update on, set autoUpdate.enabled to true and remove autoUpdate.source in {cfg_path}; "
              "the installer will not turn it off again.", file=sys.stderr)
data["chain"] = {
    "type": "evm",
    "rpcUrl": "https://mainnet.base.org",
    "rpcUrls": ["https://base-rpc.publicnode.com", "https://base.drpc.org"],
    "hubAddress": "0x99Aa571fD5e681c2D27ee08A7b7989DB02541d13",
    "chainId": "base:8453",
}
auth = data.get("auth") if isinstance(data.get("auth"), dict) else {}
data["auth"] = {**auth, "enabled": True}
# WHY: the Oxigraph store clears its write-ahead log only when it is reopened, and DKG 10.1.2 reopens it for the
# size of that log only when a size is named: left alone the log grew by up to 2.3 GB an hour (measured) and can
# fill the disk. Not smaller: during each reopen, a minute or two, the store answers no lookup.
STORE_LOG_LIMIT_BYTES = 2 * 1024**3
store = data.get("store") if isinstance(data.get("store"), dict) else {}
previous_backend = store.get("backend")
switched = bool(previous_backend and previous_backend != store_backend)
if switched and original is not None:
    backup_path = home / f"config.json.pre-{store_backend}"
    if not backup_path.exists():
        shutil.copy2(cfg_path, backup_path)
    (home / ".blackbox-store-reset-pending").write_text(store_backend + "\n", encoding="utf-8")
if store_backend == "blazegraph":
    data["store"] = {
        "backend": "blazegraph",
        "options": {"url": store_url, "managedByDkg": store_managed, "timeout": 900000},
    }
elif store_backend == "oxigraph-server":
    previous_options = store.get("options") if previous_backend == store_backend else None
    options = dict(previous_options) if isinstance(previous_options, dict) else {}
    if oxigraph_port and "port" not in options:
        options["port"] = oxigraph_port
    options.setdefault("walRestartThresholdBytes", STORE_LOG_LIMIT_BYTES)   # any value already there was set by the person
    data["store"] = {"backend": "oxigraph-server", "options": options}
else:
    raise SystemExit(f"unsupported store backend: {store_backend}")
rendered = json.dumps(data, indent=2) + "\n"
changed = rendered != original
if changed:
    swap_in(rendered)
if not auto_update_mark.exists():
    auto_update_mark.write_text("Blackbox turned this node's auto-update off.\n", encoding="utf-8")

token_path = home / "auth.token"
if not token_path.exists():
    token_path.write_text(
        "# DKG node API token - treat this like a password\n"
        + secrets.token_urlsafe(32)
        + "\n",
        encoding="utf-8",
    )
    os.chmod(token_path, 0o600)
    changed = True
print("switched" if switched else ("changed" if changed else "unchanged"))
PYEOF
    )" || { err "The settings of Blackbox's DKG node were not written (the reason is above)."; exit 1; }
    if [ "$config_state" = "switched" ]; then
        BLACKBOX_DKG_ACCEPT_STORE_RESET=true
        BLACKBOX_DKG_RESTART_REQUIRED=true
        warn "Switching DKG storage to $BLACKBOX_DKG_SELECTED_STORE_BACKEND; the previous store will not be deleted."
        step "Backup config: $BLACKBOX_DKG_HOME/config.json.pre-$BLACKBOX_DKG_SELECTED_STORE_BACKEND"
    elif [ "$config_state" = "changed" ]; then
        BLACKBOX_DKG_RESTART_REQUIRED=true
    fi
}

banner() {
    echo ""
    echo -e "${MINT}${BOLD}"
    echo "  Agent Blackbox installer"
    echo -e "${NC}"
}

usage() {
    cat <<EOF
Agent Blackbox installer

Usage: blackbox-install.sh [OPTIONS]

Options:
  --skip-dkg     Skip local DKG node setup; exits incomplete
  --store MODE   Store backend: auto, blazegraph, or oxigraph (default: auto; fallback asks first)
  --remove-system-protection [--undo-hardening]
                          Only remove the helper: DNS and the firewall go back exactly as they
                          were; posture hardening stays unless --undo-hardening
  -h, --help     Show this help

Environment overrides:
  BLACKBOX_REPO_URL, BLACKBOX_REPO_BRANCH, HERMES_HOME,
  BLACKBOX_NODE_MAJOR, BLACKBOX_INSTALL_DIR, BLACKBOX_CONTEXT_GRAPH_ID,
  BLACKBOX_DKG_PORT, BLACKBOX_DKG_STORE_PORT, BLACKBOX_DKG_STORE_URL,
  BLACKBOX_DKG_HOME, BLACKBOX_DKG_CLI_DIR,
  BLACKBOX_DKG_BIN, BLACKBOX_DKG_PACKAGE, BLACKBOX_DKG_INTEGRITY,
  BLACKBOX_DKG_DAEMON_URL, BLACKBOX_DKG_CATCHUP_TIMEOUT,
  BLACKBOX_DKG_STORE_QUEUE_LIMIT, BLACKBOX_DKG_LIST_CONTEXT_GRAPHS_PROJECTION,
  BLACKBOX_CONTEXT_GRAPH_ID, BLACKBOX_GRAPH_PEER_ID,
  BLACKBOX_LLM_PROVIDER,
  BLACKBOX_LLM_MODEL, BLACKBOX_LLM_KEY_SOURCE=hermes|new, BLACKBOX_LLM_API_KEY,
  BLACKBOX_HERMES_SETUP=reuse|always|never, BLACKBOX_AUTO_DASHBOARD=0|1,
  BLACKBOX_SYNC_MODE=background|wait,
  BLACKBOX_HELPER_PATH + BLACKBOX_HELPER_SHA256 (a system protection helper you built, and its
  checksum), BLACKBOX_HELPER_RELEASE_URL,
  BLACKBOX_BLAZEGRAPH_HEAP=4g (the Blazegraph store's Java heap cap, e.g. 2g or 3072m;
  at least 1g; used when the store's container is made)

The install includes a small root helper (DNS Shield, the Threat Firewall), so it asks for your
administrator password once. Installs Blackbox in audit mode. Hermes model/API setup reuses existing keys by
default and never opens the setup wizard unless BLACKBOX_HERMES_SETUP=always.
Threat-graph sync does not require a Nous subscription or model key. The LLM
reviewer can reuse existing config, use BLACKBOX_LLM_* env values, or prompt on
a real terminal. Blackbox uses its own DKG home and port by default:
  DKG home: $BLACKBOX_DKG_HOME
  DKG CLI:  $BLACKBOX_DKG_BIN
  DKG URL:  $BLACKBOX_DKG_DAEMON_URL
  Store:    auto (Blazegraph preferred; Oxigraph requires confirmation)
EOF
}

# ── Arg parsing ─────────────────────────────────────────────────────────────
SKIP_DKG=false
BLACKBOX_REMOVE_SYSTEM_PROTECTION=false
BLACKBOX_UNDO_HARDENING=false
while [ $# -gt 0 ]; do
    case "$1" in
        --skip-dkg) SKIP_DKG=true; shift ;;
        --system-protection) BLACKBOX_SYSTEM_PROTECTION=yes; shift ;;     # also where it is not required
        --no-system-protection) BLACKBOX_SYSTEM_PROTECTION=no; shift ;;   # tests only: an install without it is not a whole one
        --remove-system-protection) BLACKBOX_REMOVE_SYSTEM_PROTECTION=true; shift ;;
        --undo-hardening) BLACKBOX_UNDO_HARDENING=true; shift ;;
        --store)
            [ $# -ge 2 ] || { err "--store requires auto, blazegraph, or oxigraph"; exit 1; }
            BLACKBOX_DKG_STORE_BACKEND="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
            case "$BLACKBOX_DKG_STORE_BACKEND" in
                auto|blazegraph|oxigraph) ;;
                *) err "Unsupported store backend: $2 (use auto, blazegraph, or oxigraph)"; exit 1 ;;
            esac
            shift 2
            ;;
        -h|--help)  usage; exit 0 ;;
        *) err "Unknown option: $1"; echo; usage; exit 1 ;;
    esac
done
if [ "$BLACKBOX_DKG_STORE_BACKEND" = "oxigraph" ] &&
    [ "$BLACKBOX_DKG_STORE_URL_EXPLICIT" = true ]; then
    err "BLACKBOX_DKG_STORE_URL cannot be combined with --store oxigraph."
    exit 1
fi

# ── Locate (or fetch) the repo ──────────────────────────────────────────────
# When run from a clone, use it in-place. When piped from curl, clone REPO_URL.
blackbox_repo_is_valid() {
    local repo="$1"
    [ -d "$repo/.git" ] &&
        git -C "$repo" rev-parse --verify HEAD >/dev/null 2>&1 &&
        [ -f "$repo/pyproject.toml" ] &&
        [ -d "$repo/plugins/blackbox" ]
}

move_broken_blackbox_repo_aside() {
    local repo="$1"
    local backup="${repo}.broken-$(date +%Y%m%d-%H%M%S)-$$"
    warn "Existing install at $repo is incomplete or not an Agent Blackbox checkout."
    mv -- "$repo" "$backup"
    step "Preserved it at $backup"
}

# The commits made in the checkout $1, one per line: on a local branch or HEAD, and not fetched. Fetched is: on a
# remote branch now, below any tip a remote branch ever had (its reflog: a deeper fetch made those commits whole
# history, no longer shallow boundaries) or below $2 (the tip before this run's fetch), or a shallow boundary
# itself (listed in .git/shallow).
commits_made_here() {
    local shallow="$1/.git/shallow" fetched
    fetched="$(blackbox_git -C "$1" for-each-ref --format='%(refname)' refs/remotes 2>/dev/null |
        while IFS= read -r ref; do blackbox_git -C "$1" reflog show --format=%H "$ref" -- 2>/dev/null || true; done)"
    # shellcheck disable=SC2086 # one commit name per word
    blackbox_git -C "$1" rev-list HEAD --branches --not --remotes ${2:-} $fetched 2>/dev/null |
        if [ -f "$shallow" ]; then grep -vxF -f "$shallow" || true; else cat; fi
}

# Whether the checkout's HEAD is already part of origin/$REPO_BRANCH's history — then moving
# to the new tip loses nothing. A depth-1 clone holds none of that history, so a bounded
# stretch more is fetched to check (never the whole repository); an answer it cannot give is
# "no", which keeps the strict fast-forward and its refusal (KI-417).
BLACKBOX_HISTORY_CHECK_DEPTH=200
blackbox_head_in_branch() {
    local remote="refs/remotes/origin/$REPO_BRANCH"
    blackbox_git -C "$REPO_DIR" merge-base --is-ancestor HEAD "$remote" 2>/dev/null && return 0
    [ "$(blackbox_git -C "$REPO_DIR" rev-parse --is-shallow-repository 2>/dev/null)" = true ] || return 1
    blackbox_git -C "$REPO_DIR" fetch -q --deepen="$BLACKBOX_HISTORY_CHECK_DEPTH" origin "$REPO_BRANCH" 2>/dev/null || return 1
    blackbox_git -C "$REPO_DIR" merge-base --is-ancestor HEAD "$remote" 2>/dev/null
}

# ── Only what this machine needs: a partial clone with a sparse checkout ────
# The clone downloads Hermes and the plugin without the test suites, the docs site, the sources
# of Hermes's own desktop app (apps/) or another operating system's files (929 MB / 138k files on
# a clean Mac in security round 5, most of it never read). The set is printed by the plugin's own
# setup/checkout_layout.py from kernel/os_layout — the ONE definition a plugin copy uses too
# (LES-137) — read straight from the commit with `git show`, so nothing has to be checked out
# first. The patterns live in .git/info/sparse-checkout (git's classic non-cone form), so every
# later fetch + reset, the installer's and `hermes update`'s, keeps the same set. A developer's
# own checkout (the script run from a clone) is never narrowed.
BLACKBOX_CHECKOUT_LAYOUT_FILE="plugins/blackbox/setup/checkout_layout.py"
BLACKBOX_OS_LAYOUT_FILE="plugins/blackbox/kernel/os_layout/__init__.py"

# A Python that can run those two standard-library files (3.8+): Hermes's environment once it
# exists, else this machine's. Prints its path.
checkout_layout_python() {
    local candidate
    for candidate in "${VENV_DIR:+$VENV_DIR/bin/python}" "${PY:-}" python3; do
        [ -n "$candidate" ] || continue
        if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

# `checkout_layout_patterns REPO REV` prints this machine's sparse-checkout lines, computed by
# the layout files of commit REV (a revision before this change has none: returns 1).
checkout_layout_patterns() {
    local repo="$1" rev="$2" python folder status=0
    python="$(checkout_layout_python)" || return 1
    folder="$repo/.git/blackbox-checkout-layout"
    mkdir -p "$folder"
    if blackbox_git -C "$repo" show "$rev:$BLACKBOX_CHECKOUT_LAYOUT_FILE" >"$folder/checkout_layout.py" 2>/dev/null &&
        blackbox_git -C "$repo" show "$rev:$BLACKBOX_OS_LAYOUT_FILE" >"$folder/os_layout.py" 2>/dev/null; then
        # --repo/--rev: the commit's npm workspaces decide which left-out folders the TUI and the
        # dashboard build from (KI-653). A commit whose layout predates them takes the short form.
        "$python" -I "$folder/checkout_layout.py" "$folder/os_layout.py" ${BLACKBOX_CHECKOUT_OS:+"$BLACKBOX_CHECKOUT_OS"} \
            --repo "$repo" --rev "$rev" 2>/dev/null ||
            "$python" -I "$folder/checkout_layout.py" "$folder/os_layout.py" ${BLACKBOX_CHECKOUT_OS:+"$BLACKBOX_CHECKOUT_OS"} ||
            status=1
    else
        status=1
    fi
    rm -rf "$folder"
    return "$status"
}

# `set_checkout_setting REPO KEY VALUE` writes one of the checkout's settings where git reads it last.
# WHY: once `git sparse-checkout disable` ran (a rolled-back upgrade), .git/config.worktree says
# core.sparseCheckout = false and wins over .git/config, so a value written there changed nothing and the
# whole tree stayed. `--worktree` writes .git/config while no config.worktree is in use; a git that
# refuses it (before 2.20, or with more worktrees) reads .git/config.
set_checkout_setting() {
    blackbox_git -C "$1" config --worktree "$2" "$3" 2>/dev/null || blackbox_git -C "$1" config "$2" "$3"
}

# `apply_checkout_layout REPO REV` narrows REPO's working tree to the set REV's layout names.
# Files with local changes stay (git says which); returns 1, changing nothing, when the set
# cannot be worked out (no Python yet, or REV predates the layout).
apply_checkout_layout() {
    local repo="$1" rev="$2" patterns
    patterns="$(checkout_layout_patterns "$repo" "$rev")" && [ -n "$patterns" ] || return 1
    mkdir -p "$repo/.git/info"
    printf '%s\n' "$patterns" >"$repo/.git/info/sparse-checkout"
    set_checkout_setting "$repo" core.sparseCheckout true
    set_checkout_setting "$repo" core.sparseCheckoutCone false
    # An index exists once anything is checked out: re-apply the set to it (`reapply` is git
    # 2.27+; read-tree does the same on older ones). A fresh --no-checkout clone has none yet:
    # its first checkout applies the set.
    if [ -f "$repo/.git/index" ]; then
        blackbox_git -C "$repo" sparse-checkout reapply 2>/dev/null || blackbox_git -C "$repo" read-tree -mu HEAD
    fi
}

# `clone_this_machines_checkout URL BRANCH DIR` — a blobless, depth-1 clone holding only this
# machine's set. Without a Python yet to work the set out, the whole tree is checked out and
# narrowed after Hermes's setup (narrow_checkout_after_setup).
clone_this_machines_checkout() {
    local url="$1" branch="$2" dir="$3"
    blackbox_git clone --depth 1 --filter=blob:none --no-checkout --branch "$branch" "$url" "$dir"
    if apply_checkout_layout "$dir" HEAD; then
        BLACKBOX_CHECKOUT_NARROWED=true
    else
        step "No Python 3.8+ on this machine yet: downloading the whole checkout; it is narrowed to this machine's files after Hermes's setup."
    fi
    blackbox_git -C "$dir" checkout -q "$branch"
}

# After Hermes's setup (its Python exists now): narrow a checkout this installer cloned whole —
# a first install without a Python, or one made by an installer before the sparse checkout.
narrow_checkout_after_setup() {
    [ "${BLACKBOX_CHECKOUT_MANAGED:-false}" = true ] && [ "${BLACKBOX_CHECKOUT_NARROWED:-false}" != true ] || return 0
    if apply_checkout_layout "$REPO_DIR" HEAD; then
        BLACKBOX_CHECKOUT_NARROWED=true
        ok "Checkout narrowed to what this machine runs ($(checkout_file_count "$REPO_DIR") files)"
    fi
}

checkout_file_count() {
    blackbox_git -C "$1" ls-files -t 2>/dev/null | grep -vc '^S ' || true
}

# git for the installer's own checkout, with nothing the checkout's settings can make it RUN.
# WHY (review of the update-origin fix): .git/config and .git/hooks are the person's to write, an
# agent's too, and the update ran git status / checkout / fetch in them as the person — a planted
# core.fsmonitor command or .git/hooks/post-checkout ran before the tree was installed. Every git the
# update runs goes through here: hooks off, fsmonitor off, the ssh, upload-pack, credential and
# ask-pass programs pinned, the "ext::" transport refused. Settings that can not be switched off from
# the command line (a filter driver, an include) are refused before any git runs
# (blackbox_repo_config_is_plain): a known-safe list in front, never alone (LES-238).
blackbox_git() {
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.sshCommand=ssh \
        -c remote.origin.uploadpack=git-upload-pack -c remote.origin.receivepack=git-receive-pack \
        -c credential.helper= -c core.askPass= -c protocol.ext.allow=never "$@"
}

# The keys the installer's checkout may hold in its own settings files (.git/config and, when
# present, .git/config.worktree): what `git clone`, the installer's sparse checkout and its fetch
# rules write, and the person's name. Anything else — a filter driver, an include, an alias, a
# hook or fsmonitor setting — stops the update before git runs there.
BLACKBOX_REPO_CONFIG_SAFE='^(core\.(repositoryformatversion|filemode|bare|logallrefupdates|ignorecase|precomposeunicode|symlinks|sparsecheckout|sparsecheckoutcone)|remote\.origin\.(url|fetch|promisor|partialclonefilter|tagopt)|branch\.[A-Za-z0-9._/-]+\.(remote|merge)|extensions\.(partialclone|objectformat|worktreeconfig)|user\.(name|email)|gc\.auto)$'
# The one address, in the four spellings Hermes knows as official (hermes_cli/update_cmd_git.py
# OFFICIAL_REPO_URLS), and the one fetch rule its "upstream" remote may have.
BLACKBOX_UPSTREAM_URL='^(https://github\.com/|git@github\.com:)NousResearch/hermes-agent(\.git)?$'
BLACKBOX_UPSTREAM_FETCH='^\+refs/heads/\*:refs/remotes/upstream/\*$'

# Whether KEY, not on the safe list, may still stay in the settings file FILE: a key git or `hermes
# update` writes there, with nothing but the values they write. A yes/no value starts nothing:
# index.sparse (`git sparse-checkout disable` leaves it in config.worktree), the three of a partial
# clone (hermes_cli/gitlock.py), core.autocrlf. The "upstream" remote is the one `hermes update` offers
# to add; the installer fetches from origin alone. By name, never a whole section: gc.*, maintenance.*
# and remote.* hold keys that start a program.
blackbox_repo_setting_is_known() {
    local file="$1" key="$2" allowed
    case "$key" in
        index.sparse | core.autocrlf | fetch.writecommitgraph | gc.writecommitgraph | maintenance.commit-graph.enabled)
            git config --file "$file" --no-includes --bool --get-all "$key" >/dev/null 2>&1   # fails on any other value
            return ;;
        remote.upstream.url) allowed="$BLACKBOX_UPSTREAM_URL" ;;
        remote.upstream.fetch) allowed="$BLACKBOX_UPSTREAM_FETCH" ;;
        *) return 1 ;;
    esac
    git config --file "$file" --no-includes --get-all "$key" >/dev/null 2>&1 || return 1
    [ "$(git config --file "$file" --no-includes --get-all "$key" | grep -cvE -- "$allowed")" = 0 ]   # every value
}

# Prints the keys of the checkout *dir*'s own settings files that are not on the safe list, one line
# each with the file it is in; returns 1 when there are any (or a file can not be read), 0 when every
# key is known safe.
blackbox_repo_config_is_plain() {
    local dir="$1" file keys key unsafe=""
    # A commondir file sends git to ANOTHER folder's settings, which this check would never read
    # (review): the installer's checkout never has one.
    if [ -e "$dir/.git/commondir" ] || [ -L "$dir/.git/commondir" ]; then
        printf '%s\n' "$dir/.git/commondir"
        return 1
    fi
    for file in "$dir/.git/config" "$dir/.git/config.worktree"; do
        [ -e "$file" ] || continue
        if [ -L "$file" ] || ! keys="$(git config --file "$file" --no-includes --name-only --list 2>/dev/null)"; then
            printf '%s\n' "$file"
            return 1
        fi
        while IFS= read -r key; do
            [ -n "$key" ] || continue
            blackbox_repo_setting_is_known "$file" "$key" && continue
            unsafe="$unsafe$key (in $file)"$'\n'
        done < <(printf '%s\n' "$keys" | grep -Ev "$BLACKBOX_REPO_CONFIG_SAFE" | sort -u)
    done
    [ -z "$unsafe" ] && return 0
    printf '%s' "$unsafe"
    return 1
}

# A repository URL in the one form two spellings of the same repository share: no trailing "/" or
# ".git" (https://github.com/o/r.git and https://github.com/o/r/ are the same repository).
blackbox_same_repo_url() {
    local url="${1%/}"
    printf '%s\n' "${url%.git}"
}

resolve_repo() {
    local script_src="${BASH_SOURCE[0]:-}"
    if [ -n "$script_src" ] && [ -f "$script_src" ]; then
        local d
        d="$(cd "$(dirname "$script_src")/.." && pwd)"
        if [ -f "$d/pyproject.toml" ] && [ -d "$d/plugins/blackbox" ]; then
            REPO_DIR="$d"
            step "Using existing checkout at $REPO_DIR"
            return 0
        fi
    fi
    # curl | bash path — clone fresh
    if ! command -v git >/dev/null 2>&1; then
        err "git is required to download Blackbox. Install git and re-run."
        exit 1
    fi
    REPO_DIR="$BLACKBOX_INSTALL_ROOT"
    if [ -e "$REPO_DIR" ] && ! blackbox_repo_is_valid "$REPO_DIR"; then
        move_broken_blackbox_repo_aside "$REPO_DIR"
    fi
    if blackbox_repo_is_valid "$REPO_DIR"; then
        step "Updating existing clone at $REPO_DIR"
        local unsafe_keys
        if ! unsafe_keys="$(blackbox_repo_config_is_plain "$REPO_DIR")"; then
            err "This checkout's git settings hold something that would run during the update; nothing was updated:"
            printf '%s\n' "$unsafe_keys" | sed 's/^/    /' >&2
            step "Remove them from the file named there (or move the checkout $REPO_DIR aside), then run the installer again."
            return 1
        fi
        # An update installs only from the repository this installer names (REPO_URL), never from
        # whatever the checkout's own config says. WHY (security finding, LOOP-002 cycle 40):
        # remote.origin.url lives in .git/config, a file the person's processes (an agent among
        # them) can write; fetching "origin" then moved the install, and the helper release
        # manifest root installs from, to another repository's tip with no warning. A different
        # origin is put back to REPO_URL and said; to install from another repository, name it
        # with BLACKBOX_REPO_URL.
        # Checked twice (review): the stored value must be ONE line equal to REPO_URL (fetch uses the
        # first of several, `config --get` reads the last), and the URL git will really fetch from
        # (`ls-remote --get-url`, after url.<base>.insteadOf rewrites and included config files) must
        # equal it too. A rewrite can not be undone by resetting origin, so it refuses the update.
        local origin_url origin_count fetch_url changed
        origin_url="$(blackbox_git -C "$REPO_DIR" config --get-all remote.origin.url 2>/dev/null)" || origin_url=""
        origin_count="$(printf '%s' "$origin_url" | grep -c .)" || origin_count=0
        # An origin other than REPO_URL is not reset: it can be the person's fork, and a fork's work is not ours
        # to move. Nothing in the checkout changes; the person says which repository they mean.
        if [ "$origin_count" != 1 ] || [ "$(blackbox_same_repo_url "$origin_url")" != "$(blackbox_same_repo_url "$REPO_URL")" ]; then
            err "Nothing was updated: this checkout's origin is ${origin_url:-not set}, not $REPO_URL, the repository this installer installs from."
            step "To update it from there, run this, then the installer again:"
            printf '    %s\n' "git -C $(printf '%q' "$REPO_DIR") config --replace-all remote.origin.url $(printf '%q' "$REPO_URL")" >&2
            step "To install from your own repository instead, set BLACKBOX_REPO_URL to it."
            return 1
        fi
        if changed="$(blackbox_git -C "$REPO_DIR" status --porcelain --untracked-files=no 2>&1)" && [ -z "$changed" ]; then :; else
            err "Nothing was updated: $REPO_DIR has changes that are not committed:"
            printf '%s\n' "$changed" | head -n 10 >&2
            step "Commit or put them aside, then run the installer again."
            return 1
        fi
        fetch_url="$(blackbox_git -C "$REPO_DIR" ls-remote --get-url origin 2>/dev/null)" || fetch_url=""
        if [ "$(blackbox_same_repo_url "$fetch_url")" != "$(blackbox_same_repo_url "$REPO_URL")" ]; then
            err "A git setting makes this checkout fetch from ${fetch_url:-an unknown place}, not $REPO_URL (a url.*.insteadOf rule or an included config file): nothing was updated."
            step "Remove that setting (blackbox_git -C $REPO_DIR config --show-origin --get-regexp 'url\..*' shows where it is), then run the installer again."
            return 1
        fi
        # The clone is single-branch and shallow: its fetch rule names only the
        # branch it was cloned from, so a DIFFERENT branch would land only in
        # FETCH_HEAD and could be neither checked out nor tracked (KI-287).
        # Adding the branch to the rule (once) makes it a normal remote branch.
        local branch_rule="+refs/heads/$REPO_BRANCH:refs/remotes/origin/$REPO_BRANCH"
        if ! blackbox_git -C "$REPO_DIR" config --get-all remote.origin.fetch | grep -qxF -- "$branch_rule"; then
            blackbox_git -C "$REPO_DIR" remote set-branches --add origin "$REPO_BRANCH"
        fi
        # What this install last fetched: when HEAD still equals it, the install
        # holds no commits of its own (KI-294).
        local fetched_before=""
        if blackbox_git -C "$REPO_DIR" rev-parse -q --verify "refs/remotes/origin/$REPO_BRANCH" >/dev/null 2>&1; then
            fetched_before="$(blackbox_git -C "$REPO_DIR" rev-parse "refs/remotes/origin/$REPO_BRANCH")"
        fi
        if ! blackbox_git -C "$REPO_DIR" fetch --depth 1 origin "$REPO_BRANCH"; then
            err "Could not fetch $REPO_BRANCH from $REPO_URL."
            return 1
        fi
        # Commits made here (on any local branch, on no remote branch) stop the update before the checkout is
        # narrowed or switched. WHY not by reachable history: an install is a depth-1 clone, so its commit is no
        # ancestor the new tip shows, however far behind; a commit that was FETCHED is a shallow boundary
        # (.git/shallow), one made here is not.
        local own_work=""
        own_work="$(commits_made_here "$REPO_DIR" "$fetched_before")"
        if [ -n "$own_work" ]; then
            err "Nothing was updated: $REPO_DIR holds commits that are not on that branch, or on any branch of $REPO_URL:"
            blackbox_git -C "$REPO_DIR" log --oneline --no-walk=sorted $own_work 2>/dev/null | head -n 5 >&2
            step "Push them, or move them to a branch of your own elsewhere, then run the installer again."
            return 1
        fi
        BLACKBOX_CHECKOUT_MANAGED=true
        stop_dashboard_that_copies_in_place "$REPO_DIR"   # the last step before the checkout's files change
        # This machine's set, from the commit being installed, BEFORE the tree moves to it: an
        # earlier installer's full checkout is converted here, and the move then brings only
        # what this machine needs (files with local changes stay, as git says).
        if apply_checkout_layout "$REPO_DIR" "refs/remotes/origin/$REPO_BRANCH"; then
            BLACKBOX_CHECKOUT_NARROWED=true
        fi
        if ! blackbox_git -C "$REPO_DIR" checkout "$REPO_BRANCH"; then
            err "Could not switch $REPO_DIR to $REPO_BRANCH (git's reason is above)."
            return 1
        fi
        # A depth-1 fetch brings the new tip WITHOUT its parent, so git cannot
        # see that it follows the installed commit and `pull --ff-only` refuses
        # every update (KI-294). When the install holds no work of its own
        # (HEAD is what it last fetched), move to the new tip; --keep still
        # refuses to overwrite uncommitted changes. Otherwise keep the strict
        # fast-forward, which stops with git's reason instead of losing work.
        # HEAD can also be an older commit of the branch that this install did not fetch last
        # (the checkout was moved outside the installer): that is still no work of its own, but
        # a depth-1 clone cannot show it (KI-417) — blackbox_head_in_branch fetches a bounded
        # stretch of history to check.
        if { [ -n "$fetched_before" ] && [ "$(blackbox_git -C "$REPO_DIR" rev-parse HEAD)" = "$fetched_before" ]; } ||
            blackbox_head_in_branch; then
            if ! blackbox_git -C "$REPO_DIR" reset -q --keep "refs/remotes/origin/$REPO_BRANCH"; then
                err "Could not update $REPO_DIR to origin/$REPO_BRANCH: it has uncommitted changes (git's reason is above)."
                return 1
            fi
        elif ! blackbox_git -C "$REPO_DIR" pull --ff-only origin "$REPO_BRANCH"; then
            err "Could not fast-forward $REPO_DIR to origin/$REPO_BRANCH: it holds commits that are not on that branch (git's reason is above):"
            blackbox_git -C "$REPO_DIR" log --oneline -3 "refs/remotes/origin/$REPO_BRANCH..HEAD" >&2
            return 1
        fi
    else
        step "Cloning $REPO_URL → $REPO_DIR (only what this machine runs)"
        BLACKBOX_CHECKOUT_MANAGED=true
        clone_this_machines_checkout "$REPO_URL" "$REPO_BRANCH" "$REPO_DIR"
        BLACKBOX_FRESH_CLONE=true
    fi
    if ! blackbox_repo_is_valid "$REPO_DIR"; then
        err "$REPO_DIR is not a complete Agent Blackbox Python project."
        return 1
    fi
    ok "Repo ready at $REPO_DIR"
}

# ── Prerequisite checks (guidance, not silent failure) ──────────────────────
# Whether git runs, not only whether there is one: every Mac has /usr/bin/git, and without Apple's developer
# tools it only asks to install them (BB-416).
git_runs() {
    command -v git >/dev/null 2>&1 && git --version >/dev/null 2>&1
}

check_git() {
    if git_runs; then
        ok "git $(git --version | awk '{print $3}')"
    else
        if ! command -v git >/dev/null 2>&1; then
            err "git not found."
        elif [ "$OS" = macos ] && ! xcode-select -p >/dev/null 2>&1; then
            err "git can not run without Apple's developer tools, and this Mac does not have them yet."
        else
            err "git does not run: $(git --version 2>&1 | head -n 1)"
            step "Fix that, then run the installer again."
            exit 1
        fi
        case "$OS" in
            macos) step "Install: xcode-select --install   (or: brew install git), then run the installer again." ;;
            linux) step "Install: sudo apt install git   (or your distro's package manager)" ;;
        esac
        exit 1
    fi
}

check_python() {
    # Accept 3.11–3.13. Prefer python3.11/3.12/3.13, then python3.
    PY=""
    for c in python3.13 python3.12 python3.11 python3; do
        command -v "$c" >/dev/null 2>&1 || continue
        if "$c" -c 'import sys; raise SystemExit(0 if (3,11)<=sys.version_info[:2]<=(3,13) else 1)' 2>/dev/null; then
            PY="$c"; break
        fi
    done
    if [ -n "$PY" ]; then
        ok "Python $($PY -V 2>&1 | awk '{print $2}') ($PY)"
    elif command -v uv >/dev/null 2>&1; then
        # No system 3.11–3.13 (e.g. the machine only has 3.14) — that's fine:
        # uv fetches a compatible interpreter when it builds the venv.
        warn "No system Python 3.11–3.13 found — uv will provide a compatible one."
        PY=""
    else
        # Nothing to install by hand: Hermes's own setup (setup-hermes.sh, run below) downloads a
        # pinned, sha256-verified uv and has it install Python. Stopping here sent a user to
        # `brew install python@3.12` for a step the installer does itself (2026-10-29). Only the
        # old-Hermes fallback (minimal_python_env) still needs a Python or uv, and says so there.
        step "No Python 3.11–3.13 or uv yet — Hermes's setup will download a pinned, checksum-verified uv and Python."
        PY=""
    fi
}

# Node ≥ NODE_MAJOR is needed for the DKG CLI. If it's missing we auto-install
# it (best-effort) so the DKG node bootstraps without a manual detour.
_node_ok() {
    command -v node >/dev/null 2>&1 || return 1
    local maj; maj="$(node -v 2>/dev/null | sed 's/^v//' | cut -d. -f1)"
    [ "${maj:-0}" -ge "$NODE_MAJOR" ] 2>/dev/null
}

# Folders a Node may be installed in that a non-login shell (an SSH command, launchd) does not
# have on its PATH: Homebrew's (Apple silicon and Intel) and its keg-only versions (node@24 is
# not linked). E2E recheck 2026-11-21: an update over SSH missed Homebrew's node@24, installed a
# second Node with nvm, and the node's service failed on it.
BLACKBOX_NODE_PLACES="${BLACKBOX_NODE_PLACES:-/opt/homebrew/bin /usr/local/bin /opt/homebrew/opt/node/bin /usr/local/opt/node/bin}"
BLACKBOX_NODE_KEG_ROOTS="${BLACKBOX_NODE_KEG_ROOTS:-/opt/homebrew/opt /usr/local/opt}"
_installed_node_dirs() {
    local dir root
    for dir in $BLACKBOX_NODE_PLACES; do printf '%s\n' "$dir"; done
    for root in $BLACKBOX_NODE_KEG_ROOTS; do
        for dir in "$root"/node@*/bin; do
            [ -d "$dir" ] && printf '%s\n' "$dir"
        done
    done | sort -t@ -k2 -rn      # the newest keg-only version first (node@24 before node@22)
}

# Puts the first folder holding a Node of at least NODE_MAJOR on PATH; fails when there is none.
_use_installed_node() {
    local dir
    while IFS= read -r dir; do
        [ -x "$dir/node" ] || continue
        PATH="$dir:$PATH"
        if _node_ok; then
            export PATH
            return 0
        fi
        PATH="${PATH#"$dir:"}"
    done < <(_installed_node_dirs)
    return 1
}

ensure_node() {
    if _node_ok; then
        ok "Node.js $(node -v) + npm $(npm -v 2>/dev/null || echo '?')"
        HAS_NODE=true
        return 0
    fi
    if [ "$SKIP_DKG" = true ]; then
        HAS_NODE=false
        return 0
    fi
    if _use_installed_node; then
        ok "Node.js $(node -v) (already on this machine, $(dirname "$(command -v node)")) + npm $(npm -v 2>/dev/null || echo '?')"
        HAS_NODE=true
        return 0
    fi
    # nvm is the portable path on both macOS and Linux and needs no sudo.
    export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
    # A Node that nvm installed on an earlier run is not on a fresh shell's PATH; use it
    # rather than announcing and running a second install (KI-418).
    if [ -s "$NVM_DIR/nvm.sh" ]; then
        # shellcheck disable=SC1091
        . "$NVM_DIR/nvm.sh" >/dev/null 2>&1 || true
        if nvm use "$NODE_MAJOR" >/dev/null 2>&1 && _node_ok; then
            ok "Node.js $(node -v) (installed earlier with nvm) + npm $(npm -v 2>/dev/null || echo '?')"
            HAS_NODE=true
            return 0
        fi
    fi
    warn "Node.js $NODE_MAJOR+ not found — installing it automatically (via nvm)…"
    if [ ! -s "$NVM_DIR/nvm.sh" ]; then
        step "Installing nvm into $NVM_DIR …"
        if ! install_nvm_verified; then
            warn "Could not install nvm automatically."
            _node_manual_hint
            HAS_NODE=false
            return 0
        fi
    fi
    # --no-use: sourced plainly, nvm runs `nvm use` against the .nvmrc of the folder it is in (a clone's: Hermes', naming
    # a Node not installed yet), returns 3 and `set -e` ends the install with no reason shown; the lines below choose Node.
    # shellcheck disable=SC1091
    . "$NVM_DIR/nvm.sh" --no-use
    step "Installing Node $NODE_MAJOR (nvm install $NODE_MAJOR) …"
    if nvm install "$NODE_MAJOR" >/dev/null 2>&1 && nvm use "$NODE_MAJOR" >/dev/null 2>&1 && _node_ok; then
        ok "Node.js $(node -v) installed via nvm"
        HAS_NODE=true
    else
        warn "Automatic Node install did not complete."
        _node_manual_hint
        HAS_NODE=false
    fi
}

# The sha256 of a file, by whichever tool this system has (macOS: shasum; Linux: sha256sum).
_sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        return 1
    fi
}

# Download nvm's installer to a file, check it against NVM_INSTALL_SHA256, and only then run it.
# Fails (non-zero) without running anything when the download fails, no sha256 tool exists, or
# the bytes differ from the pin — a mismatch is said plainly, it is never retried or skipped.
install_nvm_verified() {
    local script actual
    script="$(mktemp "${TMPDIR:-/tmp}/blackbox-nvm-install.XXXXXX")" || return 1
    if ! curl -fsSL --max-time 120 "https://raw.githubusercontent.com/nvm-sh/nvm/${NVM_INSTALL_VERSION_PIN}/install.sh" -o "$script"; then
        rm -f "$script"
        return 1
    fi
    actual="$(_sha256_of "$script")" || { warn "No sha256 tool (sha256sum or shasum) to check nvm's installer; not running it."; rm -f "$script"; return 1; }
    if [ "$actual" != "$NVM_INSTALL_SHA256" ]; then
        warn "nvm's installer did not match its pinned checksum (expected $NVM_INSTALL_SHA256, got $actual); not running it."
        rm -f "$script"
        return 1
    fi
    local status=0
    bash "$script" >/dev/null 2>&1 || status=$?
    rm -f "$script"
    return "$status"
}

_node_manual_hint() {
    case "$OS" in
        macos) step "Install Node $NODE_MAJOR manually: brew install node@$NODE_MAJOR   (or: nvm install $NODE_MAJOR)" ;;
        linux) step "Install Node $NODE_MAJOR manually: nvm install $NODE_MAJOR   (https://github.com/nvm-sh/nvm)" ;;
    esac
    step "The Blackbox plugin still works; re-run this installer once Node is present to add the DKG node."
}

# ── OS / arch detection ─────────────────────────────────────────────────────
detect_os() {
    ARCH="$(uname -m)"
    case "$(uname -s)" in
        Darwin*) OS="macos" ;;
        Linux*)  OS="linux" ;;
        *) err "Unsupported OS: $(uname -s). Blackbox supports macOS and Linux (use blackbox-install.ps1 on Windows)."; exit 1 ;;
    esac
    # Hermes's setup ships its tools for these two only (setup-hermes.sh, pm/lock.json): stop here,
    # before anything changes, rather than half-way through its setup.
    case "$ARCH" in
        x86_64|amd64|arm64|aarch64) ;;
        *) err "Unsupported processor: $ARCH. Blackbox (and the Hermes it runs in) needs x86_64 or arm64."; exit 1 ;;
    esac
    ok "Detected $OS ($ARCH)"
    [ "$OS" != linux ] || check_linux_distro
}

# `linux_distro_support [OS_RELEASE] [LIB_DIR]` prints "<level><TAB><name>" for this Linux (KI-627):
# supported — Debian, Ubuntu and their derivatives (ID / ID_LIKE), what Blackbox is tested on;
# untested — another glibc Linux (Fedora, Arch, openSUSE …): it may work, nobody has checked;
# unsupported — a musl Linux (Alpine), where Hermes's pinned Python and uv, built for glibc, are
# not expected to run. Which C library the system runs comes from linux_libc, never from a file.
linux_distro_support() {
    local release="${1:-/etc/os-release}" libdir="${2:-/lib}" id="" like="" name=""
    if [ -r "$release" ]; then
        id="$(sed -n 's/^ID=//p' "$release" | tr -d '"' | head -1)"
        like="$(sed -n 's/^ID_LIKE=//p' "$release" | tr -d '"' | head -1)"
        name="$(sed -n 's/^PRETTY_NAME=//p' "$release" | tr -d '"' | head -1)"
    fi
    name="${name:-${id:-this Linux}}"
    if [ "$(linux_libc "$libdir")" = musl ]; then
        printf 'unsupported\t%s\n' "$name"
        return 0
    fi
    case " $id $like " in
        *" debian "*|*" ubuntu "*) printf 'supported\t%s\n' "$name" ;;
        *) printf 'untested\t%s\n' "$name" ;;
    esac
}

# `linux_libc [LIB_DIR]` prints the C library this system RUNS on: glibc, musl or unknown. Asked
# of the system's own C library first — glibc answers `getconf GNU_LIBC_VERSION`, and `ldd
# --version` names its library ("ldd (Ubuntu GLIBC 2.39-…) 2.39", musl's "musl libc (aarch64)").
# WHY not a loader file: Debian's and Ubuntu's musl package (musl-tools, for static builds) puts
# /lib/ld-musl-* beside glibc's loader, and the installer called such a glibc Ubuntu "a musl Linux"
# (KI-670, Linux round L2). Only when neither tool answers do the loaders decide, and then a musl
# loader counts only where no glibc loader is.
linux_libc() {
    local libdir="${1:-/lib}" said
    if getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
        echo glibc
        return 0
    fi
    said="$(ldd --version 2>&1 | head -2)" || true
    case "$said" in
        *musl*) echo musl; return 0 ;;
        *GLIBC*|*"GNU libc"*|*"GNU C Library"*) echo glibc; return 0 ;;
    esac
    if compgen -G "$libdir/ld-linux*" >/dev/null || compgen -G "${libdir}64/ld-linux*" >/dev/null \
        || compgen -G "$libdir/*-linux-gnu/ld-linux*" >/dev/null; then
        echo glibc
    elif compgen -G "$libdir/ld-musl-*" >/dev/null; then
        echo musl
    else
        echo unknown
    fi
}

# Says plainly where this Linux stands (linux_distro_support), before anything changes. An
# unsupported one stops here, unless BLACKBOX_ALLOW_UNSUPPORTED_DISTRO=1 asks to try anyway.
check_linux_distro() {
    local support level name
    support="$(linux_distro_support)"
    level="${support%%$'\t'*}"
    name="${support#*$'\t'}"
    case "$level" in
        supported) ok "$name: supported" ;;
        untested)
            warn "$name has not been tested with Blackbox yet (it is tested on Ubuntu and Debian)."
            step "The install may work. If a step fails, everything this run changed is put back."
            ;;
        *)
            if [ "${BLACKBOX_ALLOW_UNSUPPORTED_DISTRO:-}" = 1 ]; then
                warn "$name is not supported (a musl Linux); trying anyway (BLACKBOX_ALLOW_UNSUPPORTED_DISTRO=1)."
                return 0
            fi
            err "$name is not supported yet: it is a musl Linux, and the Python and uv that Hermes pins are built for glibc."
            step "Use a glibc Linux (Ubuntu or Debian are tested), or set BLACKBOX_ALLOW_UNSUPPORTED_DISTRO=1 to try anyway."
            exit 1
            ;;
    esac
}

# An install as root — under sudo, or from a root shell — would run the DKG node, the dashboard and
# Blackbox's checks as root, with root's home, beside agents the person runs as themselves (KI-625).
# Refused before anything changes. A machine meant to run Blackbox as root (a single-user server or
# a container) says so with BLACKBOX_ALLOW_ROOT=1.
check_install_user() {
    [ "$(id -u)" = 0 ] || return 0
    if [ "${BLACKBOX_ALLOW_ROOT:-}" = 1 ]; then
        warn "Installing as root (BLACKBOX_ALLOW_ROOT=1): Blackbox's node and dashboard run as root, with root's home ($HOME)."
        return 0
    fi
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        err "Run the installer as $SUDO_USER, without sudo: under sudo, Blackbox's node and dashboard would run as root, not as you."
    else
        err "Blackbox installs for the person who runs the AI agents, not for root: as root, its node and dashboard would run with root's rights."
        step "Run it as that user (make one with: adduser <name>), or set BLACKBOX_ALLOW_ROOT=1 on a machine meant to run it as root (a single-user server, a container)."
    fi
    exit 1
}

# ── Python venv + editable install (reuse setup-hermes.sh when present) ──────
install_python_env() {
    heading "Installing Hermes + Blackbox (Python)"
    VENV_DIR="$REPO_DIR/venv"
    # Fast idempotent re-run for an OLDER Hermes checkout: if a working venv/ exists,
    # don't let its setup-hermes.sh (which `rm -rf venv`s on every run) rebuild it.
    # Hermes 0.21.7+ (pm, scripts/run-in-hermes-env) never takes this shortcut: its
    # setup is itself hash-checked and quick when nothing changed, and a kept venv/
    # never learns the release's new dependencies or top-level modules — an upgraded
    # bench could not import hermes_yaml from outside the checkout.
    if [ ! -x "$REPO_DIR/scripts/run-in-hermes-env" ] && [ -x "$VENV_DIR/bin/hermes" ] \
        && "$VENV_DIR/bin/python" -c "import hermes_cli" >/dev/null 2>&1; then
        ok "Existing Hermes environment detected — reusing it"
        ensure_web_extra
        HERMES_BIN="$VENV_DIR/bin/hermes"
        return 0
    fi
    if [ -x "$REPO_DIR/setup-hermes.sh" ] || [ -f "$REPO_DIR/setup-hermes.sh" ]; then
        step "Reusing $REPO_DIR/setup-hermes.sh for the base environment..."
        # The base installer normally prints standalone Hermes next steps and
        # asks about the setup wizard. Blackbox owns that flow below, so run it
        # in embedded mode and launch `hermes setup` ourselves only if needed.
        if HERMES_EMBEDDED_INSTALL=1 bash "$REPO_DIR/setup-hermes.sh"; then
            ok "Base environment ready via setup-hermes.sh"
            use_hermes_selected_venv
        elif [ -x "$REPO_DIR/scripts/run-in-hermes-env" ]; then
            # Hermes 0.21.7+ (pm): the old minimal venv/ would be built for the wrong
            # release, and every later step (attach, reviewer, sync) then fails. Its setup
            # has failed transiently (launcher publication racing a restarting dashboard),
            # so try once more, then stop with the reason rather than continue half-built.
            warn "setup-hermes.sh did not complete cleanly — trying once more."
            if HERMES_EMBEDDED_INSTALL=1 bash "$REPO_DIR/setup-hermes.sh"; then
                ok "Base environment ready via setup-hermes.sh (second try)"
                use_hermes_selected_venv
            else
                err "Hermes's own setup (setup-hermes.sh) failed twice; Blackbox was not installed."
                step "Fix the error above, then re-run this installer."
                exit 1
            fi
        else
            warn "setup-hermes.sh did not complete cleanly — falling back to a minimal venv install."
            minimal_python_env
        fi
    else
        minimal_python_env
    fi
    ensure_web_extra
    HERMES_BIN="$VENV_DIR/bin/hermes"
}

# Hermes 0.21.7+ builds its environment with pm OUTSIDE the checkout
# ($HERMES_HOME/installs/<install>/environments/<generation>/venv) instead of
# $REPO_DIR/venv. Ask Hermes which generation is selected, through its own
# runner (scripts/run-in-hermes-env + pm.environments.selected_venv), and point
# VENV_DIR there. Older checkouts have no runner and keep $REPO_DIR/venv.
use_hermes_selected_venv() {
    [ -x "$REPO_DIR/scripts/run-in-hermes-env" ] || return 0
    local selected
    selected="$(cd "$REPO_DIR" && scripts/run-in-hermes-env python3 -c \
        'from pathlib import Path; from pm.environments import selected_venv; print(selected_venv(Path(".").resolve()))' \
        2>/dev/null | tail -n 1)"
    if [ -n "$selected" ] && [ -x "$selected/bin/python" ]; then
        VENV_DIR="$selected"
        step "Hermes environment: $VENV_DIR"
    else
        warn "Could not ask Hermes where its environment is; assuming $VENV_DIR"
    fi
}

# The dashboard needs fastapi/uvicorn (the `[web]` extra, already part of
# `[all]`). Verify by IMPORTING them — not by shelling pip, which a uv-built
# venv doesn't ship. Only install if genuinely missing, preferring `uv pip`.
ensure_web_extra() {
    step "Checking dashboard extras (fastapi/uvicorn) …"
    if "$VENV_DIR/bin/python" -c "import fastapi, uvicorn" >/dev/null 2>&1; then
        ok "Dashboard extras present"
        return 0
    fi
    step "Installing dashboard extras (.[web]) …"
    local installed=false uv_bin
    if uv_bin="$(find_uv)"; then
        ( cd "$REPO_DIR" && VIRTUAL_ENV="$VENV_DIR" "$uv_bin" pip install -e ".[web]" >/dev/null 2>&1 ) && installed=true
    fi
    if [ "$installed" != true ] && ensure_venv_pip "$VENV_DIR"; then
        ( cd "$REPO_DIR" && "$VENV_DIR/bin/python" -m pip install -e ".[web]" >/dev/null 2>&1 ) && installed=true
    fi
    if [ "$installed" = true ] && "$VENV_DIR/bin/python" -c "import fastapi, uvicorn" >/dev/null 2>&1; then
        ok "Dashboard extras installed"
    else
        warn "Dashboard extras unavailable — 'blackbox dashboard' may not start. Retry: (cd $REPO_DIR && uv pip install -e '.[web]')"
    fi
}

# uv as setup-hermes.sh installs it: on PATH, or in ~/.local/bin / ~/.cargo/bin,
# which the installer's own PATH may not include yet (KI-042). Prints the path.
find_uv() {
    if command -v uv >/dev/null 2>&1; then command -v uv; return 0; fi
    local candidate
    for candidate in "$HOME/.local/bin/uv" "$HOME/.cargo/bin/uv"; do
        if [ -x "$candidate" ]; then printf '%s\n' "$candidate"; return 0; fi
    done
    return 1
}

# A uv-built venv ships no pip, so `python -m pip` fails with "No module named
# pip" and the install stops (KI-042, every fresh Ubuntu 24.04 bench). Bootstrap
# pip from the interpreter's own bundled copy (offline) before using it.
ensure_venv_pip() {
    local venv="$1"
    if "$venv/bin/python" -m pip --version >/dev/null 2>&1; then return 0; fi
    step "This environment has no pip yet; bootstrapping it (ensurepip) ..."
    "$venv/bin/python" -m ensurepip --upgrade >/dev/null
}

minimal_python_env() {
    VENV_DIR="$REPO_DIR/venv"
    if [ ! -d "$VENV_DIR" ]; then
        if [ -n "$PY" ]; then
            step "Creating virtual environment ($PY) ..."
            "$PY" -m venv "$VENV_DIR"
        elif command -v uv >/dev/null 2>&1; then
            step "Creating virtual environment (uv fetches Python 3.12) ..."
            ( cd "$REPO_DIR" && uv venv --python 3.12 "$VENV_DIR" )
        else
            err "Need Python 3.11–3.13 or uv to build the environment (this Hermes has no setup that fetches them)."
            case "$OS" in
                macos) step "Easiest fix: brew install uv   (or: brew install python@3.12)" ;;
                linux) step "Easiest fix: curl -LsSf https://astral.sh/uv/install.sh | sh   (or: apt install python3.12 python3.12-venv)" ;;
            esac
            exit 1
        fi
    else
        step "Reusing existing venv at $VENV_DIR"
    fi
    step "Installing Hermes + Agent Blackbox (web extras, editable) ..."
    # A uv-built venv ships no pip, so install with uv when it's available.
    local uv_bin
    if uv_bin="$(find_uv)"; then
        ( cd "$REPO_DIR" && VIRTUAL_ENV="$VENV_DIR" "$uv_bin" pip install -e ".[web]" )
    else
        ensure_venv_pip "$VENV_DIR"
        "$VENV_DIR/bin/python" -m pip install --upgrade pip >/dev/null
        ( cd "$REPO_DIR" && "$VENV_DIR/bin/python" -m pip install -e ".[web]" )
    fi
    ok "Blackbox installed (editable, with dashboard extras)"
}

# ── Blackbox's entry in Hermes's settings, checked before a start (BB-379) ───
# $1 as one word of a POSIX shell script.
shell_quoted() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# The command that puts a lost entry back before `hermes blackbox …` runs (attach/entry_watch/before_start.py),
# with Hermes's own Python and its bytecode in Blackbox's home. Prints nothing when it can not run here.
#   entry_check_command shell   a line for a shell script, which goes on whatever the check does
#   entry_check_command unit    the bare command, only when a systemd unit reads its paths as plain
entry_check_command() {
    local python script cache="$BLACKBOX_HOME/pycache"   # blackbox_pycache's folder
    python="$(through_engine_link "${VENV_DIR:-}/bin")/python"
    script="$(through_engine_link "${BLACKBOX_PLUGIN_DIR:-${REPO_DIR:-}/plugins/blackbox}")/attach/entry_watch/before_start.py"
    [ -x "$python" ] && [ -f "$script" ] || return 0
    if [ "$1" = unit ]; then
        blackbox_unit_values_plain "$python" "$cache" "$script" >/dev/null || return 0
        printf '%s -X pycache_prefix=%s -P %s\n' "$python" "$cache" "$script"
    else
        # Both are looked for again at each run: a rolled-back upgrade leaves this line and takes the check away.
        printf '[ ! -x %s ] || [ ! -f %s ] || %s -X pycache_prefix=%s -P %s </dev/null || :\n' "$(shell_quoted "$python")" \
            "$(shell_quoted "$script")" "$(shell_quoted "$python")" "$(shell_quoted "$cache")" "$(shell_quoted "$script")"
    fi
}

# ── hermes + blackbox commands on PATH (~/.local/bin) ────────────────────────
# The `blackbox` command: a small script beside `hermes` that runs `hermes blackbox`.
# An existing `blackbox` that this installer did not write is left alone.
# WHY the check first (BB-379): with Blackbox's entry gone from Hermes's settings, Hermes has no
# `blackbox` command, so `blackbox status` failed too. The check puts the entry back.
install_blackbox_shim() {
    local link_dir="$1"
    local blackbox_bin="$link_dir/blackbox"
    if { [ -e "$blackbox_bin" ] || [ -L "$blackbox_bin" ]; } &&
       ! grep -q 'managed-by: agent-blackbox-installer' "$blackbox_bin" 2>/dev/null; then
        warn "Not replacing existing command at $blackbox_bin; remove or rename it, then re-run the installer."
    else
        {
            printf '#!/bin/sh\n# managed-by: agent-blackbox-installer\n'
            entry_check_command shell
            cat <<'SH'
bin_dir=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
exec "$bin_dir/hermes" blackbox "$@"
SH
        } > "$blackbox_bin"
        chmod 755 "$blackbox_bin"
        ok "Installed blackbox → hermes blackbox ($blackbox_bin)"
    fi
}

# Setup-only mode: use the Hermes the caller runs in (HERMES_BIN, VENV_DIR) and put
# the `blackbox` command beside the user's `hermes` launcher. The user's `hermes` is never replaced.
# Hermes runs `hermes blackbox setup` with its own internal bin folder first on PATH, so
# `command -v hermes` there finds that inner binary, in a folder the user's shell never
# searches. Hermes publishes the user's launcher to ~/.local/bin, so that folder wins.
# Whether the Hermes setup runs in is only the engine's own runtime, not an agent the person uses:
# a caller that ships the engine named its stable link (BLACKBOX_ENGINE_LINK), or Hermes runs from
# inside an app bundle. Then nothing here calls it "your Hermes" or asks to connect it to a model
# (FIX-0574: a person whose only agent was a coding agent was told "one step left: connect your
# agent to an AI model").
hermes_is_engine_runtime() {
    [ -n "${BLACKBOX_ENGINE_LINK:-}" ] || inside_app_bundle "$(dirname "${HERMES_BIN:-/}")"
}

use_running_hermes() {
    if hermes_is_engine_runtime; then heading "Using Blackbox's own runtime"; else heading "Using your Hermes"; fi
    if [ ! -x "${HERMES_BIN:-}" ] || [ ! -x "${VENV_DIR:-}/bin/python" ]; then
        err "Setup-only mode needs the Hermes it runs in (HERMES_BIN, VENV_DIR); run it as: hermes blackbox setup"
        exit 1
    fi
    ok "Hermes: $HERMES_BIN"
    local on_path link_dir
    if [ -x "$HOME/.local/bin/hermes" ]; then
        link_dir="$HOME/.local/bin"
    else
        on_path="$(command -v hermes 2>/dev/null || true)"
        link_dir="$(dirname "${on_path:-$HERMES_BIN}")"
    fi
    if inside_app_bundle "$link_dir"; then
        # WHY: an app bundle is sealed by its signature; one file added there breaks the seal
        # ("a sealed resource is missing or invalid") and a read-only, translocated copy refuses
        # the write. The command is only a shortcut for `hermes blackbox`.
        step "Hermes runs from an app bundle; the blackbox command was not added there. Use: hermes blackbox"
    elif [ -w "$link_dir" ]; then
        install_blackbox_shim "$link_dir"
    else
        warn "Cannot write $link_dir: the blackbox command was not added; use: hermes blackbox"
    fi
    export PATH="$VENV_DIR/bin:$PATH"
}

# *path* written through the caller's stable engine link (BLACKBOX_ENGINE_LINK, recorded by
# `blackbox setup` as kernel/engine_link) when it lies inside the link's target, else as is: a
# service must keep naming the link, not the copy an update replaces (LES-179).
through_engine_link() {
    local path="$1" link="${BLACKBOX_ENGINE_LINK:-}" target real candidate
    if [ -z "$link" ] && [ -f "${BLACKBOX_HOME:-}/engine-link" ]; then
        link="$(head -n 1 "${BLACKBOX_HOME:-}/engine-link")"
    fi
    # No link: the path as given. WHY (FIX-0615, BB-010): bash's `cd ""` succeeds and stays put, so an empty
    # link took the CURRENT folder (the person's home) as its target and wrote every path under it
    # onto "" — the services' PATH became /.nvm/versions/node/…/bin and the DKG node never started.
    [ -n "$link" ] || { printf '%s\n' "$path"; return 0; }
    target="$(cd "$link" 2>/dev/null && pwd -P)" || { printf '%s\n' "$path"; return 0; }
    real="$(cd "$path" 2>/dev/null && pwd -P || printf '%s' "$path")"
    for candidate in "$path" "$real"; do
        case "$candidate" in
            "$target") printf '%s\n' "$link"; return 0 ;;
            "$target"/*) printf '%s\n' "$link/${candidate#"$target"/}"; return 0 ;;
        esac
    done
    printf '%s\n' "$path"
}

# True when *dir* (links resolved) lies inside a macOS app bundle (`….app/Contents/…`).
inside_app_bundle() {
    local real
    real="$(cd "$1" 2>/dev/null && pwd -P)" || return 1
    case "$real/" in
        *.app/Contents/*) return 0 ;;
    esac
    return 1
}

# ── The hermes and hermes-acp commands already in ~/.local/bin (KI-714) ──────────────────────
# Hermes's setup publishes both and skips a file it does not recognise as this checkout's; with one
# skipped it fails as "launcher publication failed", which names neither the file nor the way out.
# So both are judged here first, by READING them (hermes-acp is a server: running it could hang):
#   absent | kept   nothing to do: Hermes's setup writes or rewrites it
#   old             this checkout's own, in a form Hermes does not take
#   dead            exactly a launcher (launcher_read) or a link, and what it runs is gone
#   away            the same, but what it runs may be on a drive or network that is not connected
#   live            anything else, also when it can not be read for certain
# away and live are never touched.
# old and dead are set aside (set_old_launchers_aside) and come back on rollback; away and live stop
# the install in the pre-flight (preflight_other_launchers).
BLACKBOX_HERMES_COMMANDS="hermes hermes-acp"

# Whether Hermes's setup replaces launcher $1 (running $2, loading checkout $3) with the one of the
# checkout $4: the forms its own _owns_launcher knows (hermes_cli/_launchers.py).
hermes_replaces_launcher() {
    local program="$2" loaded="$3" root="$4"
    [ "$loaded" != "$root" ] || return 0
    if [ -L "$1" ]; then   # Hermes follows every link on the way, also to a place that is gone
        while [ "${program#"$root"/}" != "$program" ]; do
            [ ! -L "$program" ] || return 1
            program="$(dirname "$program")"
        done
        [ "$program" = "$root" ]
        return
    fi
    case "${program#"$root"/}" in
        hermes|run_agent.py|venv/bin/python|venv/bin/python3|venv/bin/hermes|.hermes/bin/hermes|.hermes/bin/hermes-acp) return 0 ;;
    esac
    return 1
}

# An earlier run of this installer linked hermes into Hermes's environment store (KI-400). Such a
# link is ours when the environment is the one Hermes keeps for the checkout $3, or when it answers
# as installed there. A link that only fails to answer says nothing about whose it is.
old_blackbox_hermes_link() {
    local link="$1" program="$2" root="$3" store key dir
    [ -L "$link" ] || return 1
    store="$(real_path_of "$HERMES_HOME")/installs"
    case "$program" in
        "$store"/*/venv/bin/hermes) ;;
        *) return 1 ;;
    esac
    key="${program#"$store"/}"
    [ "${key%%/*}" != "$(hermes_path_key "$root")" ] || return 0
    dir="$(hermes_install_dir "$link")"
    [ -n "$dir" ] && [ "$(real_path_of "$dir")" = "$root" ]
}

# The places the system connects drives and network folders at when something asks for them, and the
# file that names the others.
BLACKBOX_FSTAB=/etc/fstab

# Whether $1 may only be out of reach: on a drive or network folder that is not connected now. True
# for the places drives appear in, for a mount point /etc/fstab names that nothing is mounted on, and
# when the last folder that does exist is closed to us. A folder missing on a disk that is here is gone,
# also when its parent is empty now: that is what a deleted checkout most often leaves.
path_may_be_disconnected() {
    local path="$1" hops="${2:-0}" rest="" target point
    case "$path" in /Volumes/*|/mnt/*|/media/*|/run/media/*|/net/*|/Network/*|/misc/*|/run/user/*) return 0 ;; esac
    [ "$hops" -lt 40 ] || return 0
    while read -r _ point _; do
        case "$point" in /?*) ;; *) continue ;; esac
        [ "${path#"$point"/}" != "$path" ] || continue
        [ "$(df -P "$point" 2>/dev/null | awk 'NR == 2 { print $NF }')" = "$point" ] || return 0
    done < <(grep -v '^[[:space:]]*#' "$BLACKBOX_FSTAB" 2>/dev/null || true)
    while [ ! -e "$path" ]; do
        if [ -L "$path" ]; then   # a link on the way that leads nowhere now: judged where it leads
            target="$(readlink "$path")"
            [ "${target#/}" != "$target" ] || target="$(dirname "$path")/$target"
            path_may_be_disconnected "$target$rest" "$((hops + 1))"
            return
        fi
        rest="/$(basename "$path")$rest"
        path="$(dirname "$path")"
    done
    ! { [ -d "$path" ] && [ -r "$path" ] && [ -x "$path" ]; }
}

# What the command file $1 is: absent | kept | old | dead | away | live (see above).
launcher_state() {
    local path="$1" root program real loaded gone=""
    install_path_exists "$path" || { echo absent; return 0; }
    root="$(real_path_of "$BLACKBOX_INSTALL_ROOT")"
    program="$(launcher_program "$path")"
    real="$(real_path_of "${program:-/}")"
    loaded="$(launcher_loaded_checkout "$path")"
    if hermes_replaces_launcher "$path" "$program" "$loaded" "$root"; then
        echo kept
    elif [ -n "$loaded" ] && [ "$(real_path_of "$loaded")" = "$root" ]; then
        echo old
    elif [ -z "$program" ]; then
        echo live
    elif [ "$program" = "$BLACKBOX_USER_BIN_DIR/hermes" ] && [ "$path" != "$program" ]; then
        echo old   # only forwards to the hermes command, which is judged itself
    elif [ "${real#"$root"/}" != "$real" ] ||
        old_blackbox_hermes_link "$path" "$program" "$root"; then
        echo old
    else
        [ -e "$program" ] || gone="$program"
        [ -n "$gone" ] || [ -z "$loaded" ] || [ -e "$loaded" ] || gone="$loaded"
        if [ -z "$gone" ]; then
            echo live
        elif path_may_be_disconnected "$gone"; then
            echo away
        else
            echo dead
        fi
    fi
}

# Moves the old and dead launchers out of Hermes's way, just before its setup publishes its own.
# Kept beside the original, never deleted; rollback_launchers puts them back when the install fails.
set_old_launchers_aside() {
    local name path aside state program
    for name in $BLACKBOX_HERMES_COMMANDS; do
        path="$BLACKBOX_USER_BIN_DIR/$name"
        state="$(launcher_state "$path")"
        [ "$state" = old ] || [ "$state" = dead ] || continue
        program="$(launcher_program "$path")"
        aside="$(free_name_beside "$path" .before-blackbox)"
        # Noted before the move: an install stopped in between still knows where the file went, and
        # the rollback's sweep of new files in this folder never takes the person's own for one.
        printf '%s\t%s\n' "$path" "$aside" >>"$INSTALL_RECORD_DIR/launchers-aside"
        basename "$aside" >>"$INSTALL_RECORD_DIR/user-bin-before"
        # The command published in its place is this install's: `blackbox uninstall` takes it.
        printf 'host\t%s\n' "$path" >>"$INSTALL_RECORD_DIR/made"
        if ! mv "$path" "$aside"; then
            err "Could not move $path out of the way (the reason is above)."
            exit 1
        fi
        if [ "$state" = dead ]; then
            step "Set aside $path: what it runs is gone (${program:-unknown}). It is kept as $aside."
        else
            step "Set aside $path: an earlier install made it, and Hermes publishes its own now. It is kept as $aside."
        fi
    done
}

link_hermes() {
    local link_dir="$HOME/.local/bin"
    mkdir -p "$link_dir"
    if [ -x "$HERMES_BIN" ]; then
        if [ -x "$REPO_DIR/scripts/run-in-hermes-env" ]; then
            ok "hermes → $link_dir/hermes (Hermes's own launcher)"
        else   # an older Hermes publishes no launcher: link it
            ln -sf "$HERMES_BIN" "$link_dir/hermes"
            ok "Linked hermes → $link_dir/hermes"
        fi
        install_blackbox_shim "$link_dir"
        case ":$PATH:" in
            *":$link_dir:"*) : ;;
            *) warn "Add $link_dir to your PATH for the hermes and blackbox commands:  export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
        esac
    fi
    # Prefer the venv binary for the rest of this run.
    export PATH="$VENV_DIR/bin:$link_dir:$PATH"
}

refresh_blackbox_plugin_copy() {
    heading "Installing Blackbox plugin copy"
    step "Refreshing $HERMES_HOME/plugins/blackbox from this checkout..."
    if "$VENV_DIR/bin/python" - "$REPO_DIR" "$HERMES_HOME" <<'PYEOF'
import importlib.util
import os
import shutil
import sys
import time
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
home = Path(sys.argv[2]).expanduser()
src = repo / "plugins" / "blackbox"
dest = home / "plugins" / "blackbox"
openclaw_src = repo / "integrations" / "openclaw"

if not src.is_dir():
    raise SystemExit(f"missing Blackbox plugin source: {src}")

# Another operating system's platform/ modules stay out of the copy: the plugin's one rule
# (kernel/os_layout), loaded by path because the plugin is not importable here.
layout_spec = importlib.util.spec_from_file_location("blackbox_os_layout", src / "kernel" / "os_layout" / "__init__.py")
os_layout = importlib.util.module_from_spec(layout_spec)
layout_spec.loader.exec_module(os_layout)

def ignore_runtime(folder, names):
    skip_dirs = {"__pycache__", "tests", ".pytest_cache", "node_modules"}
    skipped = [n for n in names if n in skip_dirs or n.endswith((".pyc", ".pyo"))]
    return skipped + [n for n in os_layout.other_os_entries(folder, names) if n not in skipped]

def ignore_openclaw(_dir, names):
    skip_dirs = {"node_modules", "dist", ".turbo", "test", "tests", "__pycache__"}
    return [n for n in names if n in skip_dirs or n.endswith((".pyc", ".log", ".tsbuildinfo"))]

# Built beside, then swapped in by two renames (KI-644, security round 7): deleting the old copy in
# place raced the RUNNING dashboard and hooks, which write fresh __pycache__ folders into it while
# rmtree walks it ("Directory not empty"), and a failed refresh left a copy mixing two commits. A
# rename is atomic and does not care what runs from the folder; the old copy is removed afterwards,
# best effort, OUTSIDE plugins/ (Hermes never sees it as a plugin). Fails before the swap: the old
# copy stays whole.
aside = home / ".blackbox-plugin-refresh"
staged, run = aside / f"new-{os.getpid()}", f"{os.getpid()}-{time.time_ns()}"
if (dest / "plugin.yaml").exists():   # else a stopped run may have left the only whole copy in there
    shutil.rmtree(aside, ignore_errors=True)
shutil.rmtree(staged, ignore_errors=True)
aside.mkdir(parents=True, exist_ok=True)
home.joinpath("plugins").mkdir(parents=True, exist_ok=True)
shutil.copytree(src, staged, ignore=ignore_runtime)
if openclaw_src.is_dir():
    shutil.copytree(openclaw_src, staged / "_openclaw", ignore=ignore_openclaw)
(staged / ".blackbox-source-root").write_text(str(repo), encoding="utf-8")


def there():
    return dest.exists() or dest.is_symlink()


def put_back(copy):
    """*copy* (what was at dest first) at dest again, unless a whole copy is there by now."""
    for _ in range(SWAP_ATTEMPTS):
        if (dest / "plugin.yaml").exists():
            return
        shutil.rmtree(dest, ignore_errors=True)   # only the caches a hook wrote there meanwhile
        try:
            os.rename(copy, dest)
            return
        except OSError:
            time.sleep(SWAP_PAUSE_S)
    print(f"The Blackbox plugin that was there is kept in {copy}", file=sys.stderr)


# WHY more than once (BB-INSTALL-004): a hook still running from the folder writes its Python cache between the two
# renames, the folder is there again, and the second one fails ("Directory not empty"; 2 of about 45 swaps). Tried
# again, and when it never gets through, the copy that was there goes back whole.
SWAP_ATTEMPTS, SWAP_PAUSE_S = 5, 0.1
first = None
for attempt in range(1, SWAP_ATTEMPTS + 1):
    if there():
        moved = aside / f"old-{run}-{attempt}"
        try:
            os.rename(dest, moved)
        except OSError:   # on a second try what was there first is already aside: it goes back
            if first is not None:
                put_back(first)
            raise
        first = first or moved
    try:
        os.rename(staged, dest)
        break
    except OSError:
        if attempt == SWAP_ATTEMPTS or not there():
            if first is not None:
                put_back(first)
            raise
        time.sleep(SWAP_PAUSE_S)
shutil.rmtree(aside, ignore_errors=True)
PYEOF
    then
        ok "Blackbox plugin copy refreshed"
    else
        BLACKBOX_INSTALL_INCOMPLETE=true
        warn "Could not refresh the Blackbox plugin copy. Commands may use stale plugin files."
    fi
}

hermes_env_has_api_key() {
    local path="$1"
    [ -f "$path" ] && grep -Eq "$HERMES_API_KEY_RE" "$path"
}

hermes_setup_needed() {
    local key
    for key in \
        OPENAI_API_KEY ANTHROPIC_API_KEY OPENROUTER_API_KEY NOUS_API_KEY \
        ZAI_API_KEY KIMI_API_KEY KIMI_CN_API_KEY MINIMAX_API_KEY \
        MINIMAX_CN_API_KEY GOOGLE_API_KEY GEMINI_API_KEY MISTRAL_API_KEY \
        GROQ_API_KEY TOGETHER_API_KEY XAI_API_KEY; do
        if [ -n "${!key:-}" ]; then
            return 1
        fi
    done
    if hermes_env_has_api_key "$HERMES_HOME/.env"; then
        return 1
    fi
    return 0
}

reuse_existing_hermes_api_keys() {
    local dest="$HERMES_HOME/.env"
    mkdir -p "$HERMES_HOME"
    if [ ! -f "$dest" ]; then
        : >"$dest"
    fi
    chmod 600 "$dest" 2>/dev/null || true

    if hermes_env_has_api_key "$dest"; then
        ok "Hermes API configuration already present"
        return 0
    fi

    local src
    for src in "$REPO_DIR/.env" "$HOME/.hermes/.env"; do
        [ "$src" = "$dest" ] && continue
        if hermes_env_has_api_key "$src"; then
            {
                printf '\n# Reused by Agent Blackbox installer from %s\n' "$src"
                grep -E "$HERMES_API_KEY_RE" "$src"
            } >>"$dest"
            chmod 600 "$dest" 2>/dev/null || true
            ok "Reused existing Hermes API key configuration"
            return 0
        fi
    done
    return 1
}

run_hermes_setup() {
    heading "Hermes API setup"
    case "$BLACKBOX_HERMES_SETUP" in
        never|false|0)
            step "Skipping Hermes setup wizard (BLACKBOX_HERMES_SETUP=$BLACKBOX_HERMES_SETUP)."
            return 0
            ;;
        always|true|1)
            ;;
        reuse|auto|"")
            if reuse_existing_hermes_api_keys; then
                :
            elif ! hermes_setup_needed; then
                ok "Hermes API configuration already present in environment"
            else
                step "No existing Hermes API key found; skipping Hermes setup wizard."
                step "Threat-graph sync does not require a Nous subscription or model key."
                step "Your agent needs an AI model to chat; the end of this install shows how to connect one."
            fi
            return 0
            ;;
        *)
            warn "Unknown BLACKBOX_HERMES_SETUP=$BLACKBOX_HERMES_SETUP; using reuse."
            if reuse_existing_hermes_api_keys; then
                :
            elif ! hermes_setup_needed; then
                ok "Hermes API configuration already present in environment"
            else
                step "No existing Hermes API key found; skipping Hermes setup wizard."
                step "Threat-graph sync does not require a Nous subscription or model key."
                step "Your agent needs an AI model to chat; the end of this install shows how to connect one."
            fi
            return 0
            ;;
    esac

    if ! { [ -r /dev/tty ] && [ -w /dev/tty ]; }; then
        warn "No interactive terminal is available for Hermes API setup."
        step "Run later if needed: hermes setup"
        return 0
    fi

    step "Launching Hermes setup wizard now so API keys are configured before first use."
    if "$HERMES_BIN" setup </dev/tty; then
        ok "Hermes setup wizard completed"
    else
        warn "Hermes setup wizard did not complete. Run later if needed: hermes setup"
    fi
}

# ── DKG node CLI + bootstrap ────────────────────────────────────────────────
# Download BLACKBOX_DKG_PACKAGE as a tarball and check ITS sha512 against the pin — the file
# npm will install, not the registry's claim about it (a registry serving a different file
# would also report a matching hash). Prints the tarball path (so its warnings go to stderr);
# the caller installs and removes it.
fetch_pinned_dkg_tarball() {
    local dir="" file="" actual=""
    dir="$(mktemp -d "${TMPDIR:-/tmp}/blackbox-dkg-pack.XXXXXX")" || return 1
    if ! file="$(run_with_timeout "$BLACKBOX_NPM_STEP_SECONDS" npm pack "$BLACKBOX_DKG_PACKAGE" --pack-destination "$dir" --silent \
            $BLACKBOX_NPM_NETWORK_FLAGS 2>/dev/null | tail -n 1)" ||
        [ -z "$file" ] || [ ! -f "$dir/$file" ]; then
        rm -rf "$dir"
        warn "Could not download $BLACKBOX_DKG_PACKAGE from the npm registry." >&2
        return 1
    fi
    actual="$(node -e 'const c=require("crypto"),f=require("fs");console.log("sha512-"+c.createHash("sha512").update(f.readFileSync(process.argv[1])).digest("base64"))' "$dir/$file" 2>/dev/null)"
    if [ "$actual" != "$BLACKBOX_DKG_INTEGRITY" ]; then
        rm -rf "$dir"
        warn "The downloaded $BLACKBOX_DKG_PACKAGE (${actual:-no checksum}) is not the one this Blackbox release pins; it was not installed." >&2
        return 1
    fi
    printf '%s\n' "$dir/$file"
}

install_blackbox_dkg_package() {
    local backup_dir=""
    local package_json="$BLACKBOX_DKG_CLI_DIR/node_modules/@origintrail-official/dkg/package.json"
    local installed_version=""
    local npm_log="$HERMES_HOME/logs/blackbox-npm-install.log"

    if ! command -v npm >/dev/null 2>&1; then
        warn "npm is required to install the published OriginTrail DKG package."
        return 1
    fi

    # The package is downloaded first and the tarball's own sha512 compared with the pin;
    # only a tarball that matches is handed to npm install. No pin = not installed.
    local tarball=""
    case "$BLACKBOX_DKG_INTEGRITY" in
        unpinned)
            warn "BLACKBOX_DKG_INTEGRITY=unpinned: $BLACKBOX_DKG_PACKAGE is installed without a checksum check." ;;
        "")
            warn "No checksum is pinned for $BLACKBOX_DKG_PACKAGE; it was not installed. Set BLACKBOX_DKG_INTEGRITY to its sha512 (npm view $BLACKBOX_DKG_PACKAGE dist.integrity), or BLACKBOX_DKG_INTEGRITY=unpinned to skip the check knowingly."
            return 1 ;;
        *)
            tarball="$(fetch_pinned_dkg_tarball)" || return 1
            ok "DKG package checksum verified ($BLACKBOX_DKG_PACKAGE)" ;;
    esac

    if [ -d "$BLACKBOX_DKG_CLI_DIR/.git" ]; then
        backup_dir="${BLACKBOX_DKG_CLI_DIR}.custom-backup-$(date +%Y%m%d%H%M%S)"
        step "Moving the custom DKG checkout to $backup_dir"
        if ! mv "$BLACKBOX_DKG_CLI_DIR" "$backup_dir"; then
            warn "Could not preserve the custom DKG checkout before installing npm DKG."
            return 1
        fi
    fi

    mkdir -p "$BLACKBOX_DKG_CLI_DIR"
    mkdir -p "$(dirname "$npm_log")"
    # npm 12's allow list lives in the project's package.json: merge ours in (a package an
    # operator set to false stays denied); older npm ignores the field. npm 12 keys a package
    # installed from a local tarball by that tarball's file: spec, not by its name, so the pinned
    # tarball is allowed by its own path, as given and with symlinks resolved (macOS temp folders
    # sit behind /var -> /private/var). Entries an earlier run left for its own temporary tarball
    # (blackbox-dkg-pack.*) are dropped so the file does not grow with every update.
    node -e '
const fs = require("fs"); const file = process.argv[1]; const tarball = process.argv[2];
let pkg = {}; try { pkg = JSON.parse(fs.readFileSync(file, "utf8")); } catch (e) {}
pkg.allowScripts = Object.assign({}, pkg.allowScripts);
for (const key of Object.keys(pkg.allowScripts)) if (/^file:.*blackbox-dkg-pack[.-]/.test(key)) delete pkg.allowScripts[key];
const names = process.argv.slice(3);
if (tarball) names.push("file:" + tarball);
try { if (tarball) names.push("file:" + fs.realpathSync(tarball)); } catch (e) {}
for (const name of names) if (pkg.allowScripts[name] !== false) pkg.allowScripts[name] = true;
fs.writeFileSync(file, JSON.stringify(pkg, null, 2) + "\n");
' "$BLACKBOX_DKG_CLI_DIR/package.json" "$tarball" "${BLACKBOX_DKG_ALLOW_SCRIPTS[@]}"
    local install_spec="$BLACKBOX_DKG_PACKAGE"
    [ -n "$tarball" ] && install_spec="$tarball"
    # Bounded (KI-665): with the network cut mid-install this npm waited 16 minutes with no output.
    # npm's own fetch timeout and retries first, then a hard limit; either way the install fails
    # and rolls back (all-or-nothing) instead of hanging.
    # shellcheck disable=SC2086 # the flags are words on purpose
    run_with_timeout "$BLACKBOX_NPM_STEP_SECONDS" npm install --prefix "$BLACKBOX_DKG_CLI_DIR" --prefer-online \
        $BLACKBOX_NPM_NETWORK_FLAGS "$install_spec" >"$npm_log" 2>&1
    local npm_status=$?
    [ "$npm_status" -eq 0 ] || ! grep -q "^blackbox: stopped after" "$npm_log" ||
        warn "npm did not finish within ${BLACKBOX_NPM_STEP_SECONDS}s — is the network down? Nothing was kept."
    [ -n "$tarball" ] && rm -rf "$(dirname "$tarball")"
    if [ "$npm_status" -ne 0 ]; then
        if [ -n "$backup_dir" ]; then
            rm -rf "$BLACKBOX_DKG_CLI_DIR"
            mv "$backup_dir" "$BLACKBOX_DKG_CLI_DIR"
        fi
        warn "Could not install the published DKG package $BLACKBOX_DKG_PACKAGE."
        if grep -Eiq 'EACCES|permission denied|root-owned' "$npm_log"; then
            local npm_cache
            npm_cache="$(npm config get cache 2>/dev/null || echo "$HOME/.npm")"
            step "npm cache permissions are invalid. Fix them, then re-run:"
            echo "      sudo chown -R \"$(id -u):$(id -g)\" \"$npm_cache\""
        fi
        step "npm log: $npm_log"
        return 1
    fi

    # A newer DKG release may need an install script this list does not name yet: npm only warns,
    # and the node would crash on start. Stop here and say which package, instead.
    if grep -q "had install scripts blocked" "$npm_log"; then
        warn "npm blocked install scripts the DKG node needs: $(grep -A4 'had install scripts blocked' "$npm_log" | grep -oE '^npm warn install-scripts +[^ ]+@[^ ]+' | awk '{print $NF}' | tr '\n' ' ')"
        step "npm log: $npm_log"
        return 1
    fi

    # The native SQLite module must load with the Node that will run the node. npm runs no
    # install script for a package it already has, so a folder an earlier run left half-built
    # (an npm that blocked the build, an interrupted install) is rebuilt here, then checked again.
    local sqlite_dir="$BLACKBOX_DKG_CLI_DIR/node_modules/better-sqlite3"
    local sqlite_probe='const DB = require(process.argv[1]); new DB(":memory:").close();'
    if [ -d "$sqlite_dir" ] && ! node -e "$sqlite_probe" "$sqlite_dir" >/dev/null 2>&1; then
        step "Building the DKG node's SQLite module for Node $(node -v) ..."
        if ! npm rebuild --prefix "$BLACKBOX_DKG_CLI_DIR" better-sqlite3 >>"$npm_log" 2>&1 ||
            ! node -e "$sqlite_probe" "$sqlite_dir" >/dev/null 2>&1; then
            warn "The DKG node's SQLite module does not load with Node $(node -v) and could not be rebuilt."
            step "npm log: $npm_log"
            return 1
        fi
        ok "SQLite module built for Node $(node -v)"
    fi

    if [ ! -x "$BLACKBOX_DKG_BIN" ] || [ ! -f "$package_json" ]; then
        if [ -n "$backup_dir" ]; then
            rm -rf "$BLACKBOX_DKG_CLI_DIR"
            mv "$backup_dir" "$BLACKBOX_DKG_CLI_DIR"
        fi
        warn "npm completed, but the DKG CLI entrypoint is missing at $BLACKBOX_DKG_BIN."
        return 1
    fi
    installed_version="$(node -p \
        "require(process.argv[1]).version" "$package_json" 2>/dev/null || true)"
    if [ -z "$installed_version" ]; then
        warn "Could not determine the installed DKG package version."
        return 1
    fi
    if ! "$VENV_DIR/bin/python" "${BLACKBOX_PLUGIN_DIR:-$REPO_DIR/plugins/blackbox}/kernel/dkg_version.py" "$installed_version"; then
        warn "DKG $installed_version is too old for direct verified Blackbox recovery; version 10.0.9+ is required."
        return 1
    fi
    step "Using published upstream DKG $installed_version unchanged."
    ok "Published DKG npm package ready (${installed_version:-installed})"
}

# `dkg_mistakes_this_linux_for_musl [LIB_DIR]` succeeds on a glibc Linux the DKG node takes for a
# musl one (BB-LINUX-052). WHY: the node (DKG 10.1.2, dist/daemon/oxigraph-binary.js isMuslLinux)
# decides "musl" from a loader file alone, /lib/ld-musl-x86_64.so.1 or /lib/ld-musl-aarch64.so.1,
# and Debian's and Ubuntu's musl-tools (on any Rust developer's machine) puts one there beside
# glibc's. The node then refuses its own pinned glibc Oxigraph and wants an `oxigraph` on PATH,
# so the managed store never starts and the install rolls back. The same file probe as the
# node's, and the C library the system really runs from linux_libc (KI-670).
dkg_mistakes_this_linux_for_musl() {
    local libdir="${1:-/lib}"
    [ "$(linux_libc "$libdir")" = glibc ] || return 1
    [ -e "$libdir/ld-musl-x86_64.so.1" ] || [ -e "$libdir/ld-musl-aarch64.so.1" ]
}

# `provide_dkg_oxigraph_on_path [LIB_DIR]`: on a Linux the node mistakes for musl, puts the node's
# OWN pinned Oxigraph as `oxigraph` in BLACKBOX_DKG_OXIGRAPH_PATH_DIR, the folder every start of
# Blackbox's node puts on its PATH — the node's documented answer for a musl host ("Install
# `oxigraph` on PATH"). The binary is fetched and checked by the node's own resolveOxigraphBinary
# against the sha256 the DKG package pins (handed its own asset, which skips only the musl guess),
# so no second download or checksum lives here. Elsewhere the folder is removed: an `oxigraph` on
# PATH is used only by a musl node. Returns 1 (and says why) when it could not be provided.
provide_dkg_oxigraph_on_path() {
    local libdir="${1:-/lib}" dir="$BLACKBOX_DKG_OXIGRAPH_PATH_DIR" module binary
    if [ "$(uname -s)" != Linux ] || ! dkg_mistakes_this_linux_for_musl "$libdir"; then
        rm -rf "$dir"
        return 0
    fi
    step "This glibc Linux has musl's loader (musl-tools); giving the DKG node its pinned Oxigraph on PATH ..."
    module="$BLACKBOX_DKG_CLI_DIR/node_modules/@origintrail-official/dkg/dist/daemon/oxigraph-binary.js"
    mkdir -p "$dir"
    if ! binary="$(node --input-type=module -e '
const { pathToFileURL } = await import("node:url");
const oxigraph = await import(pathToFileURL(process.argv[1]).href);
const found = await oxigraph.resolveOxigraphBinary({ cacheDir: process.argv[2], asset: oxigraph.resolveOxigraphAsset() });
console.log(found.path);' "$module" "$dir" 2>&1)"; then
        warn "Could not fetch the DKG node's pinned Oxigraph: ${binary##*$'\n'}"
        return 1
    fi
    ln -sfn "$(basename "$binary")" "$dir/oxigraph"
    if ! "$dir/oxigraph" --version >/dev/null 2>&1; then
        warn "The DKG node's pinned Oxigraph does not run on this Linux ($dir/oxigraph)."
        return 1
    fi
    ok "DKG node's Oxigraph on its PATH: $dir/oxigraph"
}

install_dkg() {
    heading "Setting up the OriginTrail DKG node"
    if [ "$SKIP_DKG" = true ]; then
        # Asked for explicitly: an install without the node is what the operator chose, so it
        # is not "incomplete" and is kept (the summary still says the threat graph is not set up).
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        warn "Skipping DKG node setup (--skip-dkg)."
        dkg_manual_hint
        return 0
    fi
    if [ "${HAS_NODE:-false}" != true ]; then
        BLACKBOX_INSTALL_INCOMPLETE=true
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        warn "Node.js $NODE_MAJOR+ not available — cannot set up the DKG node or sync the threat graph."
        dkg_manual_hint
        return 0
    fi
    node_settings_are_readable "$BLACKBOX_DKG_HOME/config.json" || exit 1   # before the node is changed
    if ! prepare_blackbox_dkg_process_environment; then
        BLACKBOX_INSTALL_INCOMPLETE=true
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        dkg_manual_hint
        return 0
    fi

    step "Installing the published OriginTrail DKG package ($BLACKBOX_DKG_PACKAGE) ..."
    step "  npm prefix: $BLACKBOX_DKG_CLI_DIR"
    if ! install_blackbox_dkg_package; then
        BLACKBOX_INSTALL_INCOMPLETE=true
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        dkg_manual_hint
        return 0
    fi

    if ! migrate_legacy_blackbox_dkg_home; then
        dkg_manual_hint
        return 0
    fi

    if blackbox_has_dkg_state; then
        BLACKBOX_DKG_FRESH_STATE=false
    else
        BLACKBOX_DKG_FRESH_STATE=true
    fi
    mkdir -p "$BLACKBOX_DKG_HOME"
    if ! check_blackbox_dkg_port; then
        dkg_manual_hint
        return 0
    fi
    local store_rc=0
    provision_blackbox_store || store_rc=$?
    if [ "$store_rc" -eq 2 ] || [ "$BLACKBOX_DOCKER_REQUIRED" = true ]; then
        err "Installation stopped before changing the DKG store. Set up Docker and re-run the installer."
        exit 1
    fi
    if [ "$store_rc" -ne 0 ]; then
        err "Blazegraph setup did not complete and Oxigraph was not confirmed. Installation stopped."
        exit 1
    fi
    if ! reset_fresh_managed_blazegraph; then
        err "Installation stopped before creating a DKG identity against stale graph state."
        exit 1
    fi
    if [ "$BLACKBOX_DKG_SELECTED_STORE_BACKEND" = oxigraph-server ] && ! provide_dkg_oxigraph_on_path; then
        BLACKBOX_INSTALL_INCOMPLETE=true
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        warn "The DKG node cannot start its Oxigraph store on this machine; the threat graph is not set up."
        dkg_manual_hint
        return 0
    fi
    if [ "$BLACKBOX_DKG_ALREADY_RUNNING" = true ]; then
        ensure_blackbox_dkg_config
        if ! prepare_blackbox_dkg_runtime_fingerprint; then
            dkg_manual_hint
            return 0
        fi
        if [ "$BLACKBOX_DKG_RESTART_REQUIRED" != true ]; then
            DKG_READY=true
            return 0
        fi
        step "Restarting the Blackbox-owned DKG node to activate sync and relay updates ..."
        blackbox_dkg_control restart || true
        if wait_for_blackbox_dkg_runtime; then
            rm -f "$BLACKBOX_DKG_STORE_RESET_MARKER"
            ok "Blackbox DKG node restarted with the current sync settings"
            if ! record_blackbox_dkg_runtime_fingerprint; then
                dkg_manual_hint
                return 0
            fi
            DKG_READY=true
        else
            BLACKBOX_INSTALL_INCOMPLETE=true
            BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
            warn "Could not restart the Blackbox DKG node; the updated sync settings are not active."
            dkg_manual_hint
        fi
        return 0
    fi
    ensure_blackbox_dkg_config
    if ! prepare_blackbox_dkg_runtime_fingerprint; then
        dkg_manual_hint
        return 0
    fi

    step "Bootstrapping a Blackbox-owned $DKG_NETWORK node at $BLACKBOX_DKG_DAEMON_URL ..."
    step "  DKG home: $BLACKBOX_DKG_HOME"
    step "  DKG CLI:  $BLACKBOX_DKG_BIN"
    step "  Store:    $(blackbox_store_description)"
    step "  (non-interactive; subscribing and reading need no wallet funding)"
    # DKG's launcher can give up its 15-second startup wait just before a
    # healthy daemon finishes loading a large Blazegraph namespace. The
    # commit-aware readiness check below is the authoritative result.
    blackbox_dkg_control start || true
    if wait_for_blackbox_dkg_runtime; then
        rm -f "$BLACKBOX_DKG_STORE_RESET_MARKER"
        ok "DKG node bootstrapped on $DKG_NETWORK"
        if ! record_blackbox_dkg_runtime_fingerprint; then
            dkg_manual_hint
            return 0
        fi
        mark_fresh_first_load
        DKG_READY=true
    else
        BLACKBOX_INSTALL_INCOMPLETE=true
        BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
        warn "DKG node bootstrap did not complete. Threat-graph sync is not active yet."
        dkg_manual_hint
    fi
}

# The first verified threat-graph sync is NOT part of the install (product decision, 2026-10-17): it
# takes about half an hour and depends on the network, so waiting for it would turn a slow
# connection into a failed install — and, all or nothing, roll back a working one. The
# dashboard's own sync worker (the dashboard is started next, by main) starts it about ten
# seconds after the dashboard starts, runs the same controlled `blackbox sync --wait
# --require-rules` the installer used to, keeps the graph current, and shows the progress.
sync_ruleset() {
    [ "${DKG_READY:-false}" = true ] || return 0
    heading "Threat graph"
    case "$BLACKBOX_AUTO_DASHBOARD" in
        0|false|never|no)
            step "The dashboard is off, so nothing syncs the threat graph yet. Start the first sync with:"
            echo "    blackbox sync --wait --require-rules"
            return 0
            ;;
    esac
    # Nothing has synced yet: the dashboard starts the first sync once it runs (start_dashboard),
    # so this is said as what happens next, not as a check mark (KI-609's lesson).
    step "The first threat-graph sync starts with the dashboard and runs in the background (about 30 minutes)."
    step "Follow it on the dashboard: http://127.0.0.1:${BLACKBOX_DASHBOARD_PORT:-9700}"
}

dkg_manual_hint() {
    step "To set up the DKG node later:"
    echo "      node -v  # must be v$NODE_MAJOR or newer (run: nvm use $NODE_MAJOR)"
    echo "      mkdir -p \"$BLACKBOX_DKG_CLI_DIR\""
    echo "      npm install --prefix \"$BLACKBOX_DKG_CLI_DIR\" \"$BLACKBOX_DKG_PACKAGE\""
    echo "      export BLACKBOX_DKG_HOME=\"$BLACKBOX_DKG_HOME\""
    echo "      export BLACKBOX_DKG_BIN=\"$BLACKBOX_DKG_BIN\""
    echo "      export BLACKBOX_DKG_PORT=\"$BLACKBOX_DKG_PORT\""
    echo "      export BLACKBOX_DKG_STORE_URL=\"$BLACKBOX_DKG_STORE_URL\""
    echo "      export BLACKBOX_DKG_DAEMON_URL=\"$BLACKBOX_DKG_DAEMON_URL\""
    echo "      # create config.json/auth.token as in scripts/blackbox-install.sh, then:"
    echo "      NODE_OPTIONS=$(printf '%q' "$BLACKBOX_DKG_NODE_OPTIONS") DKG_HOME=\"\$BLACKBOX_DKG_HOME\" DKG_SYNC_GLOBAL_MAX_INFLIGHT=\"$BLACKBOX_DKG_SYNC_GLOBAL_MAX_INFLIGHT\" DKG_STORE_QUEUE_LIMIT=\"$BLACKBOX_DKG_STORE_QUEUE_LIMIT\" DKG_EXACT_BATCH_STREAM_ENABLED=\"$BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED\" DKG_VM_RECOVERY_PREFETCH_ENABLED=\"$BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED\" \"\$BLACKBOX_DKG_BIN\" start"
    echo "      # then re-run:  blackbox sync --wait --require-rules"
}

# ── Enable plugin + write config defaults (idempotent) ──────────────────────
# After attach_all_agents: the plugin-enable step's failure, warned only when the plugin is still
# not enabled (FIX-0597), with the command's own words.
confirm_plugin_enabled() {
    [ -n "${BLACKBOX_PLUGIN_ENABLE_OUTPUT:-}" ] || return 0
    if blackbox_plugin_enabled; then
        ok "Plugin enabled"
        return 0
    fi
    warn "Could not run 'hermes plugins enable blackbox --no-allow-tool-override' automatically:"
    printf '%s\n' "$BLACKBOX_PLUGIN_ENABLE_OUTPUT" | tail -n 5 | sed 's/^/      /'
    step "Run it yourself after the install: hermes plugins enable blackbox --no-allow-tool-override"
}

# Whether this Hermes lists the blackbox plugin as enabled (its own reader, this HERMES_HOME).
blackbox_plugin_enabled() {
    HERMES_HOME="$HERMES_HOME" "$VENV_DIR/bin/python" -c \
        'import sys; from hermes_cli.plugins_cmd import _get_enabled_set; sys.exit(0 if "blackbox" in _get_enabled_set() else 1)' \
        >/dev/null 2>&1 </dev/null
}

# Runs the Python on standard input, which edits the person's Hermes settings, with "$@" as its arguments. It answers 75,
# with nothing written, when the file changed after it was read; then it runs again on what the file holds now, so what
# another program saved meanwhile stays and only our own keys are set again. Answers the Python's own exit code.
edit_hermes_settings() {
    local code attempt answer=0
    code="$(cat)"
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        answer=0
        own_settings_write "$VENV_DIR/bin/python" -c "$code" "$@" || answer=$?
        [ "$answer" -eq 75 ] || break
    done
    return "$answer"
}

# Ends the install when edit_hermes_settings answered 75 to the last ($1); any other answer is handed back. The rollback
# then leaves the file alone: putting the older one back would lose what the other program is saving.
stop_if_settings_keep_changing() {
    local settings="$HERMES_HOME/config.yaml"
    [ "$1" -eq 75 ] || return "$1"
    err "Another program keeps changing $settings, so Blackbox did not write its settings there. The file is left as that program wrote it."
    step "Close what is changing it (Hermes, an editor, a sync tool), then run this installer again."
    INSTALL_KEPT_SETTINGS="$settings"
    exit 1
}

enable_and_configure() {
    heading "Enabling and configuring Blackbox"
    put_back_lost_settings

    step "Enabling the blackbox plugin without privileged tool overrides ..."
    local enable_output=""
    if enable_output="$(own_settings_write "$HERMES_BIN" plugins enable blackbox --no-allow-tool-override 2>&1 </dev/null)"; then
        ok "Plugin enabled"
    elif blackbox_plugin_enabled; then
        # Judged by the end state, not the exit status alone (FIX-0588): a fresh install warned
        # "could not run …" while the same command, run by hand, said "already enabled".
        ok "Plugin enabled"
    else
        # Judged again after the agents are protected (FIX-0597): `blackbox attach` enables the
        # plugin too, so a failure here was warned about although the install ended enabled.
        BLACKBOX_PLUGIN_ENABLE_OUTPUT="${enable_output:-no output}"
        step "The plugin is not enabled yet; checked again once your agents are protected."
    fi

    step "Writing plugins.entries.blackbox defaults to $HERMES_HOME/config.yaml ..."
    local edited=0
    if edit_hermes_settings "$HERMES_HOME/config.yaml" "$DKG_NETWORK" "$BLACKBOX_CONTEXT_GRAPH_ID" "$BLACKBOX_GRAPH_PEER_ID" "$BLACKBOX_DKG_DAEMON_URL" "$BLACKBOX_DKG_HOME" "$BLACKBOX_DKG_BIN" "${BLACKBOX_PLUGIN_DIR:-$REPO_DIR}" <<'PYEOF'
import io, sys, os, time
cfg_path, network, context_graph_id, graph_peer_id, dkg_url, dkg_home, dkg_bin = sys.argv[1:8]
repo_dir = (sys.argv[8:9] + [""])[0]   # optional (older callers pass seven arguments): the checkout
try:
    try:
        import hermes_yaml as yaml  # Hermes 0.21.7+: YAML through ruamel (PyYAML left the host)
    except ImportError:
        import yaml  # older Hermes: PyYAML
except Exception:
    print("  (PyYAML unavailable — skipping config update; run 'blackbox status' to configure)")
    sys.exit(0)

os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
# The user's config.yaml keeps its comments: Hermes's round-trip editor (0.21.7+) reads and writes
# it back with only our keys changed (Hermes Desktop's config is ~2,400 lines, mostly comments).
_roundtrip = getattr(yaml, "roundtrip_yaml", None)
editor = _roundtrip() if callable(_roundtrip) else None
def held():   # the file's bytes now; None: there is none
    try:
        with open(cfg_path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None
data, seen = {}, held()
if seen is not None:
    for attempt in range(30):   # empty: another program may be writing it anew this moment
        text = io.StringIO((seen or b"").decode("utf-8-sig"), newline=None).read()   # line ends as text mode reads them
        data = editor.load(text) if editor is not None else yaml.safe_load(text)
        if data is not None:
            break
        time.sleep(0.1)
        seen = held()
    if data is None:   # an empty file is not proof that nothing was in it: never written over
        sys.exit(f"  {cfg_path} holds no settings; it was not changed")

plugins = data.setdefault("plugins", {})
entries = plugins.setdefault("entries", {})
blackbox = entries.setdefault("blackbox", {})
no_explicit_snapshot_profile = "snapshot_sync" not in blackbox
# Idempotent for custom user edits, but migrate deprecated defaults that point
# at the user's shared DKG install or a retired graph.
legacy_dkg_urls = {"http://127.0.0.1:9200", "http://localhost:9200"}
legacy_graphs = {"0x37b1Fdfd134e2b17583bCBdD3034F91504cD9C70/agent-blackbox", "umanitek/blackbox-threats-staging", "umanitek/guardian-threats-staging", "umanitek/guardian-threats"}
legacy_peers = {"12D3KooWAuEHYTWbD3R3yPTcECCYZnrjHNpJmrUw5b4D5T3m5Kr3", "12D3KooWBY9jmNATMPv1DZcKbFas5RtjpkhT69pPwvkUBY2MMnDX", "12D3KooWQHQd1SNecrRxwceqPJkXS" + "K" + "EYn8vrV4QyJ2AfqeYwXz1E", "12D3KooWBJskzr2unXQG9mR3LRZFUJoxWr1PN6hTbyWyKndHXjZM"}
default_dkg_home = os.path.abspath(os.path.expanduser("~/.dkg"))
legacy_blackbox_dkg_home = os.path.abspath(os.path.expanduser("~/.hermes/blackbox/dkg"))
legacy_blackbox_dkg_bin = os.path.abspath(os.path.expanduser("~/.hermes/blackbox/dkg-cli/node_modules/.bin/dkg"))
added = []
current_dkg_url = str(blackbox.get("dkg_url") or blackbox.get("dkgUrl") or "").rstrip("/")
current_dkg_home = str(blackbox.get("dkg_home") or blackbox.get("dkgHome") or "").strip()
current_dkg_home_abs = os.path.abspath(os.path.expanduser(current_dkg_home)) if current_dkg_home else ""
target_dkg_home_abs = os.path.abspath(os.path.expanduser(dkg_home))
uses_shared_dkg_home = current_dkg_home_abs == default_dkg_home
uses_unpaired_shared_dkg_home = uses_shared_dkg_home and (not current_dkg_url or current_dkg_url in legacy_dkg_urls)
uses_legacy_blackbox_dkg_home = current_dkg_home_abs == legacy_blackbox_dkg_home
current_dkg_bin = str(blackbox.get("dkg_bin") or blackbox.get("dkgBin") or "").strip()
current_dkg_bin_abs = os.path.abspath(os.path.expanduser(current_dkg_bin)) if current_dkg_bin else ""
expected_managed_bin = (
    os.path.join(os.path.dirname(current_dkg_home_abs), "dkg", "node_modules", ".bin", "dkg")
    if current_dkg_home_abs else ""
)
uses_target_managed_home = current_dkg_home_abs == target_dkg_home_abs
uses_other_managed_checkout = bool(
    current_dkg_home_abs
    and os.path.basename(current_dkg_home_abs) == ".dkg"
    and current_dkg_home_abs != target_dkg_home_abs
    and current_dkg_bin_abs == expected_managed_bin
)
stale_configured_dkg_home = bool(current_dkg_home_abs) and not os.path.isdir(current_dkg_home_abs)
stale_configured_dkg_bin = bool(current_dkg_bin_abs) and not os.path.isfile(current_dkg_bin_abs)
rebind_managed_dkg = (
    uses_target_managed_home
    or uses_other_managed_checkout
    or stale_configured_dkg_home
    or stale_configured_dkg_bin
)
current_graph = str(blackbox.get("context_graph_id") or "")
if "dkg_url" not in blackbox or current_dkg_url in legacy_dkg_urls or uses_unpaired_shared_dkg_home or uses_legacy_blackbox_dkg_home or rebind_managed_dkg:
    blackbox["dkg_url"] = dkg_url.rstrip("/")
    added.append("dkg_url")
if "dkg_home" not in blackbox or not blackbox.get("dkg_home") or uses_unpaired_shared_dkg_home or uses_legacy_blackbox_dkg_home or rebind_managed_dkg:
    blackbox["dkg_home"] = dkg_home
    added.append("dkg_home")
if not current_dkg_bin or current_dkg_bin == "dkg" or current_dkg_bin_abs == legacy_blackbox_dkg_bin or rebind_managed_dkg:
    blackbox["dkg_bin"] = dkg_bin
    added.append("dkg_bin")
if current_graph in legacy_graphs:
    blackbox["context_graph_id"] = context_graph_id
    added.append("context_graph_id")
if not blackbox.get("graph_peer_id") or str(blackbox.get("graph_peer_id")) in legacy_peers:
    blackbox["graph_peer_id"] = graph_peer_id
    added.append("graph_peer_id")
# One graph (2026-10-16): community reports live in the verified graph's shared
# memory, so the separate community graph and its owner's peer id are dropped.
for key in ("community_graph_id", "community_graph_peer_id"):
    if blackbox.pop(key, None) is not None:
        added.append(f"{key} (removed)")
defaults = {
    "mode": "audit",
    "context_graph_id": context_graph_id,
    "graph_peer_id": graph_peer_id,
    "sync_interval": 3600,
    # Community sharing is OPT-IN (2026-10-16): off until the operator runs
    # `blackbox report --enable-sharing` or uses the dashboard toggle, which also
    # record the acceptance. The installer never records it. The daily cap is the
    # plugin's default bound (100 since 2026-10-12; 20 before): 0 used to mean
    # NO cap, and the plugin no longer accepts it (Refine R1).
    "report": False,
    "daily_report_limit": 100,
    "report_min_severity": "high",
    "block_severity": "critical",
    "dashboard_port": 9700,
    # Optional LLM reviewer — off until `blackbox setup-llm` fills it in.
    "llm": {"enabled": False, "provider": "", "model": "", "api_key": ""},
}
# Keep community protection and ordinary sync unless the installed plugin can
# admit a snapshot attempt; DKG authenticates cores before accepting any data.
if no_explicit_snapshot_profile:
    try:
        import runpy
        from pathlib import Path
        checkout = Path(repo_dir)
        plugin = checkout if (checkout / "plugin.yaml").is_file() else checkout / "plugins" / "blackbox"
        defaults.update(runpy.run_path(str(plugin / "setup" / "sync_defaults.py"))["defaults"](
            {**defaults, **blackbox}, os.environ.get("BLACKBOX_DKG_NETWORK", "mainnet-base")))
    except Exception:
        print("  Keeping ordinary sync: the compatible Core-cache default is not available.")
for k, v in defaults.items():
    if k not in blackbox:
        blackbox[k] = v
        added.append(k)
# KI-184: an opt-in backed by a sharing-consent record (R13) SURVIVES every
# re-run and upgrade. Only a pre-release opt-in — `report: true` with no consent
# record in force — is migrated off, because sharing without consent is invalid
# anyway. The product's own consent code decides (one implementation); if it
# cannot be imported the answer is "no consent" (fail closed = sharing off).
def _consent_in_force(checkout):
    try:
        if checkout and os.path.isfile(os.path.join(checkout, "plugin.yaml")):
            # Setup-only mode passes the plugin folder itself (a plugin-catalog install has no
            # checkout). Stock Hermes has its own `plugins` package, which would shadow ours, so
            # the plugin is loaded from its folder under a private name.
            import importlib, importlib.util
            spec = importlib.util.spec_from_file_location(
                "_installed_blackbox", os.path.join(checkout, "__init__.py"), submodule_search_locations=[checkout])
            package = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = package
            spec.loader.exec_module(package)
            return bool(importlib.import_module("_installed_blackbox.community.consent").in_force())
        if checkout:
            sys.path.insert(0, checkout)
        from plugins.blackbox.community import consent
        return bool(consent.in_force())
    except Exception:
        return False
if blackbox.get("report") is True and not _consent_in_force(repo_dir):
    blackbox["report"] = False
    added.append("report")
# Sharing is opt-in again (2026-10-16). The 2026-10-12 installers turned sharing
# on by default and wrote a `sharing_default` marker; the KI-184 rule above has
# already turned off every such install that never recorded an acceptance, and
# the marker now means nothing, so it is removed. An operator who opted in keeps
# sharing. The installer never turns sharing on.
if blackbox.pop("sharing_default", None) is not None:
    added.append("sharing_default (removed)")
# `daily_report_limit: 0` was the pre-R1 "no cap" and the plugin refuses it;
# 20 is what earlier installers wrote as the default (raised to 100 on
# 2026-10-12), so it moves with the default. Any other operator-chosen cap is kept.
if blackbox.get("daily_report_limit") in (0, "0", 20, "20"):
    blackbox["daily_report_limit"] = 100
    added.append("daily_report_limit")
# Written beside and renamed: opened in place the file is empty for a moment, and the running dashboard (or Hermes) read
# that as settings without Blackbox and wrote its own over them (an upgrade lost everything the person had set). The
# file's permission bits, and a link to it, are kept.
real_path = os.path.realpath(cfg_path)
new_path = f"{real_path}.blackbox-new-{os.getpid()}"
try:
    with open(new_path, "w", encoding="utf-8", opener=lambda name, flags: os.open(name, flags | os.O_EXCL, 0o600)) as f:
        if editor is not None:
            editor.dump(data, f)
        else:
            yaml.safe_dump(data, f, default_flow_style=False, sort_keys=False)
        f.flush()
        os.fsync(f.fileno())
    umask = os.umask(0)
    os.umask(umask)
    os.chmod(new_path, os.stat(real_path).st_mode & 0o7777 if os.path.exists(real_path) else 0o666 & ~umask)
    if os.path.exists(real_path):   # changed less than half a second ago: its writer may not be done
        time.sleep(min(0.5, max(0.0, 0.5 - (time.time() - os.stat(real_path).st_mtime))))
    if held() != seen:   # another program saved something since: edit_hermes_settings runs this again on what it holds now
        sys.exit(75)
    os.replace(new_path, real_path)
except BaseException:
    if os.path.exists(new_path):
        os.unlink(new_path)
    raise
if added:
    print("  configured: " + ", ".join(added))
else:
    print("  already configured — no changes")
PYEOF
    then
        ok "Config defaults written"   # the mode is chosen and reported next (configure_blackbox_mode)
    else
        edited=$?
        stop_if_settings_keep_changing "$edited" || true
        warn "Could not write config automatically. Run 'blackbox status' to verify configuration."
    fi
}

read_blackbox_mode() {
    "$VENV_DIR/bin/python" - "$HERMES_HOME/config.yaml" <<'PYEOF'
import sys, os
cfg_path = sys.argv[1]
try:
    try:
        import hermes_yaml as yaml  # Hermes 0.21.7+: YAML through ruamel (PyYAML left the host)
    except ImportError:
        import yaml  # older Hermes: PyYAML
except Exception:
    print("audit")
    sys.exit(0)
data = {}
if os.path.exists(cfg_path):
    with open(cfg_path) as f:
        data = yaml.safe_load(f) or {}
mode = (
    data.get("plugins", {})
    .get("entries", {})
    .get("blackbox", {})
    .get("mode", "audit")
)
mode = str(mode).lower()
print(mode if mode in ("audit", "block") else "audit")
PYEOF
}

# Writes plugins.entries.blackbox.mode and prints the mode now in force. $1 is the
# requested mode ("audit" or "block"); "" keeps the mode already saved (a first
# install, with nothing saved, gets audit).
write_blackbox_mode() {
    local mode="$1"
    edit_hermes_settings "$HERMES_HOME/config.yaml" "$mode" <<'PYEOF'
import io, sys, os, time
cfg_path, mode = sys.argv[1], sys.argv[2]
try:
    try:
        import hermes_yaml as yaml  # Hermes 0.21.7+: YAML through ruamel (PyYAML left the host)
    except ImportError:
        import yaml  # older Hermes: PyYAML
except Exception:
    print("  (no YAML library — could not save protection mode)", file=sys.stderr)
    sys.exit(1)
if mode not in ("audit", "block", ""):
    sys.exit(1)
os.makedirs(os.path.dirname(cfg_path), exist_ok=True)
# Comments kept, as in enable_and_configure (Hermes's round-trip editor when it ships one).
_roundtrip = getattr(yaml, "roundtrip_yaml", None)
editor = _roundtrip() if callable(_roundtrip) else None
def held():   # the file's bytes now; None: there is none
    try:
        with open(cfg_path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None
data, seen = {}, held()
if seen is not None:
    for attempt in range(30):   # empty: another program may be writing it anew this moment
        text = io.StringIO((seen or b"").decode("utf-8-sig"), newline=None).read()   # line ends as text mode reads them
        data = editor.load(text) if editor is not None else yaml.safe_load(text)
        if data is not None:
            break
        time.sleep(0.1)
        seen = held()
    if data is None:   # an empty file is not proof that nothing was in it: never written over
        sys.exit(f"  {cfg_path} holds no settings; it was not changed")
blackbox = data.setdefault("plugins", {}).setdefault("entries", {}).setdefault("blackbox", {})
saved = str(blackbox.get("mode") or "").lower()
blackbox["mode"] = mode or (saved if saved in ("audit", "block") else "audit")
blackbox.setdefault("block_severity", "critical")
# Written beside and renamed: opened in place the file is empty for a moment, and the running dashboard (or Hermes) read
# that as settings without Blackbox and wrote its own over them (an upgrade lost everything the person had set). The
# file's permission bits, and a link to it, are kept.
real_path = os.path.realpath(cfg_path)
new_path = f"{real_path}.blackbox-new-{os.getpid()}"
try:
    with open(new_path, "w", encoding="utf-8", opener=lambda name, flags: os.open(name, flags | os.O_EXCL, 0o600)) as f:
        if editor is not None:
            editor.dump(data, f)
        else:
            yaml.safe_dump(data, f, default_flow_style=False, sort_keys=False)
        f.flush()
        os.fsync(f.fileno())
    umask = os.umask(0)
    os.umask(umask)
    os.chmod(new_path, os.stat(real_path).st_mode & 0o7777 if os.path.exists(real_path) else 0o666 & ~umask)
    if os.path.exists(real_path):   # changed less than half a second ago: its writer may not be done
        time.sleep(min(0.5, max(0.0, 0.5 - (time.time() - os.stat(real_path).st_mtime))))
    if held() != seen:   # another program saved something since: edit_hermes_settings runs this again on what it holds now
        sys.exit(75)
    os.replace(new_path, real_path)
except BaseException:
    if os.path.exists(new_path):
        os.unlink(new_path)
    raise
print(blackbox["mode"])
PYEOF
}

# Audit is the default (it records, never stops anything). With a terminal, the operator is asked
# once, plainly, whether to block instead (2026-11-19, product decision: keep audit, ask at setup). No answer,
# no terminal, or anything but yes keeps audit. BLACKBOX_MODE set by a script is never asked over.
BLACKBOX_MODE_PROMPT_SECONDS="${BLACKBOX_MODE_PROMPT_SECONDS:-30}"
ask_block_mode() {
    local answer=""
    if ! { exec 9<>/dev/tty; } 2>/dev/null; then
        return 1
    fi
    step "Audit mode records what your agents do and flags threats, but never stops them."
    step "Block mode stops the dangerous ones: protected files (~/.ssh, .env, keys), malicious packages,"
    step "and secrets leaving this machine. Change it any time in the dashboard's settings."
    printf "Turn on Block mode now? [y/N] (no in %ss) " "$BLACKBOX_MODE_PROMPT_SECONDS" >&9
    IFS= read -r -t "$BLACKBOX_MODE_PROMPT_SECONDS" answer <&9 || answer=""
    printf '\n' >&9
    exec 9>&-
    case "$answer" in
        y|Y|yes|YES|Yes) return 0 ;;
        *) return 1 ;;
    esac
}

configure_blackbox_mode() {
    heading "Blackbox mode"
    # An explicit BLACKBOX_MODE wins. Otherwise a re-run keeps the mode the operator
    # saved — an upgrade must never turn blocking off — and a first install starts in
    # audit. (Every re-run used to write audit, so upgrading switched block off.)
    local requested
    requested="$(printf '%s' "${BLACKBOX_MODE:-}" | tr '[:upper:]' '[:lower:]')"
    case "$requested" in audit|block) ;; *) requested="" ;; esac
    BLACKBOX_SELECTED_MODE="$(write_blackbox_mode "$requested")" || stop_if_settings_keep_changing $?
    if [ -z "$requested" ] && [ "$BLACKBOX_SELECTED_MODE" = audit ] && ask_block_mode; then
        BLACKBOX_SELECTED_MODE="$(write_blackbox_mode block)" || stop_if_settings_keep_changing $?
    fi
    if [ -n "$BLACKBOX_SELECTED_MODE" ]; then
        ok "Blackbox runs in $BLACKBOX_SELECTED_MODE mode"
    else
        BLACKBOX_SELECTED_MODE="audit"
        warn "Could not save Blackbox mode. Set plugins.entries.blackbox.mode in config.yaml."
    fi
}

# ── Protect agents (best-effort, non-fatal) ─────────────────────────────────
# Blackbox protects the Hermes home this installer set up ($HERMES_HOME). Every
# other Hermes profile or OpenClaw workspace is its own trust and credential
# boundary, so Blackbox joins them only with the operator's yes (Hermes catalog
# review, KI-429 / LES-067: never a silent default). That yes is asked ONCE
# (product decision, 2026-11-19: "every new profile and every new instance, automatically"):
# protect every agent here now AND every one added later (`auto_attach: true`, kept
# by the dashboard's sweep within a minute of a new agent appearing). Enter is yes, and on
# a new install so is no answer in time — the question is on screen; no terminal at all (a
# script) asks nothing and protects only $HERMES_HOME. BLACKBOX_AUTO_ATTACH=1/0 answers it
# for scripts and for `blackbox setup` (Hermes Desktop's switch). An earlier answer, yes or no,
# is kept on a re-run (BB-458: only a yes was, so an upgrade nobody watched turned a no into a
# yes); with none saved, an upgrade nobody answers changes nothing. BLACKBOX_ATTACH_ALL=1 still protects every agent here now, once.
BLACKBOX_AUTO_ATTACH_PROMPT_SECONDS="${BLACKBOX_AUTO_ATTACH_PROMPT_SECONDS:-30}"

# Blackbox's settings that another program lost from config.yaml (deleted, or made anew without them) go back from the copy
# the engine keeps, by the engine's own rule, before anything here writes Blackbox into that file: the line `hermes plugins
# enable` adds makes them count as not lost, and the defaults written next replaced them and the copy (Block became Audit).
# A copy that is there and can not be put back ends the install, for the same reason.
put_back_lost_settings() {
    local script="${BLACKBOX_PLUGIN_DIR:-${REPO_DIR:-}/plugins/blackbox}/attach/entry_watch/before_start.py"
    [ -f "$BLACKBOX_HOME/settings-snapshot.json" ] && [ -f "$script" ] || return 0
    HERMES_HOME="$HERMES_HOME" BLACKBOX_HOME="$BLACKBOX_HOME" own_settings_write "$VENV_DIR/bin/python" \
        -X pycache_prefix="$BLACKBOX_HOME/pycache" -P "$script" --settings "$HERMES_HOME/config.yaml" </dev/null && return 0
    # Nothing was lost when the file, parsed, holds Blackbox's section or names it in plugins.enabled (the engine's rule);
    # the word alone proves nothing: it can be in a comment. No answer stops the install too.
    "$VENV_DIR/bin/python" - "$HERMES_HOME/config.yaml" <<'PYEOF' 2>/dev/null && return 0
import sys
try:
    import hermes_yaml as yaml  # Hermes 0.21.7+
except ImportError:
    import yaml
with open(sys.argv[1], encoding="utf-8-sig") as f:
    plugins = yaml.safe_load(f)["plugins"]
entry, enabled = (plugins.get("entries") or {}).get("blackbox"), plugins.get("enabled")
raise SystemExit(0 if (isinstance(entry, dict) and entry) or (isinstance(enabled, list) and "blackbox" in enabled) else 1)
PYEOF
    err "Blackbox's settings are gone from $HERMES_HOME/config.yaml and could not be put back, so nothing was written there."
    step "A copy of them is kept in $BLACKBOX_HOME/settings-snapshot.json. Run this installer again."
    exit 1
}

# Blackbox's own settings in config.yaml, before this run writes any, prove an earlier install that left no other trace
# (blackbox_was_installed): 1.2.0 to 1.5.0 kept no list of what they installed, and may have had no node. WHY it matters:
# there no `auto_attach` line meant off, so silence must not turn it on (ask_protect_every_agent). `allow_tool_override`
# is Hermes's own line, written when the plugin is enabled.
note_earlier_settings() {
    if "$VENV_DIR/bin/python" - "$HERMES_HOME/config.yaml" <<'PYEOF' 2>/dev/null
import sys
try:
    import hermes_yaml as yaml  # Hermes 0.21.7+
except ImportError:
    import yaml
with open(sys.argv[1], encoding="utf-8-sig") as f:
    entry = yaml.safe_load(f)["plugins"]["entries"]["blackbox"]
raise SystemExit(0 if set(entry) - {"allow_tool_override"} else 1)
PYEOF
    then
        BLACKBOX_NEW_INSTALL=false
    fi
}

# Prints the saved plugins.entries.blackbox.auto_attach: "true", "false", "" (no answer saved)
# or "unreadable" (the file is there and can not be read whole). Read only: the one writer is `blackbox attach --auto / --no-auto` (shared with Windows and setup).
saved_auto_attach() {
    "$VENV_DIR/bin/python" - "$HERMES_HOME/config.yaml" <<'PYEOF'
import sys
try:
    try:
        import hermes_yaml as yaml  # Hermes 0.21.7+
    except ImportError:
        import yaml
    with open(sys.argv[1], encoding="utf-8-sig") as f:
        data = yaml.safe_load(f)
    entry = ((data.get("plugins") or {}).get("entries") or {}).get("blackbox") or {}
    saved = entry.get("auto_attach")
except FileNotFoundError:
    saved = None
except Exception:
    print("unreadable")
    raise SystemExit(0)
if saved is not None:
    print("true" if str(saved).strip().lower() in ("1", "true", "yes", "on") else "false")
PYEOF
}

# 0 = protect every agent, now and later; 1 = the person said no; 2 = nobody answered.
ask_protect_every_agent() {
    local answer="" silence="no change"
    [ "${BLACKBOX_NEW_INSTALL:-}" != true ] || silence=yes
    if ! { exec 9<>/dev/tty; } 2>/dev/null; then
        return 2
    fi
    step "Each Hermes profile and OpenClaw workspace is a separate agent. Blackbox can protect"
    step "all of them — the ones on this machine now and every one you add later — with the"
    step "same rules and settings, each one's findings labelled on the dashboard."
    printf "Protect every agent, now and later, automatically? [Y/n] (%s in %ss) " "$silence" "$BLACKBOX_AUTO_ATTACH_PROMPT_SECONDS" >&9
    IFS= read -r -t "$BLACKBOX_AUTO_ATTACH_PROMPT_SECONDS" answer <&9 || answer="$silence"
    printf '\n' >&9
    exec 9>&-
    case "$answer" in
        n|N|no|NO|No) return 1 ;;
        "no change") return 2 ;;
        *) return 0 ;;
    esac
}

# "true", "false" or "" (ask): the answer BLACKBOX_AUTO_ATTACH or a saved one gives.
auto_attach_answer() {
    case "$(printf '%s' "${BLACKBOX_AUTO_ATTACH:-}" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes|on) echo true; return 0 ;;
        0|false|no|off) echo false; return 0 ;;
    esac
    case "$(saved_auto_attach 2>/dev/null || echo unreadable)" in
        true) echo true ;;
        "") ;;
        *) echo false ;;   # a saved no; or it could not be told, and then nothing is decided for the person
    esac
}

attach_all_agents() {
    heading "Protecting your agents"
    step "Protecting the Hermes home at $HERMES_HOME (blackbox attach) ..."
    # --leave-switched-off here too: nobody was asked, so one the person switched off stays off (BB-459).
    if own_settings_write "$HERMES_BIN" blackbox attach "$HERMES_HOME" --leave-switched-off; then
        ok "Checked $HERMES_HOME: the lines above say whether it is protected"
    else
        warn "Could not protect $HERMES_HOME (this is non-fatal)."
        step "Re-run anytime with:  blackbox attach $HERMES_HOME"
    fi
    local every asked=0
    every="$(auto_attach_answer)"
    if [ -z "$every" ]; then
        ask_protect_every_agent || asked=$?
        if [ "$asked" -eq 0 ]; then every=true; else every=false; fi
        # A no is saved, so no later run asks again and takes silence for a yes (BB-458).
        [ "$asked" -ne 1 ] || own_settings_write "$HERMES_BIN" blackbox attach --no-auto || warn "Your answer could not be saved; the next run of this installer asks again."
    fi
    if [ "$every" = true ]; then
        step "Protecting every agent here, now and later (Hermes profiles, OpenClaw workspaces and coding agents like Claude Code) ..."
        # --leave-switched-off: this run is automatic (a saved answer, a variable, or a silence read as yes), so a
        # coding agent the person switched off stays off; their own `blackbox attach --all` protects it again (BB-171).
        if own_settings_write "$HERMES_BIN" blackbox attach --all --auto --leave-switched-off; then
            ok "Every agent you add later is protected automatically (switch: dashboard Settings → Agents)"
        else
            warn "Could not protect every agent (this is non-fatal). Turn it on in the dashboard: Settings → Agents."
        fi
        return 0
    fi
    case "$(printf '%s' "${BLACKBOX_ATTACH_ALL:-}" | tr '[:upper:]' '[:lower:]')" in
        1|true|yes)
            step "BLACKBOX_ATTACH_ALL is set: protecting every Hermes home + OpenClaw workspace found ..."
            own_settings_write "$HERMES_BIN" blackbox attach --all --leave-switched-off || warn "Could not protect every agent (this is non-fatal)."
            return 0 ;;
    esac
    # Answered no, now or before (or nobody answered): change nothing more.
    step "Other agents stay unprotected until you switch them on (dashboard: Connected agents)."
    step "Protect every agent, now and later:  blackbox attach --all --auto   (or dashboard: Settings → Agents)"
}

# ── Optional: configure the LLM prompt-injection reviewer ───────────────────
# Under `curl | bash` the script's stdin is the pipe, so prompts use /dev/tty.
# Reuse existing LLM config when present. If none exists, skip cleanly: the
# threat-graph ruleset is the protection baseline, and the LLM reviewer is an
# optional local-only extra that can be configured later.
setup_llm() {
    heading "LLM reviewer"
    local args=()
    [ -n "$BLACKBOX_LLM_PROVIDER" ] && args+=(--provider "$BLACKBOX_LLM_PROVIDER")
    [ -n "$BLACKBOX_LLM_MODEL" ] && args+=(--model "$BLACKBOX_LLM_MODEL")
    if [ -n "$BLACKBOX_LLM_API_KEY" ]; then
        # The key travels in the environment: a command-line argument is visible
        # to every program on the machine (ps) while setup-llm runs (KI-371).
        args+=(--key-source new)
    elif [ -n "$BLACKBOX_LLM_KEY_SOURCE" ]; then
        args+=(--key-source "$BLACKBOX_LLM_KEY_SOURCE")
    fi

    if [ "${#args[@]}" -gt 0 ]; then
        step "Using BLACKBOX_LLM_* settings."
        if BLACKBOX_LLM_API_KEY="$BLACKBOX_LLM_API_KEY" own_settings_write "$HERMES_BIN" blackbox setup-llm "${args[@]}"; then
            ok "LLM reviewer configured"
        else
            warn "LLM reviewer setup failed from BLACKBOX_LLM_* values."
            step "Check BLACKBOX_LLM_PROVIDER, BLACKBOX_LLM_MODEL, and BLACKBOX_LLM_API_KEY, then re-run."
        fi
        return 0
    fi

    step "Trying existing Blackbox or Hermes LLM config."
    if own_settings_write "$HERMES_BIN" blackbox setup-llm --auto; then
        ok "LLM reviewer ready"
    else
        step "LLM reviewer not configured; this is optional and can be set up later:"
        step "  blackbox setup-llm"
    fi
}

# ── The dashboard's supervisor (KI-455) ─────────────────────────────────────
# Once a service runs the dashboard (systemd unit, or a LOADED LaunchAgent), it is started
# and restarted only through that service (LES-063). An update once launched its own copy
# beside the unit: the copy stopped the unit's dashboard, `enable --now` then started the
# unit again, the unit's dashboard replaced the copy, and the final check caught it mid-start
# and rolled a healthy update back (bb-install-1022b, 2026-10-27).
BLACKBOX_DASHBOARD_LAUNCHD_LABEL=ai.umanitek.blackbox-dashboard
# A dashboard (re)start takes 5-15 s, longer on a 2-CPU machine while the node syncs: the
# final check waits this long for an answer before calling it broken (LES-011 — still
# starting is not broken).
BLACKBOX_DASHBOARD_ANSWER_WAIT_SECONDS="${BLACKBOX_DASHBOARD_ANSWER_WAIT_SECONDS:-60}"
# Set by start_dashboard when the service must restart the dashboard (new code, or not
# answering); register_dashboard_service does it once the unit itself is current.
BLACKBOX_DASHBOARD_RESTART_PENDING=false
# Set by start_dashboard when it left the dashboard to the systemd unit register_dashboard_service
# writes (BB-LINUX-093): a unit that then fails to start falls back to the installer's one copy.
BLACKBOX_DASHBOARD_UNIT_OWNS=false

# Prints who runs the dashboard: systemd | systemd-user | launchd, or nothing (no service:
# the installer launches it). A LaunchAgent counts only while loaded — one registered "for
# the next login" does not run the dashboard yet.
blackbox_dashboard_supervisor() {
    if command -v systemctl >/dev/null 2>&1; then
        if [ -f "$BLACKBOX_SYSTEMD_DIR/blackbox-dashboard.service" ] &&
            systemctl is-enabled --quiet blackbox-dashboard 2>/dev/null; then
            echo systemd
            return 0
        fi
        if [ -f "$HOME/.config/systemd/user/blackbox-dashboard.service" ] &&
            systemctl --user is-enabled --quiet blackbox-dashboard 2>/dev/null; then
            echo systemd-user
            return 0
        fi
    fi
    if [ "$(uname -s 2>/dev/null)" = Darwin ] && command -v launchctl >/dev/null 2>&1 &&
        launchctl print "gui/$(id -u)/$BLACKBOX_DASHBOARD_LAUNCHD_LABEL" >/dev/null 2>&1; then
        echo launchd
    fi
    return 0
}

# Waits (at most BLACKBOX_LAUNCHD_GONE_TRIES seconds) until launchd no longer knows TARGET.
BLACKBOX_LAUNCHD_GONE_TRIES=10
blackbox_launchd_wait_gone() {
    local target="$1" tries=0
    while launchctl print "$target" >/dev/null 2>&1 && [ "$tries" -lt "$BLACKBOX_LAUNCHD_GONE_TRIES" ]; do
        sleep 1
        tries=$((tries + 1))
    done
    return 0
}

# `blackbox_launchd_reload LABEL` — make launchd re-read the LaunchAgent LABEL from its plist
# file (rewritten, or restored by a rollback) and start it: bootout, wait until launchd has let
# go, bootstrap, once more after a second if launchd still refused. bootout returns before the
# service has gone; a bootstrap then fails ("5: Input/output error") and leaves it unloaded
# (LES-086, KI-513). One implementation for every Blackbox LaunchAgent.
blackbox_launchd_reload() {
    local label="$1" target plist
    target="gui/$(id -u)/$label"
    plist="$HOME/Library/LaunchAgents/$label.plist"
    launchctl bootout "$target" 2>/dev/null || true
    blackbox_launchd_wait_gone "$target"
    launchctl bootstrap "gui/$(id -u)" "$plist" || {
        sleep 1
        launchctl bootstrap "gui/$(id -u)" "$plist"
    }
}

# `blackbox_dashboard_control restart|reload <supervisor>` — restart the dashboard through its
# service; `reload` first makes the service re-read its (rewritten or restored) definition.
blackbox_dashboard_control() {
    local action="$1" supervisor="$2" target
    local -a systemctl_cmd=(systemctl)
    case "$supervisor" in
        systemd | systemd-user)
            [ "$supervisor" = systemd-user ] && systemctl_cmd+=(--user)
            if [ "$action" = reload ]; then "${systemctl_cmd[@]}" daemon-reload || return 1; fi
            "${systemctl_cmd[@]}" restart blackbox-dashboard
            ;;
        launchd)
            target="gui/$(id -u)/$BLACKBOX_DASHBOARD_LAUNCHD_LABEL"
            if [ "$action" = reload ]; then
                blackbox_launchd_reload "$BLACKBOX_DASHBOARD_LAUNCHD_LABEL"
            else
                launchctl kickstart -k "$target"
            fi
            ;;
        *) return 1 ;;
    esac
}

# The dashboard's session token, as Blackbox's own programs read it (kernel/session_token: the key file the running
# dashboard writes in Blackbox's home, owner-only); "" when there is none (an engine older than the read gate) or the
# file does not hold exactly one token (secrets.token_urlsafe: letters, digits, - and _). WHY so strict: the token goes
# into a curl config line, where a quote or a new line could add curl options. Read again on every ask: a restarted
# dashboard writes a new one.
BLACKBOX_DASHBOARD_KEY_FILE="dashboard-change.key"
blackbox_dashboard_token() {
    local file="$BLACKBOX_HOME/$BLACKBOX_DASHBOARD_KEY_FILE" token="" extra=""
    [ -f "$file" ] && [ ! -L "$file" ] || return 0
    { IFS= read -r token && IFS= read -r extra; } <"$file" 2>/dev/null || true
    token="${token#$'\xef\xbb\xbf'}"
    token="${token%$'\r'}"
    case "$token" in ""|*[!A-Za-z0-9_-]*) return 0 ;; esac
    [ -z "$extra" ] || return 0
    printf '%s' "$token"
}

# GET PATH from the dashboard at URL (ending in /) with its session token (every /api read but a few needs it since
# the read gate, BB-119), on stdout. WHY the token goes in on stdin (curl --config -, written by the shell's own
# printf): an argument would show in the process list, which a sandboxed agent can read. No token (an engine older
# than the gate): asked without one, as before.
blackbox_dashboard_read() {
    local url="${1%/}$2" token
    token="$(blackbox_dashboard_token)"
    if [ -n "$token" ]; then
        printf 'header = "X-Blackbox-Token: %s"\n' "$token" | curl -fsS --max-time 10 --config - "$url" 2>/dev/null
    else
        curl -fsS --max-time 10 "$url" 2>/dev/null
    fi
}

# Whether the dashboard at URL (ending in /) runs the Blackbox code installed now: its own report of the code it
# loaded against the code on disk (GET /api/protection/running-code, kernel/code_identity, BB-112), read with the
# session token (BB-119). A dashboard that does not answer, refuses the read, or is too old to have the route, is not.
blackbox_dashboard_code_current() {
    blackbox_dashboard_read "$1" /api/protection/running-code | grep -Eq '"current" *: *true'
}

# Whether the dashboard at URL runs the code just installed, restarting it once through its service when it does
# not (an upgrade that wrote new code under a running dashboard, BB-112), waiting WAIT seconds for the new one.
# Fails when it still runs other code: the install then says so and is not kept.
blackbox_dashboard_runs_installed_code() {
    local url="$1" wait="$2" supervisor waited=0
    blackbox_dashboard_code_current "$url" && return 0
    supervisor="$(blackbox_dashboard_supervisor)"
    [ -n "$supervisor" ] || return 1
    blackbox_dashboard_control restart "$supervisor" >/dev/null 2>&1 || return 1
    while [ "$waited" -lt "$wait" ]; do
        sleep 2
        waited=$((waited + 2))
        blackbox_dashboard_code_current "$url" && return 0
    done
    return 1
}

# Whether the dashboard at URL answers within WAIT seconds (polled every 2 s).
blackbox_dashboard_answers_within() {
    local url="$1" wait="$2" waited=0
    while true; do
        curl -fsS --max-time 10 "$url" >/dev/null 2>&1 && return 0
        [ "$waited" -ge "$wait" ] && return 1
        sleep 2
        waited=$((waited + 2))
    done
}

start_dashboard() {
    case "$BLACKBOX_AUTO_DASHBOARD" in
        0|false|never|no)
            step "Dashboard auto-start disabled (BLACKBOX_AUTO_DASHBOARD=$BLACKBOX_AUTO_DASHBOARD)."
            return 0
            ;;
    esac

    heading "Starting Blackbox dashboard"
    local port="${BLACKBOX_DASHBOARD_PORT:-9700}"
    local url="http://127.0.0.1:$port"
    local log_dir="$HERMES_HOME/logs"
    local log_file="$log_dir/blackbox-dashboard-install.log"
    mkdir -p "$log_dir"

    # The code revision the running dashboard was started from (KI-300): a
    # dashboard keeps the code it loaded, so after an update the installer must
    # launch it again — `blackbox dashboard` replaces the one on its port.
    local revision_file="$HERMES_HOME/blackbox/.dashboard-revision"
    local revision="${BLACKBOX_REVISION:-}"
    if [ -z "$revision" ] && [ -n "$REPO_DIR" ] && git -C "$REPO_DIR" rev-parse -q --verify HEAD >/dev/null 2>&1; then
        revision="$(git -C "$REPO_DIR" rev-parse HEAD)"
    fi
    local supervisor
    supervisor="$(blackbox_dashboard_supervisor)"
    if command -v curl >/dev/null 2>&1 && curl -fsS "$url/" >/dev/null 2>&1; then
        if [ -z "$revision" ] || [ "$(cat "$revision_file" 2>/dev/null)" = "$revision" ]; then
            ok "Dashboard already running at $url"
            return 0
        fi
        step "Blackbox was updated: restarting the dashboard so the new code runs"
    fi

    # A service runs the dashboard: it restarts it once its own definition is current
    # (register_dashboard_service) — never a second copy launched beside it (KI-455).
    if [ -n "$supervisor" ]; then
        step "The dashboard runs under its $supervisor service; it is restarted through it below."
        BLACKBOX_DASHBOARD_RESTART_PENDING=true
        if [ -n "$revision" ]; then
            mkdir -p "$(dirname "$revision_file")" && printf '%s\n' "$revision" > "$revision_file"
        fi
        return 0
    fi

    # Linux with a systemd manager that answers: register_dashboard_service writes the unit and starts
    # it right after this, so the dashboard runs ONLY as that unit (BB-LINUX-093). A copy launched here
    # held the port, the unit crash-looped on address-in-use, each unit process was dumpable while it
    # lived, and environment.d never reached the dashboard that served.
    if [ "$(uname -s)" = Linux ] && linux_dashboard_unit_possible; then
        step "The dashboard will run under its systemd service; it is started through it below."
        BLACKBOX_DASHBOARD_RESTART_PENDING=true
        BLACKBOX_DASHBOARD_UNIT_OWNS=true
        if [ -n "$revision" ]; then
            mkdir -p "$(dirname "$revision_file")" && printf '%s\n' "$revision" > "$revision_file"
        fi
        return 0
    fi

    step "Launching: blackbox dashboard"
    run_detached "$log_file" "$HERMES_BIN" blackbox dashboard
    sleep 2
    if [ -n "$revision" ]; then
        mkdir -p "$(dirname "$revision_file")" && printf '%s\n' "$revision" > "$revision_file"
    fi

    if command -v curl >/dev/null 2>&1 && ! curl -fsS "$url/" >/dev/null 2>&1; then
        warn "Dashboard process started, but $url did not respond yet."
        step "Log: $log_file"
        return 0
    fi
    ok "Dashboard running at $url"
    step "Log: $log_file"
}

# Community sharing is OPT-IN (2026-10-16): every summary says it is off unless
# the operator turned it on, what would be sent, and the one command that turns it on.
print_sharing_notice() {
    cat <<'EOF'

  Community sharing is OFF unless you turn it on (it is opt-in). When on, and
  your agent meets a threat already listed in the verified threat graph, this
  node shares a privacy-safe statement (the threat's identifier and type, the
  tool that met it, blocked or flagged, and what the threat targets; never
  prompts, commands, file paths or files) with the Blackbox community, in that
  graph's shared memory, where Umanitek's curators review it.
  Turn it on (this records your agreement to the reporter terms):

      blackbox report --enable-sharing         (or the dashboard's sharing toggle)
EOF
}

# ── What protects THIS machine, said per operating system ─────────────────────
# Every line is either checked in this run (verify_install: Hermes loads the plugin, the node and
# the dashboard answer) or part of the plugin itself on every system; a macOS-only protection is
# never implied on Linux. Today only macOS has platform code for the root helper, the kernel
# sandbox and Network Shield's enforcement (per-OS structure, 2026-11-21): elsewhere each is said
# to be not available yet, by name.
BLACKBOX_NOT_YET="not available on this OS yet"
protection_summary() {
    local os_name dashboard="running (checked above)"
    case "$BLACKBOX_AUTO_DASHBOARD" in
        0|false|never|no) dashboard="installed, not started (start it: blackbox dashboard)" ;;
    esac
    case "$OS" in
        macos) os_name="macOS" ;;
        linux) os_name="Linux" ;;
        *) os_name="$OS" ;;
    esac
    echo ""
    echo "  Protection on this machine ($os_name):"
    echo "    Agent hooks (every tool call checked):   on — Hermes loads Blackbox (checked above)"
    echo "    Threat detection + dependency checks:    on"
    echo "    Dashboard + agent tracking:              $dashboard"
    if [ "$BLACKBOX_BOOT_SERVICES" = none ]; then
        echo "    Start at boot (node, dashboard):         not set up — no running systemd (start them as shown above)"
    fi
    if [ "$OS" != macos ] && [ "$OS" != linux ]; then
        echo "    Root system-protection helper:           $BLACKBOX_NOT_YET"
        echo "    Kernel sandbox for agents:               $BLACKBOX_NOT_YET"
        echo "    Network Shield enforcement (DNS, firewall): $BLACKBOX_NOT_YET"
        return 0
    fi
    if [ "$OS" = linux ]; then
        linux_protection_summary
        return 0
    fi
    case "$BLACKBOX_SYSTEM_PROTECTION_STATE" in
        installed) echo "    Root system-protection helper:           installed" ;;
        kept) echo "    Root system-protection helper:           the one you had (this update did not replace it: run the installer again)" ;;
        missing) echo "    Root system-protection helper:           not installed (this update could not add it: run the installer again)" ;;
        *) echo "    Root system-protection helper:           not installed" ;;
    esac
    echo "    Kernel sandbox for agents:               available — choose agents in the dashboard's File Shield"
    case "$BLACKBOX_SYSTEM_PROTECTION_STATE" in
        installed|kept) echo "    Network Shield enforcement (DNS, firewall): available — switch on DNS Shield and the Threat Firewall" ;;
        *) echo "    Network Shield enforcement (DNS, firewall): needs the helper above" ;;
    esac
}

# Linux's lines, from what the machine says NOW (never from what this run hoped): the helper is
# running when systemd reports its unit active; the agent sandbox is available when its launcher
# (installed with the helper) proves namespaces work here (`blackbox-sandbox probe`).
linux_protection_summary() {
    local helper network
    if systemctl is-active --quiet blackbox-netd.service 2>/dev/null; then
        helper="installed and running"
        network="available — switch on DNS Shield and the Threat Firewall"
    else
        case "$BLACKBOX_SYSTEM_PROTECTION_STATE" in
            installed|kept) helper="installed, but systemd does not show it running (journalctl -u blackbox-netd)" ;;
            missing) helper="not installed (this update could not add it: run the installer again)" ;;
            *) helper="not installed" ;;
        esac
        network="needs the helper above"
    fi
    echo "    Root system-protection helper:           $helper"
    echo "    Kernel sandbox for agents:               $(linux_sandbox_summary)"
    echo "    Network Shield enforcement (DNS, firewall): $network"
}

BLACKBOX_SANDBOX_LAUNCHER="${BLACKBOX_SANDBOX_LAUNCHER:-/usr/local/libexec/blackbox/blackbox-sandbox}"

# The agent sandbox's line on Linux (KI-671: it said "not available on this OS yet" right after the
# launcher was installed).
linux_sandbox_summary() {
    local probe why
    if [ ! -x "$BLACKBOX_SANDBOX_LAUNCHER" ]; then
        echo "not installed — your agents run with Blackbox's hooks only (the sandbox comes with the system protection helper)"
        return 0
    fi
    probe="$("$BLACKBOX_SANDBOX_LAUNCHER" probe 2>/dev/null)"
    case "$probe" in
        *'"userns":true'*) echo "on — your agents start inside it (turn it off per agent in File Shield)" ;;
        *)
            why="$(printf '%s' "$probe" | sed -n 's/.*"why":"\([^"]*\)".*/\1/p')"
            echo "not available here: ${why:-its launcher could not check this machine} (the hooks still protect your files)" ;;
    esac
}

# ── Guided next steps (short — everything above already ran) ─────────────────
# Printed only after the final check passed and the install was kept: an install that is not
# complete never reaches here (it is rolled back), so there is one outcome to describe.
next_steps() {
    local docs_url="${REPO_URL%.git}"
    local path_note=""
    local mode="${BLACKBOX_SELECTED_MODE:-$(read_blackbox_mode 2>/dev/null || echo audit)}"
    local store_note="$(blackbox_store_description)"
    local graph_note="  Threat graph: the first sync runs in the background (about 30 minutes);
                the dashboard shows its progress."
    case ":$PATH:" in
        *":$HOME/.local/bin:"*) : ;;
        *) path_note=$'\n  First reload your shell so `blackbox` is on PATH:  exec $SHELL -l' ;;
    esac
    if [ "$BLACKBOX_THREAT_GRAPH_INCOMPLETE" = true ]; then
        graph_note="  Threat graph: not set up (--skip-dkg). Run the installer without it to add the DKG node."
    fi
    heading "Blackbox is ready ($mode mode)."
    cat <<EOF
${path_note}
  Dashboard:  http://127.0.0.1:${BLACKBOX_DASHBOARD_PORT:-9700}
  DKG node:   $BLACKBOX_DKG_DAEMON_URL
  DKG home:   $BLACKBOX_DKG_HOME
  DKG CLI:    $BLACKBOX_DKG_BIN
  Store:      $store_note
${graph_note}
  Docs:        $docs_url
EOF
    protection_summary
    print_sharing_notice
    unprotected_agents_notice
    restart_agents_notice
    echo ""
}

# On every upgrade: an agent opened while the files were replaced may run without Blackbox until it is started again.
restart_agents_notice() {
    [ "$BLACKBOX_UPGRADE" = true ] || return 0
    echo "  Close every agent you opened during this upgrade, Hermes too, and start it again: until then Blackbox may not protect it."
}

# The coding agents found here that Blackbox does not protect yet, named in the install's last lines with the one command
# that protects them (kernel.agent_hosts.not_protected, the same words as `blackbox status`). WHY (decided with LES-067 /
# KI-429): with no terminal to ask on, an install protects no other agent without a yes; it must not leave that silent.
unprotected_agents_notice() {
    [ -n "${HERMES_BIN:-}" ] && [ -x "$HERMES_BIN" ] || return 0
    "$HERMES_BIN" blackbox status --unprotected 2>/dev/null || true
}

# ── The agent's AI model (2026-11-19) ───────────────────────────────────────
# A fresh Hermes has no AI model: the agent cannot chat, so no prompt ever reaches Blackbox to
# check — a new user's "the test does nothing". The dashboard asks Hermes (GET /api/agent-model,
# the one answer every surface uses) and connects one in its "Connect your agent to an AI model"
# panel; the install ends by pointing there. Nothing here changes the install: it is already
# committed, and an unclear answer says nothing (LES-011).
BLACKBOX_MODEL_STATE_WAIT_SECONDS="${BLACKBOX_MODEL_STATE_WAIT_SECONDS:-40}"
BLACKBOX_MODEL_PROMPT_SECONDS="${BLACKBOX_MODEL_PROMPT_SECONDS:-60}"
agent_model_state_from_dashboard() {   # prints ready | missing | unknown
    local url="http://127.0.0.1:${BLACKBOX_DASHBOARD_PORT:-9700}/api/agent-model" body="" waited=0
    while [ "$waited" -lt "$BLACKBOX_MODEL_STATE_WAIT_SECONDS" ]; do
        body="$(curl -fsS --max-time 5 "$url" 2>/dev/null || true)"
        case "$body" in
            *'"state":"ready"'*) echo ready; return 0 ;;
            *'"state":"missing"'*) echo missing; return 0 ;;
        esac
        sleep 2
        waited=$((waited + 2))
    done
    echo unknown
}

open_in_browser() {   # a desktop's browser only; a server or SSH session has none to open
    case "$(uname -s)" in
        Darwin) open "$1" >/dev/null 2>&1 ;;
        *) [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && command -v xdg-open >/dev/null 2>&1 && xdg-open "$1" >/dev/null 2>&1 ;;
    esac
}

offer_model_connect() {
    local url="http://127.0.0.1:${BLACKBOX_DASHBOARD_PORT:-9700}/" answer=""
    [ "$BLACKBOX_INSTALL_INCOMPLETE" = true ] && return 0
    hermes_is_engine_runtime && return 0   # Blackbox's own runtime: not an agent anyone chats with
    [ "$(agent_model_state_from_dashboard)" = missing ] || return 0
    heading "Hermes has no AI model connected yet"
    cat <<MODELNOTE
  If you use Hermes as your agent, connect it to an AI model: until then it cannot chat,
  and nothing it sends reaches Blackbox to check. Coding agents Blackbox protects (Claude
  Code, Codex, Cursor…) use their own models and need nothing here.
  Threat-graph sync, local rules and the dashboard already work.

  Connect one in the dashboard (a free Nous account, or your own API key):
      $url
  Or in a terminal:  hermes setup --portal   (free, no API key)   or   hermes setup
MODELNOTE
    if ! { exec 9<>/dev/tty; } 2>/dev/null; then
        return 0
    fi
    printf "Open the dashboard now? [Y/n] " >&9
    IFS= read -r -t "$BLACKBOX_MODEL_PROMPT_SECONDS" answer <&9 || answer=""
    printf '\n' >&9
    exec 9>&-
    case "$answer" in
        n|N|no|NO|No) : ;;
        *) open_in_browser "$url" || step "Open $url in your browser." ;;
    esac
}

# ── Pre-flight: everything that can be known before the first change ────────
# A check that would fail half-way through the install fails here instead, while nothing
# has been downloaded or written: free disk, the network sources the install pulls from,
# and the DKG store (Docker for Blazegraph, else the built-in Oxigraph — decided now, so a
# person is asked at the start rather than after Hermes is already installed).
# Fresh: everything the install AND its first full threat-graph sync write, with headroom.
# Measured 2026-11-28 on a clean macOS VM: after the first full sync (2,616,240 verified rules)
# Blackbox's data was 16 GB — the DKG node's store 14 GB, the rest 2 GB. (2026-10-17 it was
# ~7 GB, when the synced graph was 2.3 GB: the figure follows the graph, so re-measure it when
# the graph grows.) The check runs before the sync, so asking only for the install's own size
# let a machine pass and then fill its disk during the first sync.
BLACKBOX_MIN_FREE_GB_FRESH=20
BLACKBOX_MIN_FREE_GB_UPGRADE=2
# The memory Blackbox's DKG node and its graph store need together during a sync, beside
# everything else the person runs (BB-LINUX-036: on a 6 GB machine with no swap the kernel's
# out-of-memory killer stopped the node mid-sync — store 2-2.7 GB + node 1.7 GB). Between the floor
# below and this, the install goes on with a warning: the node restarts by itself and agents keep
# working. WHY the test is 7 GiB for "8 GB": the kernel keeps part of an 8 GB machine's memory for itself.
BLACKBOX_RECOMMENDED_MEMORY_GB=8
BLACKBOX_MEMORY_WARN_BELOW_KB=$((7 * 1024 * 1024))
# The floor below which the node is not set up at all (BB-011, the founder's 4 GB minimum of
# 2026-12-03). Measured during the first sync: store 2-2.9 GB + node 0.9-1.7 GB (a 4 GB machine kept
# 12 MB free; an 8 GB one used 3.8 GB). On 2 GB they never fit: 21-81 out-of-memory kills per machine
# in 14 h, the machine starved (missed heartbeats), and every install or update rolled back when its
# final check found the node down (BBD-015). WHY 3.5 GiB for "4 GB": what a 4 GB machine reports.
BLACKBOX_MINIMUM_MEMORY_GB=4
BLACKBOX_MEMORY_REFUSE_BELOW_KB=$((7 * 1024 * 1024 / 2))
BLACKBOX_PREFLIGHT_NETWORK_SECONDS=20
BLACKBOX_NPM_REGISTRY_PING="https://registry.npmjs.org/-/ping"

preflight_install() {
    heading "Checking this machine can take the whole install"
    preflight_one_checkout
    preflight_other_launchers
    preflight_disk
    preflight_memory
    preflight_network
    preflight_store_choice
    preflight_node_library
    preflight_system_protection   # last: it downloads
    ok "Pre-flight passed; installing"
}

# The folders the hook runner's lookup and the Python it runs sit under, without group or other write, on every
# install and update (BB-LINUX-PENDING-934e04, LES-206). WHY: the SDK's listener proof (OpenClaw's verdict client)
# runs that lookup only when no one else can change it or any folder above it, and a umask of 002 (Ubuntu's) leaves
# ~/.hermes, Blackbox's home and Hermes's Python folders 0775. The proof accepts a group write from the person's own
# private group, but a shared group would refuse it, so the folders this install made are narrowed here, every level:
# Hermes's home, Blackbox's home and its agent-hooks, and each Python folder (tools/python-*, and the venvs under
# installs/) down to its bin. Only folders of this user that are not links are touched; the home folder itself is
# the person's choice and is left alone.
narrow_runner_folders() {
    local folder
    for folder in "$HERMES_HOME" "$BLACKBOX_HOME" "$BLACKBOX_HOME/agent-hooks" "$HERMES_HOME/tools" \
        "$HERMES_HOME"/tools/python-* "$HERMES_HOME"/tools/python-*/bin \
        "$HERMES_HOME/installs" "$HERMES_HOME"/installs/* "$HERMES_HOME"/installs/*/environments \
        "$HERMES_HOME"/installs/*/environments/* "$HERMES_HOME"/installs/*/environments/*/venv \
        "$HERMES_HOME"/installs/*/environments/*/venv/bin; do
        [ -d "$folder" ] && [ ! -L "$folder" ] && [ -O "$folder" ] || continue
        chmod go-w "$folder" 2>/dev/null || warn "Could not remove group write from $folder; the SDK's listener proof may refuse it"
    done
}

# Whether the system's linker lists libatomic.so.1. WHY into a variable first (LES-342): under pipefail,
# `ldconfig -p | grep -q` fails when grep stops early, refusing a machine that has it.
node_library_present() {
    local listed
    listed="$({ ldconfig -p 2>/dev/null || /sbin/ldconfig -p 2>/dev/null; } || true)"
    case "$listed" in *libatomic.so.1*) return 0 ;; esac
    return 1
}

# How long apt-get waits for another program's package install (a new machine updates itself at its first
# boot, BB-LINUX-173), and the pause before the second try.
BLACKBOX_PACKAGE_LOCK_WAIT_SECONDS=120
BLACKBOX_PACKAGE_RETRY_PAUSE_SECONDS=10

# Install Node's system library with the package command given ("$@", run through sudo at the terminal):
# 0 when the linker then lists it. A first failure is tried once more, for apt-get after reading its package
# lists again (a new machine's can be missing or old). A refused sudo is not asked twice. When it still fails
# it prints the last lines the command said, for the caller to show. Its messages go to stderr.
install_node_library() {
    local try said=""
    for try in 1 2; do
        if [ "$try" = 2 ]; then
            step "That did not work; trying once more in $BLACKBOX_PACKAGE_RETRY_PAUSE_SECONDS seconds" >&2
            sleep "$BLACKBOX_PACKAGE_RETRY_PAUSE_SECONDS"
            [ "$1" != apt-get ] || sudo_with_tty apt-get update >/dev/null 2>&1 || true
        fi
        said="$(sudo_with_tty "$@" 2>&1)" || true
        if node_library_present; then return 0; fi
        [ "$(id -u)" = 0 ] || "$(system_sudo)" -n true 2>/dev/null || break
    done
    printf '%s\n' "$said" | tr '\r' '\n' | grep -v '^[[:space:]]*$' | tail -n 5 || true
    return 1
}

# Linux: the Node that Hermes's setup stages links libatomic.so.1, which a minimal or desktop
# install may lack (BB-LINUX-129: Ubuntu 24.04 arm64 had none). Hermes's setup tries `sudo -n`, which
# fails wherever sudo asks a password, so the install went through the helper and a rollback first.
# Here, before anything changes, the package is installed with the person's password at the
# terminal (it is in BLACKBOX_SYSTEM_PACKAGES, so a rollback and `blackbox uninstall` name it), and
# sudo is forgotten again at once; with no terminal, or no apt-get / dnf, the install stops naming
# the command to run.
preflight_node_library() {
    [ "$(uname -s 2>/dev/null)" = Linux ] || return 0
    if node_library_present; then
        ok "Node's library libatomic.so.1: present"
        return 0
    fi
    local install_command="" lock_wait="" said="" line
    if command -v apt-get >/dev/null 2>&1; then
        install_command="apt-get install -y libatomic1"
        lock_wait="-o DPkg::Lock::Timeout=$BLACKBOX_PACKAGE_LOCK_WAIT_SECONDS"   # dnf waits by itself
    elif command -v dnf >/dev/null 2>&1; then
        install_command="dnf install -y libatomic"
    fi
    if [ -n "$install_command" ]; then
        step "Node.js needs libatomic.so.1, which this machine lacks: installing it (sudo $install_command); sudo may ask for your password"
        [ -z "$lock_wait" ] || step "If this machine is installing updates, this waits for them, up to $((BLACKBOX_PACKAGE_LOCK_WAIT_SECONDS / 60)) minutes at a time"
        # shellcheck disable=SC2086 # the command's words are meant to split
        said="$(install_node_library "${install_command%% *}" $lock_wait ${install_command#* })" || true
        "$(system_sudo)" -k 2>/dev/null || true
    fi
    if node_library_present; then
        ok "Node's library libatomic.so.1: installed"
        return 0
    fi
    err "Node.js needs libatomic.so.1, and this machine does not have it."
    if [ -n "$said" ]; then
        step "What the install of it said last:"
        while IFS= read -r line; do printf '    %s\n' "$line"; done <<<"$said"
    fi
    step "Install it (Debian/Ubuntu: sudo apt-get install -y libatomic1; Fedora/RHEL: sudo dnf install -y libatomic), then run the installer again."
    exit 1
}

# One Blackbox checkout per machine. The hermes command an earlier install published runs that
# checkout, and Hermes's own setup will not hand it to a second copy ("launcher publication
# failed"), so an install that would make a second copy stops HERE with the real reason (KI-577)
# — before anything is cloned or changed. Setup-only mode has no checkout of its own.
preflight_one_checkout() {
    [ "$BLACKBOX_SETUP_ONLY" != true ] && [ -n "$BLACKBOX_INSTALLED_CHECKOUT" ] || return 0
    local installed target
    installed="$(cd "$BLACKBOX_INSTALLED_CHECKOUT" 2>/dev/null && pwd -P)"
    target="$(cd "$BLACKBOX_INSTALL_ROOT" 2>/dev/null && pwd -P || true)"
    [ -n "$installed" ] && [ "$installed" = "$target" ] && return 0
    err "Blackbox is already installed from $BLACKBOX_INSTALLED_CHECKOUT; this run would install a second copy at $BLACKBOX_INSTALL_ROOT."
    step "To install into it again, run: $BLACKBOX_INSTALLED_CHECKOUT/scripts/blackbox-install.sh (or the one-line installer without BLACKBOX_INSTALL_DIR)."
    step "To install somewhere else, remove the existing install first: blackbox uninstall"
    exit 1
}

# A hermes or hermes-acp command that works and belongs to something else is never taken over, and
# Hermes's setup can not finish while it is there: the install stops HERE, before anything is cloned
# or changed, with the file, what it belongs to and the next step (KI-714). Both names are judged
# before either is touched. Setup-only mode publishes no hermes command.
preflight_other_launchers() {
    [ "$BLACKBOX_SETUP_ONLY" != true ] || return 0
    local name path state owner quoted moves=""
    for name in $BLACKBOX_HERMES_COMMANDS; do
        path="$BLACKBOX_USER_BIN_DIR/$name"
        state="$(launcher_state "$path")"
        [ "$state" = live ] || [ "$state" = away ] || continue
        [ -n "$moves" ] || err "Blackbox can not be installed yet: a command it needs in $BLACKBOX_USER_BIN_DIR is already taken."
        quoted="$(printf '%q' "$path")"
        owner="$(launcher_owner "$path")"
        if [ "$state" = away ]; then
            err "$path is already there. It runs $(launcher_program "$path"), which is not there now; it may be on a drive or a network folder that is not connected."
            step "If it is, connect it and run this installer again."
        elif [ -z "$owner" ]; then
            err "$path is already there, and Blackbox could not tell what it belongs to."
        elif [ -f "$owner/plugins/blackbox/plugin.yaml" ]; then
            err "$path already belongs to the Agent Blackbox checkout at $owner."
            step "To repair or update that install, run: $(printf '%q' "$owner/scripts/blackbox-install.sh")"
        elif [ -d "$owner" ]; then
            err "$path already belongs to the Hermes at $owner."
            [ "$name" != hermes ] ||
                step "To put Blackbox into that Hermes instead, run: $quoted plugins install blackbox --yes-deps --enable && $quoted blackbox setup"
        else
            err "$path already belongs to something else: it runs $owner."
        fi
        moves="${moves:+$moves && }mv $quoted $(printf '%q' "$(free_name_beside "$path" .old)")"
    done
    [ -n "$moves" ] || return 0
    step "To install Blackbox with its own Hermes, move it out of the way, then run this installer again: $moves"
    exit 1
}

# Free kilobytes on the filesystem that holds PATH (or its nearest existing parent).
free_kb_at() {
    local dir="$1"
    while [ ! -d "$dir" ]; do dir="$(dirname "$dir")"; done
    df -Pk "$dir" | awk 'NR == 2 { print $4 }'
}

preflight_disk() {
    local need_gb="$BLACKBOX_MIN_FREE_GB_FRESH" free_kb
    [ -d "$BLACKBOX_DKG_HOME" ] && need_gb="$BLACKBOX_MIN_FREE_GB_UPGRADE"
    free_kb="$(free_kb_at "$BLACKBOX_INSTALL_ROOT")"
    if [ -n "$free_kb" ] && [ "$free_kb" -lt $((need_gb * 1024 * 1024)) ]; then
        err "Not enough disk space: $((free_kb / 1024 / 1024)) GB free where Blackbox installs, $need_gb GB needed."
        [ "$need_gb" = "$BLACKBOX_MIN_FREE_GB_FRESH" ] && step "That covers the install and the first full threat-graph sync, which stores about 16 GB."
        step "Free some space (or set BLACKBOX_INSTALL_DIR to a bigger disk), then run the installer again."
        exit 1
    fi
    ok "Disk: $((free_kb / 1024 / 1024)) GB free ($need_gb GB needed)"
}

# This machine's memory in kilobytes ("" when it can not be read): Linux's /proc, macOS's sysctl.
machine_memory_kb() {
    if [ -r /proc/meminfo ]; then
        awk '/^MemTotal:/ { print $2; exit }' /proc/meminfo
    else
        sysctl -n hw.memsize 2>/dev/null | awk '{ printf "%d\n", $1 / 1024 }'
    fi
}

# `memory_below_recommended`: true when this machine reports less than the recommended memory
# (BLACKBOX_MEMORY_WARN_BELOW_KB, 7 GiB); false when it is at or above it, or can not be read.
memory_below_recommended() {
    local memory_kb
    memory_kb="$(machine_memory_kb)"
    case "$memory_kb" in ''|*[!0-9]*) return 1 ;; esac
    [ "$memory_kb" -lt "$BLACKBOX_MEMORY_WARN_BELOW_KB" ]
}

# `preflight_memory [node-set-up-anyway]`: the 4 GB floor (BB-011). Runs once per install, before
# anything changes: main calls it with node-set-up-anyway BEFORE an install into (or a move onto) an
# existing Hermes, whose setup sets the node up whatever --skip-dkg says (BBD-015: that path used to
# install or update the plugin, and move the node, before the floor was checked); otherwise
# preflight_install calls it. Below the floor a FRESH install is refused; a machine that already
# has the node (an update, `hermes blackbox setup`) is updated WITHOUT touching the node, as
# --skip-dkg would (DEC-127, supersedes DEC-125): a security product left on old protection is
# worse than a node that keeps failing; it is told plainly that the node can not run here and how
# to stop it or remove Blackbox.
BLACKBOX_MEMORY_CHECKED=false

# Prints the folder of the threat-graph node already installed on this machine; fails when there is
# none. Two places: this run's own ($BLACKBOX_DKG_HOME: the checkout's .dkg, or $BLACKBOX_HOME/node/.dkg
# when `hermes blackbox setup` runs this script), and the one `hermes blackbox setup` keeps
# ($BLACKBOX_HOME/node/.dkg). WHY both: the one-line installer handing over to an existing Hermes checks
# the floor from the checkout's folder, which is empty there; looking only in it refused a machine that
# had the node as if it were a fresh install (review finding, against DEC-127).
installed_node_home() {
    local home
    for home in "${BLACKBOX_DKG_HOME:-}" "${BLACKBOX_HOME:+$BLACKBOX_HOME/node/.dkg}"; do
        [ -n "$home" ] && [ -f "$home/config.json" ] && { printf '%s\n' "$home"; return 0; }
    done
    return 1
}

preflight_memory() {
    local node_set_up_anyway=false memory_kb node_here=false node_home=""
    if [ "${1:-}" = node-set-up-anyway ] || [ "$BLACKBOX_SETUP_ONLY" = true ]; then
        node_set_up_anyway=true
    fi
    [ "${BLACKBOX_MEMORY_CHECKED:-false}" = true ] && return 0
    BLACKBOX_MEMORY_CHECKED=true
    memory_kb="$(machine_memory_kb)"
    case "$memory_kb" in ''|*[!0-9]*) return 0 ;; esac
    if node_home="$(installed_node_home)"; then
        node_here=true
    fi
    if [ "$memory_kb" -lt "$BLACKBOX_MEMORY_REFUSE_BELOW_KB" ] && [ "$node_here" = true ]; then
        SKIP_DKG=true
        warn "Memory: this machine has $(((memory_kb + 524288) / 1024 / 1024)) GB; Blackbox's threat-graph node needs at least $BLACKBOX_MINIMUM_MEMORY_GB GB. The node already installed here can not run in this memory: the system stops it again and again."
        step "Blackbox and its protections are updated now; the node ($node_home) is left as it is."
        if [ "$(uname -s)" = Darwin ]; then
            step "To stop the node: launchctl bootout gui/$(id -u)/$BLACKBOX_DKG_LAUNCHD_LABEL — or remove Blackbox: blackbox uninstall. With $BLACKBOX_MINIMUM_MEMORY_GB GB or more it runs again."
        else
            step "To stop the node: systemctl disable --now blackbox-dkg (with --user if it runs in your session) — or remove Blackbox: blackbox uninstall. With $BLACKBOX_MINIMUM_MEMORY_GB GB or more it runs again."
        fi
        return 0
    fi
    if [ "$memory_kb" -lt "$BLACKBOX_MEMORY_REFUSE_BELOW_KB" ] && { [ "$SKIP_DKG" != true ] || [ "$node_set_up_anyway" = true ]; }; then
        err "Memory: this machine has $(((memory_kb + 524288) / 1024 / 1024)) GB; Blackbox's threat-graph node needs at least $BLACKBOX_MINIMUM_MEMORY_GB GB."
        step "With less, the system stops the node again and again while it downloads the threat graph, and the machine slows down for everything else. Nothing was changed."
        if [ "$node_set_up_anyway" = true ]; then
            step "Run the installer on a machine with $BLACKBOX_MINIMUM_MEMORY_GB GB or more."
        else
            step "Run the installer on a machine with $BLACKBOX_MINIMUM_MEMORY_GB GB or more, or install without the threat graph: add --skip-dkg."
        fi
        exit 1
    fi
    if [ "$memory_kb" -lt "$BLACKBOX_MEMORY_WARN_BELOW_KB" ]; then
        warn "Memory: this machine has $(((memory_kb + 524288) / 1024 / 1024)) GB; Blackbox's threat-graph node needs about $BLACKBOX_RECOMMENDED_MEMORY_GB GB with everything else you run."
        step "The install goes on. With less, the system may stop the node during a sync; it restarts by itself and your agents keep working. More memory or swap avoids it."
        return 0
    fi
    ok "Memory: $(((memory_kb + 524288) / 1024 / 1024)) GB"
}

# Whether this script runs from inside the checkout it installs (no clone, no fetch).
install_uses_local_checkout() {
    [ -n "$BLACKBOX_INSTALL_SCRIPT" ] && [ -f "$BLACKBOX_INSTALL_SCRIPT" ] &&
        [ "$(cd "$(dirname "$BLACKBOX_INSTALL_SCRIPT")/.." && pwd)" = "$BLACKBOX_INSTALL_ROOT" ]
}

preflight_network() {
    if [ "$BLACKBOX_SETUP_ONLY" != true ] && ! install_uses_local_checkout; then
        # No git that runs (a fresh Ubuntu install has none): say so, with how to install it. `git ls-remote`
        # failing for want of git read as "check the internet connection" (FIX-0573).
        git_runs || check_git
        if ! GIT_TERMINAL_PROMPT=0 git ls-remote --exit-code --heads "$REPO_URL" "$REPO_BRANCH" >/dev/null 2>&1; then
            err "Cannot reach branch $REPO_BRANCH of $REPO_URL."
            step "Check the internet connection (and BLACKBOX_REPO_URL / BLACKBOX_REPO_BRANCH), then run the installer again."
            exit 1
        fi
        ok "Network: $REPO_URL ($REPO_BRANCH) reachable"
    fi
    [ "$SKIP_DKG" = true ] && return 0
    if command -v curl >/dev/null 2>&1 &&
        ! curl -fsS --max-time "$BLACKBOX_PREFLIGHT_NETWORK_SECONDS" "$BLACKBOX_NPM_REGISTRY_PING" >/dev/null 2>&1; then
        err "Cannot reach the npm registry, where the DKG node is downloaded from."
        step "Check the internet connection (or proxy), then run the installer again."
        exit 1
    fi
    ok "Network: npm registry reachable"
}

# Decide the DKG store now. An existing node keeps its store, an explicit choice is kept.
# Below the recommended memory (7 GiB reported) a new node gets the Oxigraph store even when
# Docker works (DEC-126, BB-LINUX-036): Oxigraph runs as the node's child, inside the memory cap
# and the kill count of the node's service (DEC-124, LES-229), while Blazegraph's container sits
# outside both with a fixed 4g heap (Linux round L8, 6 GB: java 2.0-2.7 GB beside a 1.7 GB node,
# and the kernel killed the node). Setup-only mode keeps its own rule (Oxigraph whenever Docker is
# absent). Otherwise Blazegraph when Docker works; when it does not, Oxigraph
# (confirm_oxigraph_fallback asks a person at a terminal, defaulting to yes, and chooses it on its
# own with no terminal).
preflight_store_choice() {
    [ "$SKIP_DKG" = true ] && return 0
    [ "$BLACKBOX_DKG_STORE_URL_EXPLICIT" = true ] && return 0
    [ "$BLACKBOX_DKG_STORE_BACKEND" = "oxigraph" ] && return 0
    [ -f "$BLACKBOX_DKG_HOME/config.json" ] && return 0
    if [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] && memory_below_recommended; then
        BLACKBOX_DKG_STORE_BACKEND="oxigraph"
        BLACKBOX_DOCKER_REQUIRED=false
        ok "Store: DKG-managed Oxigraph — under $BLACKBOX_RECOMMENDED_MEMORY_GB GB it runs inside the node's memory cap (to choose Blazegraph: --store blazegraph)"
        return 0
    fi
    [ "$BLACKBOX_SETUP_ONLY" = true ] && [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] &&
        ! blackbox_docker_available && return 0
    if require_docker_for_blazegraph; then
        return 0
    fi
    if [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] &&
        confirm_oxigraph_fallback "Docker cannot run the Blazegraph store on this machine."; then
        BLACKBOX_DKG_STORE_BACKEND="oxigraph"
        BLACKBOX_DOCKER_REQUIRED=false
        ok "Store: DKG-managed Oxigraph (no Docker needed)"
        return 0
    fi
    [ "$BLACKBOX_DKG_STORE_BACKEND" = "auto" ] && docker_setup_hint   # declined Oxigraph: how to get Docker
    err "Stopped before installing anything: the Blazegraph store needs a working Docker."
    exit 1
}

# ── The finish line: installed, running and checked ─────────────────────────
# The install counts only when every part answers. Anything less exits non-zero, and the
# install record puts the machine back the way it was.
# The node restarts on its own (an update of itself, its store's recovery, a 2 GB machine short
# of memory): one 5 s probe that landed in such a restart rolled a working install back
# (BB-014). The final check waits this long for the node, then for its store — still starting
# is not broken (LES-011); a node that is really down fails after the wait, as before.
BLACKBOX_DKG_ANSWER_WAIT_SECONDS="${BLACKBOX_DKG_ANSWER_WAIT_SECONDS:-120}"
# blackbox_answers_within SECONDS command…: runs the command every 2 s until it succeeds.
blackbox_answers_within() {
    local wait="$1" waited=0
    shift
    while true; do
        "$@" && return 0
        [ "$waited" -ge "$wait" ] && return 1
        sleep 2
        waited=$((waited + 2))
    done
}

blackbox_store_answers() {
    local status store_url
    status="$(curl -fsS --max-time 5 "$BLACKBOX_DKG_DAEMON_URL/api/status" 2>/dev/null)" || return 1
    store_url="$(printf '%s' "$status" | "$VENV_DIR/bin/python" -c \
        'import json, sys; print(json.load(sys.stdin).get("storeUrl") or "")' 2>/dev/null)"
    # A node that reports no store address passed blackbox_dkg_answers with its store up.
    [ -n "$store_url" ] || return 0
    curl -fsS --max-time 10 -H 'Accept: application/sparql-results+json' \
        --data-urlencode 'query=ASK {}' "$store_url" >/dev/null 2>&1
}

verify_install() {
    local failed=false part_ok=false node_answers=false supervisor dashboard_url="http://127.0.0.1:${BLACKBOX_DASHBOARD_PORT:-9700}/"
    heading "Checking the install"
    verify_part() {   # verify_part "what" command…: report one part; remember any failure (part_ok: this one)
        local what="$1"; shift
        if "$@" >/dev/null 2>&1; then ok "$what"; part_ok=true; else err "$what — NOT working"; failed=true; part_ok=false; fi
    }
    [ "$BLACKBOX_INSTALL_INCOMPLETE" = true ] && { err "A step above did not complete."; failed=true; }
    verify_part "Hermes runs" "$HERMES_BIN" --version
    verify_part "Hermes loads the Blackbox plugin" "$HERMES_BIN" blackbox --help
    if [ "$SKIP_DKG" != true ]; then
        verify_part "DKG node answers at $BLACKBOX_DKG_DAEMON_URL" \
            blackbox_answers_within "$BLACKBOX_DKG_ANSWER_WAIT_SECONDS" blackbox_dkg_answers
        node_answers="$part_ok"
        # A node that never answered is not waited for a second time through its store.
        if [ "$node_answers" = true ]; then
            verify_part "DKG store answers" blackbox_answers_within "$BLACKBOX_DKG_ANSWER_WAIT_SECONDS" blackbox_store_answers
        else
            verify_part "DKG store answers" blackbox_store_answers
        fi
        # Which service runs the node is said only of a node that answers (FIX-0578): a node that
        # did not answer was reported "NOT working" and then "answers but runs outside its service".
        supervisor=""
        [ "$node_answers" = true ] && supervisor="$(blackbox_dkg_supervisor)"
        # Supervision is checked but never undoes the install (KI-527): a node that answers is
        # protecting the machine, and rolling back would stop it and leave nothing running. A
        # node outside its service is said plainly; Blackbox's next node restart goes through
        # the service and moves it there (sync/node_service, KI-529).
        if [ -n "$supervisor" ]; then
            if blackbox_dkg_owned_by "$supervisor"; then
                ok "DKG node runs under its $supervisor service"
            else
                warn "The DKG node answers but runs outside its $supervisor service until its next restart."
            fi
        fi
    fi
    case "$BLACKBOX_AUTO_DASHBOARD" in
        0|false|never|no) ;;
        *) verify_part "Dashboard answers at $dashboard_url" \
            blackbox_dashboard_answers_within "$dashboard_url" "$BLACKBOX_DASHBOARD_ANSWER_WAIT_SECONDS"
            # An upgrade must leave the dashboard running the NEW code (BB-112): a dashboard still on the old code
            # gives the person the old protection while the installer says they upgraded.
            [ "$part_ok" = true ] && verify_part "Dashboard runs the Blackbox code just installed" \
                blackbox_dashboard_runs_installed_code "$dashboard_url" "$BLACKBOX_DASHBOARD_ANSWER_WAIT_SECONDS" ;;
    esac
    unset -f verify_part
    if [ "$failed" = true ]; then
        err "The install is not complete, so it will not be kept."
        exit 1
    fi
    ok "Everything is installed, running and checked"
}

# ── All or nothing: the install record and its rollback ─────────────────────
# Founder decision 2026-10-17: an install either finishes completely — Hermes, the plugin,
# the DKG node, its store, the dashboard and their services all running and checked — or
# leaves the machine as it was before it started. A Mac install that stopped half-way
# (Docker never came up) had left Hermes installed with no Blackbox in it.
#
# Pattern: a before-image transaction (Memento). install_record_begin notes, BEFORE the
# first change, which paths this installer may create already exist, and copies the small
# files it rewrites. Every exit that is not install_record_commit — an error, `set -e`,
# Ctrl-C, a failed final check — runs rollback_install: stop what this run started,
# unregister the services it registered, remove the Docker store it created, remove what
# did not exist before and put back what it rewrote. Large state that already existed (an
# upgrade's synced graph, a user's own Hermes home in setup-only mode) is never deleted:
# only the files this run changes inside it are restored.
INSTALL_RECORD_DIR=""
INSTALL_RECORD_COMMITTED=false
BLACKBOX_UPGRADE=false      # set when Blackbox was here before this run (note_upgrade_began)
INSTALL_RECORD_KEEP=false   # set when a saved copy could not go back: the record then holds the only one
INSTALL_KEPT_NODE=""        # the node's folder a rollback could not move back: never deleted
INSTALL_KEPT_SETTINGS=""    # config.yaml when someone else saved it during this run: a rollback leaves it
BLACKBOX_OPENED_DOCKER_DESKTOP=false   # set when this run opened Docker Desktop (rollback closes it)
# The user's command folder: Hermes's setup can add tools there (uv, launchers) besides hermes.
BLACKBOX_USER_BIN_DIR="$HOME/.local/bin"
BLACKBOX_LAUNCHD_LABELS="ai.umanitek.blackbox-dkg ai.umanitek.blackbox-dashboard ai.umanitek.blackbox-read-front"
BLACKBOX_SERVICE_NAMES="blackbox-dkg blackbox-dashboard blackbox-read-front blackbox-curator blackbox-curate-watch blackbox-lab-tunnel blackbox-console"
BLACKBOX_STORE_CONTAINER_PREFIX="dkg-blazegraph-"
# Top-level folders no rollback may ever remove, whatever a variable expanded to.
# no-tmp: ok — a list of folders the rollback refuses to delete, not scratch space
BLACKBOX_PROTECTED_ROOTS="/Users /home /root /usr /etc /var /opt /tmp /private /Applications /Library /System /bin /sbin"

# Paths removed on rollback only when this run created them; when they already existed
# they are left exactly as they are (their changed files are in install_rewritten_files).
install_created_paths() {
    # ~/.npm and ~/.cache/uv: the caches npm (the DKG node's package) and uv (Hermes's setup) make
    # when they were not there (KI-651: a rollback left them and said nothing was left).
    printf '%s\n' "$BLACKBOX_INSTALL_ROOT" "$HERMES_HOME" "$BLACKBOX_HOME" "$HOME/.nvm" \
        "$HOME/.local/bin/hermes" "$HOME/.local/bin/blackbox" "$HOME/.npm" "$HOME/.cache/uv"
}

# System packages an install may add with sudo (Hermes's setup: libatomic for nvm's Node on a
# minimal Linux). They are not taken away again — other programs may need them, and removing one
# needs an administrator — but they are named: by a rollback, and by `blackbox uninstall` through
# the manifest's `system-package` lines (KI-651).
BLACKBOX_SYSTEM_PACKAGES="libatomic1 libatomic"

# Whether the system package $1 is installed (dpkg or rpm; false where neither exists).
system_package_installed() {
    if command -v dpkg-query >/dev/null 2>&1 &&
        dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; then
        return 0
    fi
    command -v rpm >/dev/null 2>&1 && rpm -q "$1" >/dev/null 2>&1
}

# The packages of BLACKBOX_SYSTEM_PACKAGES not installed now, one per line.
system_packages_absent() {
    local name
    for name in $BLACKBOX_SYSTEM_PACKAGES; do
        system_package_installed "$name" || printf '%s\n' "$name"
    done
}

# Files (and the small plugin folder) this run may rewrite: copied before the first change
# and put back on rollback; removed on rollback when they did not exist.
# Every shell startup file the agent sandbox's PATH block may be written to: the SAME list as
# kernel/shell_path STARTUP_FILES (a drift test holds them equal). ~/.zshenv was missing: a failed
# install left the block it added there and still said nothing was left behind (FIX-0571).
BLACKBOX_STARTUP_FILES=".zshrc .zshenv .zprofile .zlogin .zlogout .bashrc .bash_profile .bash_login .profile .bash_logout"

install_rewritten_files() {
    local name label
    for name in $BLACKBOX_STARTUP_FILES; do
        printf '%s\n' "$HOME/$name"
    done
    printf '%s\n' "$HERMES_HOME/config.yaml" "$HERMES_HOME/.env" "$HERMES_HOME/plugins/blackbox" \
        "$BLACKBOX_DKG_HOME/config.json" "$BLACKBOX_DKG_HOME/.blackbox-auto-update-off" \
        "$BLACKBOX_DKG_CLI_DIR/package.json" "$BLACKBOX_DKG_CLI_DIR/package-lock.json" \
        "$BLACKBOX_HOME/bin/Blackbox" "$BLACKBOX_HOME/bin/Blackbox Node" "$BLACKBOX_HOME/bin/Blackbox Read Front" \
        "$BLACKBOX_HOME/notifier" \
        "$BLACKBOX_HOME/store-read-front.json" "$BLACKBOX_HOME/store-read-front.expected"   # write_service_launcher; install_native_notifier (its Blackbox.app); register_read_front_service
    for label in $BLACKBOX_LAUNCHD_LABELS; do
        printf '%s\n' "$HOME/Library/LaunchAgents/$label.plist"
    done
    for name in $BLACKBOX_SERVICE_NAMES; do
        printf '%s\n' "$HOME/.config/systemd/user/$name.service" "$BLACKBOX_SYSTEMD_DIR/$name.service"
    done
}

install_path_exists() {
    [ -e "$1" ] || [ -L "$1" ]
}

# Whether $1 was there before this run: it exists, and this run's own lock did not make it. WHY: the
# lock is taken first (FIX-0570) inside $BLACKBOX_HOME, so on a clean machine it makes ~/.hermes, which
# then read as the person's and was never listed for uninstall (BB-LINUX-108: 2.5 GB stayed).
install_existed_before() {
    install_path_exists "$1" || return 1
    ! printf '%s' "${INSTALL_LOCK_MADE_FOLDERS:-}" | grep -qxF -- "$1"
}

# Whether rollback may delete PATH: absolute, at least two levels deep, never $HOME or a
# protected top-level folder. A guard against an empty or wrong variable, not a policy.
install_path_removable() {
    local path="$1" root
    case "$path" in
        /*/*) ;;
        *) return 1 ;;
    esac
    path="${path%/}"
    [ "$path" != "$HOME" ] || return 1
    for root in $BLACKBOX_PROTECTED_ROOTS; do
        [ "$path" != "$root" ] || return 1
    done
    return 0
}

# Record PATH before the first change. A missing path is recorded as its top-most missing
# folder too (~/.local when even that is missing), so rollback leaves no empty folders behind.
install_record_note() {
    local path="$1" kind="$2" copy top
    if ! install_existed_before "$path"; then
        top="$path"
        while ! install_existed_before "$(dirname "$top")" && install_path_removable "$(dirname "$top")"; do
            top="$(dirname "$top")"
        done
        printf '%s\n' "$top" >>"$INSTALL_RECORD_DIR/absent"
        [ "$top" = "$path" ] || printf '%s\n' "$path" >>"$INSTALL_RECORD_DIR/absent"
    elif [ "$kind" = rewritten ]; then
        copy="$INSTALL_RECORD_DIR/copies/$(printf '%s' "$path" | cksum | cut -d' ' -f1)"
        if cp -pRP "$path" "$copy" 2>/dev/null; then
            printf '%s\t%s\n' "$path" "$copy" >>"$INSTALL_RECORD_DIR/saved"
        fi
    fi
}

# Noted before the node's folder $1 (its identity, keys and graph) moves to $2, a folder this run may have made: a
# rollback moves it back first (rollback_node_folder). WHY (BB-INSTALL-005): it removed the new checkout with the only
# copy of the keys in it. The settings this run rewrites inside it are saved too. Fails when they could not be.
install_record_node_move() {
    [ -n "$INSTALL_RECORD_DIR" ] || return 0
    install_record_note "$1/config.json" rewritten
    install_record_note "$1/.blackbox-auto-update-off" rewritten
    install_record_note "$1/.blackbox-store-reset-pending" rewritten
    grep -qF -- "$1/config.json" "$INSTALL_RECORD_DIR/saved" || return 1
    printf '%s\t%s\n' "$1" "$2" >"$INSTALL_RECORD_DIR/node-moved"
}

# How long one npm network step (the DKG package's pack and install) may take, and npm's own
# fetch limits (KI-665: a cut network hung `npm install` for 16 minutes with no timeout at all).
BLACKBOX_NPM_STEP_SECONDS="${BLACKBOX_NPM_STEP_SECONDS:-600}"
BLACKBOX_NPM_NETWORK_FLAGS="--fetch-timeout=60000 --fetch-retries=2 --fetch-retry-maxtimeout=30000"

# A half-started Docker Desktop can leave `docker info` hanging; ten seconds is an answer.
BLACKBOX_DOCKER_PROBE_SECONDS=10
docker_answers() {
    command -v docker >/dev/null 2>&1 &&
        run_with_timeout "$BLACKBOX_DOCKER_PROBE_SECONDS" docker info >/dev/null 2>&1
}

# Names of Docker containers and volumes that look like a DKG store, one per line. Fails, printing
# nothing, unless Docker answered BOTH listings: a list missing the volumes would let a rollback take
# an existing store's volume for this run's (review 2026-12-18).
blackbox_store_docker_objects() {
    local containers volumes
    docker_answers || return 1
    containers="$(docker ps -a --format '{{.Names}}' 2>/dev/null)" || return 1
    volumes="$(docker volume ls --format '{{.Name}}' 2>/dev/null)" || return 1
    printf '%s\n' "$containers" | grep "^$BLACKBOX_STORE_CONTAINER_PREFIX" | sed 's/^/container /'
    printf '%s\n' "$volumes" | grep "^$BLACKBOX_STORE_CONTAINER_PREFIX" | sed 's/^/volume /'
    return 0
}

# ── One install at a time (FIX-0570) ──────────────────────────────────────────────────────────
# Two runs at once (two app windows, or a terminal run beside an app run) raced on the same
# files: both failed, and one rollback reported leftovers. The lock is a folder made atomically
# (mkdir; macOS has no flock) holding the owner's pid; a lock whose owner is gone (a crash, a
# kill -9) is taken over. Taken before anything changes, so a refused run changes nothing.
INSTALL_LOCK_DIR="$BLACKBOX_HOME/.install.lock"
# The folders above the lock this run made, deepest first, one per line: taken back when the lock
# is released if they are still empty, so a run refused by its pre-flight ("Nothing was changed")
# leaves no ~/.hermes/blackbox behind (BB-027, live round 6). A finished install's are not empty.
INSTALL_LOCK_MADE_FOLDERS=""

# Whether process $1, named in the lock, is the install that made it: it lives, and it started before the lock was made.
# WHY the start: a killed install leaves its lock, and its number is given out again, so any later program that got it
# would refuse every install. When either time can not be told, a living process counts. Two seconds for the rounding.
install_lock_holder_lives() {
    local elapsed made
    kill -0 "$1" 2>/dev/null || return 1
    elapsed="$(ps -o etime= -p "$1" 2>/dev/null | awk -F '[-:]' 'NF > 1 { print $NF + 60 * $(NF-1) + 3600 * (NF > 2 ? $(NF-2) : 0) + 86400 * (NF > 3 ? $(NF-3) : 0) }')" || return 0
    made="$(stat -c %Y "$INSTALL_LOCK_DIR/pid" 2>/dev/null || stat -f %m "$INSTALL_LOCK_DIR/pid" 2>/dev/null)" || return 0
    [ -n "$elapsed" ] && [ -n "$made" ] || return 0
    [ $(($(date +%s) - elapsed)) -le $((made + 2)) ]
}

take_install_lock() {
    local missing
    missing="$(dirname "$INSTALL_LOCK_DIR")"
    while [ ! -e "$missing" ] && [ "$missing" != / ] && [ "$missing" != . ]; do
        INSTALL_LOCK_MADE_FOLDERS="${INSTALL_LOCK_MADE_FOLDERS:-}$missing"$'\n'
        missing="$(dirname "$missing")"
    done
    mkdir -p "$(dirname "$INSTALL_LOCK_DIR")" 2>/dev/null || true
    local holder
    if ! mkdir "$INSTALL_LOCK_DIR" 2>/dev/null; then
        holder="$(head -n 1 "$INSTALL_LOCK_DIR/pid" 2>/dev/null || true)"
        if [ -n "$holder" ] && [ "$holder" != "$$" ] && install_lock_holder_lives "$holder"; then
            err "Another Blackbox install is already running (process $holder). Wait for it to finish, then run this again."
            exit 1   # nothing has changed yet: no record, so no rollback
        fi
        rm -rf "$INSTALL_LOCK_DIR"   # its owner is gone: a crashed or killed run
        mkdir "$INSTALL_LOCK_DIR" 2>/dev/null || { err "Another Blackbox install started at the same moment. Run this again when it has finished."; exit 1; }
    fi
    printf '%s\n' "$$" >"$INSTALL_LOCK_DIR/pid"
    trap release_install_lock EXIT
}

release_install_lock() {
    [ "$(head -n 1 "$INSTALL_LOCK_DIR/pid" 2>/dev/null || true)" = "$$" ] || return 0
    rm -rf "$INSTALL_LOCK_DIR"
    local folder
    while IFS= read -r folder; do   # deepest first; the first one in use ends it (all above are in use)
        [ -n "$folder" ] || continue
        rmdir "$folder" 2>/dev/null || break
    done <<<"${INSTALL_LOCK_MADE_FOLDERS:-}"
    INSTALL_LOCK_MADE_FOLDERS=""
    return 0
}

# Blackbox's services that run now, one "<manager> <name>" a line, asked of the service manager itself.
# WHY not of the node's port (BB-249): a run that looks for the node in another folder or on another port
# finds none there, and its rollback then left the person's node and read front stopped for good.
install_services_running() {
    local label name
    if command -v launchctl >/dev/null 2>&1; then
        for label in $BLACKBOX_LAUNCHD_LABELS; do
            launchctl print "gui/$(id -u)/$label" >/dev/null 2>&1 && printf 'launchd %s\n' "$label"
        done
    fi
    if command -v systemctl >/dev/null 2>&1; then
        for name in $BLACKBOX_SERVICE_NAMES; do
            systemctl is-active --quiet "$name" 2>/dev/null && printf 'systemd %s\n' "$name"
            systemctl --user is-active --quiet "$name" 2>/dev/null && printf 'systemd-user %s\n' "$name"
        done
    fi
    return 0
}

# When an upgrade began, as the time of an empty file (agent_hooks.hermes_load UPGRADE_BEGAN). WHY: a Hermes started while
# the plugin is replaced may not load it; the dashboard looks for such a session from this moment on, not from the end.
note_upgrade_began() {
    install_existed_before "$BLACKBOX_HOME" || return 0   # a first install: no agent ran with Blackbox before
    BLACKBOX_UPGRADE=true
    : >"$BLACKBOX_HOME/upgrade-began" 2>/dev/null || true
}

install_record_begin() {
    local path
    note_upgrade_began
    INSTALL_RECORD_DIR="$(mktemp -d)"
    mkdir -p "$INSTALL_RECORD_DIR/copies"
    : >"$INSTALL_RECORD_DIR/absent"
    : >"$INSTALL_RECORD_DIR/saved"
    : >"$INSTALL_RECORD_DIR/started-pids"
    # Its contents (install_record_note copies a link as a link): see own_settings_write.
    if [ -f "$HERMES_HOME/config.yaml" ]; then
        cat "$HERMES_HOME/config.yaml" >"$INSTALL_RECORD_DIR/settings-before" || true
        cp "$INSTALL_RECORD_DIR/settings-before" "$INSTALL_RECORD_DIR/settings-known"
    fi
    while IFS= read -r path; do install_record_note "$path" created; done < <(install_created_paths)
    while IFS= read -r path; do install_record_note "$path" rewritten; done < <(install_rewritten_files)
    system_packages_absent >"$INSTALL_RECORD_DIR/packages-absent"
    # WHY only when Docker answers both listings: a run that then opens Docker Desktop itself, or a
    # listing that failed, would take the store that was always there for its own, and a rollback
    # would delete it with its data volume. No file: a rollback removes nothing from Docker.
    local docker_before
    if docker_before="$(blackbox_store_docker_objects)"; then
        printf '%s\n' "$docker_before" >"$INSTALL_RECORD_DIR/docker-before"
    fi
    if [ -d "$BLACKBOX_USER_BIN_DIR" ]; then
        ls -A "$BLACKBOX_USER_BIN_DIR" >"$INSTALL_RECORD_DIR/user-bin-before"
    fi
    # An agent home that already existed (a caller made the folder before running setup) is not
    # removed whole on rollback; what this attempt added inside it is (FIX-0571: an environment
    # and a package cache, 1.9 GB, stayed while the rollback said nothing was left). `blackbox
    # setup` says which entries were the person's before it or its Hermes wrote there (FIX-PENDING-8460a7:
    # Hermes's start-up skeleton and the engine-link record stayed); a direct run lists the home.
    if ! install_existed_before "$HERMES_HOME"; then
        :   # made by this run (its lock): in the absent list, it goes whole
    elif [ -d "$HERMES_HOME" ] && [ -n "${BLACKBOX_AGENT_HOME_BEFORE+given}" ]; then
        printf '%s\n' "$BLACKBOX_AGENT_HOME_BEFORE" | grep -v '^$' >"$INSTALL_RECORD_DIR/hermes-home-before" || true
    elif [ -d "$HERMES_HOME" ]; then
        ls -A "$HERMES_HOME" >"$INSTALL_RECORD_DIR/hermes-home-before"
    fi
    if [ -d "$BLACKBOX_INSTALL_ROOT/.git" ]; then
        git -C "$BLACKBOX_INSTALL_ROOT" rev-parse -q --verify HEAD >"$INSTALL_RECORD_DIR/repo-head" 2>/dev/null || true
        # The checkout's file set as it is (an upgrade may narrow it: apply_checkout_layout).
        if [ "$(git -C "$BLACKBOX_INSTALL_ROOT" config --bool core.sparseCheckout 2>/dev/null)" = true ] &&
            [ -f "$BLACKBOX_INSTALL_ROOT/.git/info/sparse-checkout" ]; then
            cp "$BLACKBOX_INSTALL_ROOT/.git/info/sparse-checkout" "$INSTALL_RECORD_DIR/sparse-before"
        else
            : >"$INSTALL_RECORD_DIR/sparse-was-off"
        fi
    fi
    # Blackbox's own node, not whatever else answers on its port (a foreign node is moved off).
    if blackbox_has_dkg_state && blackbox_dkg_answers 2>/dev/null; then
        : >"$INSTALL_RECORD_DIR/node-was-running"
    fi
    install_services_running >"$INSTALL_RECORD_DIR/services-running"
    if ! rollback_ran_before blackbox-dashboard && [ -n "$(blackbox_dashboard_pids)" ]; then
        : >"$INSTALL_RECORD_DIR/dashboard-ran-alone"
    fi
    if [ -n "${USER:-}" ] && [ -e "$BLACKBOX_LINGER_DIR/$USER" ]; then
        : >"$INSTALL_RECORD_DIR/linger-was-on"
    fi
    # The system protection helper is root's (a LaunchDaemon): it is not copied, only noted, and
    # one this run installs is uninstalled through itself on rollback (rollback_system_protection).
    install_path_exists "$BLACKBOX_HELPER_DAEMON" || : >"$INSTALL_RECORD_DIR/helper-was-absent"
    install_manifest_begin
    trap install_record_on_exit EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

# ── The install manifest: what this installer put on the machine besides Blackbox (KI-610/611) ──
# `blackbox uninstall` (setup/install_manifest.py) takes exactly this away: folders made for
# Blackbox's services when empty (own-dir), and on the person's yes the Hermes host this run set
# up (host / host-dir) and the lines it appended to shell startup files (host-append, byte for
# byte). Only what did NOT exist before this run is listed: a Hermes the person had is never in it.
# Kept across upgrades: each run adds what it made.
# The command that removes system package $1 (said, never run: it needs an administrator).
system_package_removal() {
    if command -v apt-get >/dev/null 2>&1; then printf 'sudo apt-get remove %s' "$1"; else printf 'sudo dnf remove %s' "$1"; fi
}

install_host_paths() {
    # ~/.nvm: the Node the DKG node runs on, when ensure_node had to install it (nvm's own lines in
    # the shell startup files are caught as an append below).
    printf '%s\n' "$BLACKBOX_INSTALL_ROOT" "$HERMES_HOME" \
        "$HOME/.local/bin/hermes" "$HOME/.local/bin/hermes-acp" "$HOME/.local/bin/hermes-agent" \
        "$HOME/.local/bin/uv" "$HOME/.local/bin/uvx" "$HOME/.local/share/uv" \
        "$HOME/.config/openui/telemetry.json" "$HOME/.npm/_prebuilds" "$HOME/.nvm" \
        "$HOME/.local/state/hermes" \
        "$HOME/.npm" "$HOME/.cache/uv"   # Hermes's gateway locks (KI-654); npm's and uv's caches (KI-650/651)
}

install_own_dirs() {
    # ~/.config/systemd too: made around the user units' folder, removed when empty (KI-654).
    printf '%s\n' "$HOME/Library/LaunchAgents" "$HOME/.config/systemd/user" "$HOME/.config/systemd"
}

install_startup_files() {
    local name
    for name in $BLACKBOX_STARTUP_FILES; do
        printf '%s\n' "$HOME/$name"
    done
}

# Before the first change: each missing host path (and each missing folder above it, inside the
# home), each missing own folder, and a copy of each shell startup file as it is.
install_manifest_begin() {
    local path parent key
    mkdir -p "$INSTALL_RECORD_DIR/startup"
    : >"$INSTALL_RECORD_DIR/made"
    while IFS= read -r path; do
        install_existed_before "$path" && continue
        printf 'host\t%s\n' "$path" >>"$INSTALL_RECORD_DIR/made"
        parent="$(dirname "$path")"
        while [ "$parent" != "$HOME" ] && [ "$parent" != "/" ] && ! install_existed_before "$parent"; do
            printf 'host-dir\t%s\n' "$parent" >>"$INSTALL_RECORD_DIR/made"
            parent="$(dirname "$parent")"
        done
    done < <(install_host_paths)
    while IFS= read -r path; do
        install_path_exists "$path" || printf 'own-dir\t%s\n' "$path" >>"$INSTALL_RECORD_DIR/made"
    done < <(install_own_dirs)
    # The optional components this run may add (KI-629): uninstall removes exactly these.
    install_path_exists "$BLACKBOX_HELPER_DAEMON" || printf 'system-helper\t%s\n' "$BLACKBOX_HELPER_DAEMON" >>"$INSTALL_RECORD_DIR/made"
    while IFS= read -r path; do
        printf 'system-package\t%s\n' "$path" >>"$INSTALL_RECORD_DIR/made"
    done < <(system_packages_absent)
    install_path_exists "$BLACKBOX_HOME/notifier" || printf 'notifier\t%s\n' "$BLACKBOX_HOME/notifier" >>"$INSTALL_RECORD_DIR/made"
    # Linux: lingering (ensure_user_lingering) is a system setting; when this run turns it on,
    # uninstall turns it off again. Written only if it is on at the end (install_manifest_write).
    path="$BLACKBOX_LINGER_DIR/$(id -un)"
    if command -v loginctl >/dev/null 2>&1 && ! install_path_exists "$path"; then
        printf 'own-linger\t%s\n' "$path" >>"$INSTALL_RECORD_DIR/made"
    fi
    while IFS= read -r path; do
        key="$(printf '%s' "$path" | cksum | cut -d' ' -f1)"
        if [ -f "$path" ]; then cp -p "$path" "$INSTALL_RECORD_DIR/startup/$key"; fi
    done < <(install_startup_files)
}

# On success: what exists now of what was missing, and the exact text added to each startup file.
install_manifest_write() {
    local folder="$BLACKBOX_HOME/install-manifest" kind path key before size block
    [ -n "$INSTALL_RECORD_DIR" ] && [ -d "$BLACKBOX_HOME" ] || return 0
    mkdir -p "$folder/blocks"
    touch "$folder/manifest.tsv"
    # When the first install wrote it: what appears later in a folder the person installs their own
    # tools into (~/.nvm's global npm packages) is theirs, and uninstall keeps it (KI-654).
    # Its own time is the stamp (to the nanosecond); written once, so an upgrade run keeps the first.
    [ -e "$folder/installed-at" ] || : >"$folder/installed-at"
    while IFS="$(printf '\t')" read -r kind path; do
        if [ "$kind" = system-package ]; then
            system_package_installed "$path" || continue   # added by this install: named by uninstall
        else
            install_path_exists "$path" || continue
        fi
        grep -qxF "$kind	$path" "$folder/manifest.tsv" || printf '%s\t%s\n' "$kind" "$path" >>"$folder/manifest.tsv"
    done <"$INSTALL_RECORD_DIR/made"
    # Inside a ~/.hermes that was there before (the person's: install_record_begin listed it), each entry this
    # run added: a host removal takes Hermes's machinery it put there and names the rest (BB-LINUX-108).
    # Only for a host this installer set up (its checkout is in the list): in `blackbox setup`, or on a host
    # that was there before, what the person's own Hermes makes is theirs.
    if [ -f "$INSTALL_RECORD_DIR/hermes-home-before" ] && [ -d "$HERMES_HOME" ] && [ "${BLACKBOX_SETUP_ONLY:-false}" != true ] &&
        grep -qxF "host	$BLACKBOX_INSTALL_ROOT" "$folder/manifest.tsv"; then
        for path in "$HERMES_HOME"/* "$HERMES_HOME"/.[!.]*; do
            install_path_exists "$path" && [ "$path" != "$BLACKBOX_HOME" ] || continue   # Blackbox's own home: purge's
            grep -qxF -- "$(basename "$path")" "$INSTALL_RECORD_DIR/hermes-home-before" && continue
            grep -qxF "hermes-part	$path" "$folder/manifest.tsv" || printf 'hermes-part\t%s\n' "$path" >>"$folder/manifest.tsv"
        done
    fi
    # The commands moved aside, uninstall puts them back: every one that is there, so one from an earlier
    # install whose list is gone (an uninstall that kept Hermes) is known again.
    for path in $BLACKBOX_HERMES_COMMANDS; do
        for before in "$BLACKBOX_USER_BIN_DIR/$path".before-blackbox*; do
            install_path_exists "$before" || continue
            key="$(printf 'set-aside\t%s\t%s' "$BLACKBOX_USER_BIN_DIR/$path" "$before")"
            grep -qxF -- "$key" "$folder/manifest.tsv" || printf '%s\n' "$key" >>"$folder/manifest.tsv"
        done
    done
    while IFS= read -r path; do
        [ -f "$path" ] || continue
        key="$(printf '%s' "$path" | cksum | cut -d' ' -f1)"
        before="$INSTALL_RECORD_DIR/startup/$key"
        block="$folder/blocks/$key.$(date +%s)"
        if [ ! -f "$before" ]; then
            cp "$path" "$block"                              # the file is new: all of it is the installer's
        else
            size="$(wc -c <"$before" | tr -d ' ')"
            head -c "$size" "$path" | cmp -s - "$before" || continue   # not a plain append: left alone
            tail -c +"$((size + 1))" "$path" >"$block"
        fi
        if [ -s "$block" ]; then
            printf 'host-append\t%s\t%s\n' "$path" "$(basename "$block")" >>"$folder/manifest.tsv"
        else
            rm -f "$block"
        fi
    done < <(install_startup_files)
}

# A process this run started outside any service (the dashboard before its service exists, a
# direct node start) — stopped on rollback. Only pids recorded here are ever signalled.
install_record_started_pid() {
    [ -n "$INSTALL_RECORD_DIR" ] && [ -n "${1:-}" ] || return 0
    printf '%s\n' "$1" >>"$INSTALL_RECORD_DIR/started-pids"
}

install_record_commit() {
    install_manifest_write || true   # the uninstall's list; a failure here never undoes a good install
    if [ "${BLACKBOX_CHECKOUT_MANAGED:-false}" = true ] && [ -d "$BLACKBOX_INSTALL_ROOT/.git" ]; then
        : >"$BLACKBOX_INSTALL_ROOT/$BLACKBOX_CHECKOUT_MARK" 2>/dev/null || true   # this checkout is the installer's
    fi
    INSTALL_RECORD_COMMITTED=true
    trap - EXIT INT TERM
    trap release_install_lock EXIT   # the rest of the run (dashboard, next steps) still holds the lock
    [ -n "$INSTALL_RECORD_DIR" ] && rm -rf "$INSTALL_RECORD_DIR"
    INSTALL_RECORD_DIR=""
}

install_record_on_exit() {
    local code=$?
    # First, before anything that takes time: ends the timer of a question Ctrl+C stopped. macOS's bash 3.2 leaves it armed,
    # and loops for good when it runs out during the rollback (BB-INSTALL-015). WHY not `trap '' ALRM`: every program the
    # rollback starts again would ignore that signal too.
    IFS= read -r -t 1 _ </dev/null || true
    trap - EXIT
    trap '' INT TERM   # a second Ctrl+C never cuts the rollback short, nor a program it runs (BB-INSTALL-012)
    if [ -n "$INSTALL_RECORD_DIR" ] && [ "$INSTALL_RECORD_COMMITTED" != true ]; then
        [ "$code" -ne 0 ] || code=1
        set +e
        rollback_install
        [ "$INSTALL_RECORD_KEEP" = true ] || rm -rf "$INSTALL_RECORD_DIR"
    fi
    forget_helper_download
    release_install_lock
    exit "$code"
}

rollback_install() {
    echo ""
    err "Blackbox was not installed. Putting this machine back the way it was ..."
    rollback_system_protection   # first: the helper puts DNS and the firewall back before anything stops
    rollback_stop_started
    # Before anything is put back: a dashboard running this run's code writes the startup files and launchers again.
    [ "${INSTALL_ONLY_LOOKED:-false}" = true ] || stop_dashboard_and_wait "Stopping the Blackbox dashboard while the files are put back."
    rollback_services
    move_blazegraph back || warn "Could not bring back the Blazegraph container; the node's next start settles it."
    rollback_docker_store
    rollback_docker_desktop
    rollback_node_folder   # before rollback_files, which removes the folder it was moved into
    rollback_launchers   # before rollback_files: a set-aside command goes back over the new one
    rollback_keeps_saved_settings   # before rollback_files, which would put the earlier ones back
    rollback_files
    rollback_repo_head
    rollback_checkout_layout
    rollback_restart_previous
    rollback_restart_services
    # Said only after looking (KI-609's lesson: a check mark is a check, never an assumption), and before the old dashboard
    # runs again: up to 1.5.0 it copies the plugin anew as it starts, which then read as "not restored".
    local left
    left="$(rollback_leftovers)"
    rollback_restart_dashboard
    rollback_confirm_services
    if [ -z "$left" ]; then
        ok "Checked: the Blackbox program and your settings are as they were before this attempt."
    else
        warn "Not everything could be put back; still here:"
        printf '%s\n' "$left" | sed 's/^/    /' >&2
    fi
    # Always said: rollback_leftovers does not look at these (BB-INSTALL-021, BB-INSTALL-022).
    step "Some newer Blackbox files may remain (its command, its system helper, the agents' sandbox), and coding agents"
    step "protected during this attempt may still have Blackbox's hooks in their settings. Running the installer again uses them."
    step "Fix the reason shown above, then run the installer again."
}

# What the rollback could not undo, one line each (nothing when the machine is as it was): a
# path this run created that is still there, a rewritten file that differs from its copy, a
# checkout on another commit than before.
rollback_leftovers() {
    local path copy before
    while IFS= read -r path; do
        [ -n "$path" ] && install_path_removable "$path" && rollback_left "$path" && printf '%s\n' "$path"
    done <"$INSTALL_RECORD_DIR/absent"
    while IFS="$(printf '\t')" read -r path copy; do
        # Not Python's caches: what runs from the restored folder writes them there at once (BB-328).
        if [ -n "$path" ] && [ "$path" != "$INSTALL_KEPT_SETTINGS" ] && install_path_removable "$path" && ! diff -rq -x __pycache__ "$copy" "$path" >/dev/null 2>&1; then
            printf '%s (not restored)\n' "$path"
        fi
    done <"$INSTALL_RECORD_DIR/saved"
    [ -z "$INSTALL_KEPT_SETTINGS" ] || printf '%s (as it was saved while this ran)\n' "$INSTALL_KEPT_SETTINGS"
    rollback_new_in_hermes_home | while IFS= read -r path; do
        [ "$path" != "$INSTALL_KEPT_SETTINGS" ] && rollback_left "$path" && printf '%s\n' "$path"
    done
    while IFS="$(printf '\t')" read -r path copy; do
        install_path_exists "$copy" && printf '%s (not restored; kept as %s)\n' "$path" "$copy"
    done < <(cat "$INSTALL_RECORD_DIR/launchers-aside" 2>/dev/null)
    if [ -e "$INSTALL_RECORD_DIR/helper-was-absent" ] && install_path_exists "$BLACKBOX_HELPER_DAEMON"; then
        printf '%s (the system protection helper)\n' "$BLACKBOX_HELPER_DAEMON"
    fi
    while IFS= read -r path; do
        [ -n "$path" ] && system_package_installed "$path" &&
            printf '%s (a system package installed during this attempt; kept, other programs may use it — remove it with: %s)\n' \
                "$path" "$(system_package_removal "$path")"
    done < <(cat "$INSTALL_RECORD_DIR/packages-absent" 2>/dev/null)
    if [ -s "$INSTALL_RECORD_DIR/repo-head" ] && [ -d "$BLACKBOX_INSTALL_ROOT/.git" ]; then
        before="$(cat "$INSTALL_RECORD_DIR/repo-head")"
        [ "$(git -C "$BLACKBOX_INSTALL_ROOT" rev-parse -q --verify HEAD 2>/dev/null)" = "$before" ] ||
            printf '%s (not back on %s)\n' "$BLACKBOX_INSTALL_ROOT" "${before:0:12}"
    fi
    return 0
}

# A system protection helper this run installed is uninstalled through itself (it restores DNS and
# the firewall from its own saved state); one that was there before is left as it is.
rollback_system_protection() {
    [ -e "$INSTALL_RECORD_DIR/helper-was-absent" ] && install_path_exists "$BLACKBOX_HELPER_DAEMON" || return 0
    step "Taking the system protection helper away again ($BLACKBOX_ADMIN_PROMPT)."
    if sudo_with_tty "$BLACKBOX_HELPER_PROGRAM" uninstall >/dev/null 2>&1; then
        rm -f "$BLACKBOX_HELPER_KEY_DIR/plan.key"   # this run's: there was no helper before it
        rmdir "$BLACKBOX_HELPER_KEY_DIR" 2>/dev/null
    else
        warn "Could not remove the system protection helper (it changes nothing without Blackbox, and the next install takes it over); remove it with: sudo $(printf '%q' "$BLACKBOX_HELPER_PROGRAM") uninstall"
    fi
    forget_sudo
    return 0
}

rollback_stop_started() {
    local pid
    while IFS= read -r pid; do
        [ -n "$pid" ] && kill "$pid" 2>/dev/null
    done <"$INSTALL_RECORD_DIR/started-pids"
    if [ ! -e "$INSTALL_RECORD_DIR/node-was-running" ] && [ -x "$BLACKBOX_DKG_BIN" ]; then
        blackbox_dkg_control stop >/dev/null 2>&1
        blackbox_dkg stop >/dev/null 2>&1
    fi
}

install_record_was_absent() {
    grep -qxF -- "$1" "$INSTALL_RECORD_DIR/absent"
}

# Unregister every service whose definition this run created (its file comes off in
# rollback_files). A service that existed before keeps running; its file is restored.
rollback_services() {
    local label name unit
    for label in $BLACKBOX_LAUNCHD_LABELS; do
        if install_record_was_absent "$HOME/Library/LaunchAgents/$label.plist" &&
            command -v launchctl >/dev/null 2>&1; then
            launchctl bootout "gui/$(id -u)/$label" >/dev/null 2>&1
        fi
    done
    command -v systemctl >/dev/null 2>&1 || return 0
    for name in $BLACKBOX_SERVICE_NAMES; do
        unit="$HOME/.config/systemd/user/$name.service"
        if install_record_was_absent "$unit" && [ -e "$unit" ]; then
            systemctl --user disable --now "$name" >/dev/null 2>&1
        fi
        unit="$BLACKBOX_SYSTEMD_DIR/$name.service"
        if install_record_was_absent "$unit" && [ -e "$unit" ]; then
            systemctl disable --now "$name" >/dev/null 2>&1
        fi
    done
    systemctl --user daemon-reload >/dev/null 2>&1
    [ -w "$BLACKBOX_SYSTEMD_DIR" ] && systemctl daemon-reload >/dev/null 2>&1
    if [ ! -e "$INSTALL_RECORD_DIR/linger-was-on" ] && [ -n "${USER:-}" ] &&
        [ -e "$BLACKBOX_LINGER_DIR/$USER" ] && command -v loginctl >/dev/null 2>&1; then
        loginctl disable-linger "$USER" >/dev/null 2>&1
    fi
    return 0
}

# Remove the Docker store containers and volumes this run created (never one that existed).
rollback_docker_store() {
    local kind name
    [ -f "$INSTALL_RECORD_DIR/docker-before" ] || return 0   # not known what was there before: nothing is removed
    docker_answers || return 0
    blackbox_store_docker_objects | while read -r kind name; do
        grep -qxF -- "$kind $name" "$INSTALL_RECORD_DIR/docker-before" && continue
        case "$kind" in
            container) docker rm -f "$name" >/dev/null 2>&1 ;;
            volume) docker volume rm -f "$name" >/dev/null 2>&1 ;;
        esac
    done
    return 0
}

# Docker Desktop that this run opened is closed again (its store containers are already gone).
rollback_docker_desktop() {
    [ "${BLACKBOX_OPENED_DOCKER_DESKTOP:-false}" = true ] || return 0
    osascript -e 'quit app "Docker"' >/dev/null 2>&1
    return 0
}

# The node's folder this run moved (install_record_node_move) goes back where it was, with its keys. When it can not,
# it stays where it is and is named: nothing below deletes it.
rollback_node_folder() {
    local from to list
    # node-copied: from another disk, so the first folder was never touched and the copy may go.
    [ -s "$INSTALL_RECORD_DIR/node-moved" ] && [ ! -e "$INSTALL_RECORD_DIR/node-copied" ] || return 0
    IFS="$(printf '\t')" read -r from to <"$INSTALL_RECORD_DIR/node-moved"
    install_path_exists "$to" || return 0
    if ! install_path_exists "$from" && mkdir -p "$(dirname "$from")" && mv "$to" "$from"; then
        ok "Blackbox's DKG node is back at $from, with its keys."
        return 0
    fi
    INSTALL_KEPT_NODE="$to"
    warn "Blackbox's DKG node could not go back to $from. It is kept, with its keys, at $to."
    for list in saved absent; do   # its settings stay beside its keys
        grep -vF -- "$from/" "$INSTALL_RECORD_DIR/$list" >"$INSTALL_RECORD_DIR/$list.kept"
        mv "$INSTALL_RECORD_DIR/$list.kept" "$INSTALL_RECORD_DIR/$list"
    done
    return 0
}

# Runs "$@", a command of this installer's own that writes config.yaml, and remembers the file it left
# ($INSTALL_RECORD_DIR/settings-known): a rollback puts the earlier file back only over the one found at the start or
# one remembered here (BB-INSTALL-011). WHY only when the file was known just before: a write of ours on top of what
# the person saved holds their change too, so it is not ours to take back.
own_settings_write() {
    local answer=0 known=false
    settings_are_known && known=true
    "$@" || answer=$?
    if [ "$known" = true ] && [ "$answer" -eq 0 ] && [ -f "$HERMES_HOME/config.yaml" ]; then
        cat "$HERMES_HOME/config.yaml" >"$INSTALL_RECORD_DIR/settings-known" || true
    fi
    return "$answer"
}

# Whether config.yaml is what this run found, or what it last wrote itself (neither there: it is).
settings_are_known() {
    [ -n "${INSTALL_RECORD_DIR:-}" ] || return 1
    if [ -f "$HERMES_HOME/config.yaml" ]; then
        cmp -s "$HERMES_HOME/config.yaml" "$INSTALL_RECORD_DIR/settings-known"
    else
        [ ! -e "$INSTALL_RECORD_DIR/settings-known" ]
    fi
}

# config.yaml that someone else saved during this run (the dashboard, Hermes, an editor) stays as they saved it: the
# earlier file would take a Block the person just switched on back to Audit (BB-INSTALL-011). An empty or missing file is
# no saved setting. What this installer added to it may stay: settings for a Blackbox that is not there change nothing.
rollback_keeps_saved_settings() {
    local settings="$HERMES_HOME/config.yaml" before="$INSTALL_RECORD_DIR/settings-before"
    if [ -z "$INSTALL_KEPT_SETTINGS" ]; then
        [ -s "$settings" ] && ! settings_are_known || return 0
        INSTALL_KEPT_SETTINGS="$settings"
    fi
    [ -n "$INSTALL_KEPT_NODE" ] || rollback_node_place_in_settings "$settings" "$before"
    if [ -f "$before" ]; then
        INSTALL_RECORD_KEEP=true
        warn "$settings was changed while this ran, so it stays as it was saved. The one from before is kept as $before"
        step "Copy that file somewhere safe if you still want it: a restart can clear that folder."
    else
        warn "$settings was saved while this ran, so it stays."
    fi
    return 0
}

# In settings that stay ($1), where this run put the node is again what the file from before ($2) says, or nothing: the
# node is back there, and an older Blackbox would look for it in a folder that is gone. Only lines holding exactly this
# run's own values; awk, because the environment with a YAML reader may be what failed.
rollback_node_place_in_settings() {
    local real="$1" before="$2" link attempt
    while [ -L "$real" ]; do
        link="$(readlink "$real")"
        case "$link" in /*) real="$link" ;; *) real="$(dirname "$real")/$link" ;; esac
    done
    [ -f "$before" ] || before=/dev/null
    for attempt in 1 2 3; do
        cp -p "$real" "$real.blackbox-restore-$$" && cat "$real" >"$INSTALL_RECORD_DIR/settings-now" || break
        OUR_HOME="$BLACKBOX_DKG_HOME" OUR_BIN="$BLACKBOX_DKG_BIN" OUR_URL="${BLACKBOX_DKG_DAEMON_URL%/}" awk '
            function depth(line) { match(line, /^ */); return RLENGTH }
            function key(line) { if (line !~ /^ +dkg_(home|bin|url):/) return ""; sub(/^ +/, "", line); sub(/:.*/, "", line); return line }
            function value(line) { sub(/^[^:]*:[ \t]*/, "", line); sub(/[ \t\r]+$/, "", line); return line }
            function plain(text) { return text ~ /^".*"$/ || text ~ /^\047.*\047$/ ? substr(text, 2, length(text) - 2) : text }
            function done(line,    name) {
                name = key(line)
                if (first) { if (name != "" && !(name in earlier)) earlier[name] = value(line); return }
                if (name != "" && plain(value(line)) == ours[name] && !(name in earlier)) return
                if (name != "" && plain(value(line)) == ours[name]) line = substr(line, 1, depth(line)) name ": " earlier[name]
                print line
            }
            function flush() { if (held != "") done(held); held = "" }
            BEGIN { ours["dkg_home"] = ENVIRON["OUR_HOME"]; ours["dkg_bin"] = ENVIRON["OUR_BIN"]; ours["dkg_url"] = ENVIRON["OUR_URL"] }
            FILENAME != file { flush(); file = FILENAME; first = (FILENAME == ARGV[1]) }
            held != "" && /[^ ]/ && depth($0) > depth(held) { sub(/^ +/, ""); held = held " " $0; next }   # a long value goes on
            { flush() }
            key($0) != "" { held = $0; next }
            { done($0) }
            END { flush() }' "$before" "$INSTALL_RECORD_DIR/settings-now" >"$real.blackbox-restore-$$" || break
        cmp -s "$real" "$INSTALL_RECORD_DIR/settings-now" || continue   # saved again meanwhile: from what it holds now
        mv -f "$real.blackbox-restore-$$" "$real" && return 0
    done
    rm -f "$real.blackbox-restore-$$"
    warn "Check dkg_home, dkg_bin and dkg_url in $1: they may name a node folder that is gone."
    return 0
}

# Puts back every rewritten file, then removes every path that did not exist, deepest first.
# Puts the saved *copy* back at *path*: made whole beside, then renamed into place, and what was there is deleted only
# after that. So a program that reads it meanwhile never finds it half there, and when the copy can not be made (a full
# disk) what is there stays. A folder's copy is made beside its PARENT folder (plugins/ holds only plugins).
rollback_put_back() {
    local path="$1" copy="$2" beside
    mkdir -p "$(dirname "$path")"
    if { [ -f "$copy" ] || [ -L "$copy" ]; } && [ ! -d "$path" ]; then
        if cp -pP "$copy" "$path.blackbox-restore-$$" && mv -f "$path.blackbox-restore-$$" "$path"; then
            return 0
        fi
        rm -f "$path.blackbox-restore-$$"
    else
        beside="$(dirname "$(dirname "$path")")/.blackbox-rollback-$$-$(basename "$path")"
        rm -rf "$beside" "$beside".* 2>/dev/null
        if cp -pRP "$copy" "$beside" && rollback_swap_in "$beside" "$path"; then
            rm -rf "$beside".* 2>/dev/null
            return 0
        fi
        rm -rf "$beside" 2>/dev/null
    fi
    INSTALL_RECORD_KEEP=true
    warn "Could not restore $path (a copy is in $copy). Put it back before you restart this machine: a restart can clear that folder."
    return 0
}

# Renames *staged* to *path*; what is there waits as "<staged>.<n>" until the caller deletes it. WHY more than once: a
# hook still running from the folder writes its Python cache between the two renames, and `mv` then puts *staged* INTO
# the folder that is there again (KI-644, BB-INSTALL-004). Fails with what was there first back in its place.
rollback_swap_in() {
    local staged="$1" path="$2" attempt inside
    inside="$path/$(basename "$staged")"
    for attempt in 1 2 3 4 5; do
        if install_path_exists "$path"; then
            mv "$path" "$staged.$attempt" 2>/dev/null || break
        fi
        mv "$staged" "$path" 2>/dev/null
        install_path_exists "$inside" || install_path_exists "$staged" || return 0
        if install_path_exists "$inside"; then mv "$inside" "$staged"; fi
    done
    if install_path_exists "$staged.1"; then
        rm -rf "$path" 2>/dev/null
        install_path_exists "$path" || mv "$staged.1" "$path"
    fi
    return 1
}

# The commands set_old_launchers_aside moved go back under their own names.
rollback_launchers() {
    local path aside
    [ -f "$INSTALL_RECORD_DIR/launchers-aside" ] || return 0
    while IFS="$(printf '\t')" read -r path aside; do
        install_path_exists "$aside" || continue
        rm -f "$path"   # first: `mv` onto a link to a folder would move INTO that folder
        mv "$aside" "$path" || warn "Could not put $path back; it is kept as $aside."
    done <"$INSTALL_RECORD_DIR/launchers-aside"
    return 0
}

rollback_files() {
    local path copy
    while IFS="$(printf '\t')" read -r path copy; do
        if [ -z "$path" ] || [ "$path" = "$INSTALL_KEPT_SETTINGS" ] || ! install_path_removable "$path"; then
            continue
        fi
        rollback_put_back "$path" "$copy"
    done <"$INSTALL_RECORD_DIR/saved"
    # New commands in a command folder that already existed (a folder this run created is
    # in the absent list and goes as a whole).
    if [ -f "$INSTALL_RECORD_DIR/user-bin-before" ] && [ -d "$BLACKBOX_USER_BIN_DIR" ]; then
        ls -A "$BLACKBOX_USER_BIN_DIR" | while IFS= read -r name; do
            grep -qxF -- "$name" "$INSTALL_RECORD_DIR/user-bin-before" || rm -rf "${BLACKBOX_USER_BIN_DIR:?}/$name"
        done
    fi
    sort -r "$INSTALL_RECORD_DIR/absent" | while IFS= read -r path; do
        if install_path_removable "$path"; then
            rollback_remove "$path"
        fi
    done
    rollback_new_in_hermes_home | while IFS= read -r path; do
        install_path_removable "$path" && rollback_remove "$path"
    done
    return 0
}

# Removes $1 whole, except the install lock when it lies inside: the lock is held until this run ends, and
# release_install_lock then takes it and the folders it made (on a clean machine ~/.hermes and
# ~/.hermes/blackbox: they were not there before, so they go; BB-LINUX-108's rollback side).
# The node's folder that could not be moved back (INSTALL_KEPT_NODE), and settings
# someone saved meanwhile (INSTALL_KEPT_SETTINGS), stay in the same way.
rollback_remove() {
    local entry kept holds=false
    for kept in "$INSTALL_LOCK_DIR" "$INSTALL_KEPT_NODE" "$INSTALL_KEPT_SETTINGS"; do
        [ -n "$kept" ] || continue
        case "$1/" in "$kept"/*) return 0 ;; esac
        case "$kept/" in "$1"/*) holds=true ;; esac
    done
    [ "$holds" = true ] || { rm -rf "$1"; return 0; }
    for entry in "$1"/* "$1"/.[!.]* "$1"/..?*; do
        install_path_exists "$entry" && rollback_remove "$entry"
    done
    rmdir "$1" 2>/dev/null || true   # empty: no lock is held in it
    return 0
}

# Whether $1 is still here after the rollback: a folder on the way to the lock counts only when it holds
# more than the way to the lock (release_install_lock takes that right after).
rollback_left() {
    local entry
    install_path_exists "$1" || return 1
    case "$INSTALL_LOCK_DIR/" in
        "$1"/*) ;;
        *) return 0 ;;
    esac
    while IFS= read -r entry; do
        case "$INSTALL_LOCK_DIR/" in "$entry"/*) continue ;; esac   # a folder on the way, or the lock
        case "$entry" in "$INSTALL_LOCK_DIR"/*) continue ;; esac   # inside the lock (its pid)
        return 0
    done < <(find "$1" -mindepth 1 2>/dev/null)
    return 1
}

# The entries of an agent home that existed before this attempt and that the attempt added.
rollback_new_in_hermes_home() {
    [ -f "$INSTALL_RECORD_DIR/hermes-home-before" ] && [ -d "$HERMES_HOME" ] || return 0
    ls -A "$HERMES_HOME" | while IFS= read -r name; do
        grep -qxF -- "$name" "$INSTALL_RECORD_DIR/hermes-home-before" || printf '%s\n' "$HERMES_HOME/$name"
    done
}

# An existing checkout that this run moved to a new commit goes back to the commit it had.
rollback_repo_head() {
    local before
    [ -s "$INSTALL_RECORD_DIR/repo-head" ] && [ -d "$BLACKBOX_INSTALL_ROOT/.git" ] || return 0
    before="$(cat "$INSTALL_RECORD_DIR/repo-head")"
    [ "$(blackbox_git -C "$BLACKBOX_INSTALL_ROOT" rev-parse -q --verify HEAD 2>/dev/null)" = "$before" ] && return 0
    blackbox_git -C "$BLACKBOX_INSTALL_ROOT" reset -q --keep "$before" 2>/dev/null ||
        warn "Could not move $BLACKBOX_INSTALL_ROOT back to ${before:0:12}."
    return 0
}

# An existing checkout this run narrowed (apply_checkout_layout) gets back the file set it had.
rollback_checkout_layout() {
    local repo="$BLACKBOX_INSTALL_ROOT"
    [ -d "$repo/.git" ] || return 0
    if [ -f "$INSTALL_RECORD_DIR/sparse-before" ]; then
        cmp -s "$INSTALL_RECORD_DIR/sparse-before" "$repo/.git/info/sparse-checkout" && return 0
        cp "$INSTALL_RECORD_DIR/sparse-before" "$repo/.git/info/sparse-checkout"
        blackbox_git -C "$repo" sparse-checkout reapply >/dev/null 2>&1 || blackbox_git -C "$repo" read-tree -mu HEAD >/dev/null 2>&1 ||
            warn "Could not give $repo back the files it had."
    elif [ -e "$INSTALL_RECORD_DIR/sparse-was-off" ] &&
        [ "$(blackbox_git -C "$repo" config --bool core.sparseCheckout 2>/dev/null)" = true ]; then
        blackbox_git -C "$repo" sparse-checkout disable >/dev/null 2>&1 ||
            { blackbox_git -C "$repo" config core.sparseCheckout false && blackbox_git -C "$repo" read-tree -mu HEAD >/dev/null 2>&1; } ||
            warn "Could not give $repo back the files it had."
    fi
    return 0
}

# Whether the service UNIT (blackbox-dkg …) ran before this run, under any manager: a launchd label ends in
# the systemd unit's name (ai.umanitek.blackbox-dkg).
rollback_ran_before() {
    grep -qE -- "[ .]$1\$" "$INSTALL_RECORD_DIR/services-running" 2>/dev/null
}

# An upgrade whose node was running before runs again on its restored settings: its service
# re-reads the definition rollback_files put back (a restart would run the failed attempt's).
rollback_restart_previous() {
    if [ -e "$INSTALL_RECORD_DIR/node-was-running" ]; then
        blackbox_dkg_control reload >/dev/null 2>&1 || blackbox_dkg start >/dev/null 2>&1 ||
            warn "Could not restart the Blackbox DKG node that was running before."
    elif rollback_ran_before blackbox-dkg; then
        # Its service ran, but not in the folder this run used (BB-249): through the service only. `dkg start`
        # would start a node in this run's folder, the second one this rollback has just taken away.
        blackbox_dkg_control reload >/dev/null 2>&1 ||
            warn "Could not restart the Blackbox DKG node that was running before."
    fi
    return 0
}

# Every other service that ran before runs again. The read front is reloaded, not only started: it runs the
# definition it was loaded with, and this run may have pointed that at a folder that is gone (BB-249). The rest
# (a curator node's own units) are started when they no longer run; one still running is not interrupted.
rollback_restart_services() {
    local manager name action
    [ -s "$INSTALL_RECORD_DIR/services-running" ] || return 0
    while read -r manager name; do
        case "$name" in
            *blackbox-dkg | *blackbox-dashboard) continue ;;   # rollback_restart_previous, rollback_restart_dashboard
            blackbox-read-front) action=restart ;;
            *) action=start ;;
        esac
        case "$manager" in
            launchd) blackbox_launchd_reload "$name" ;;
            systemd) systemctl daemon-reload; systemctl "$action" "$name" || systemctl is-active --quiet "$name" ;;
            systemd-user) systemctl --user daemon-reload; systemctl --user "$action" "$name" ;;
        esac </dev/null >/dev/null 2>&1 || warn "Could not start $name again; it ran before this install attempt."
    done <"$INSTALL_RECORD_DIR/services-running"
    return 0
}

# The URL of the node the restored service definition runs: its DKG_HOME's own port. WHY not this run's
# BLACKBOX_DKG_DAEMON_URL alone: a run that made a second node carries that one's port (BB-249).
rollback_node_url() {
    local file home="" port=""
    for file in "$HOME/Library/LaunchAgents/$BLACKBOX_DKG_LAUNCHD_LABEL.plist" \
        "$BLACKBOX_SYSTEMD_DIR/blackbox-dkg.service" "$HOME/.config/systemd/user/blackbox-dkg.service"; do
        [ -f "$file" ] || continue
        home="$(sed -nE -e 's/^Environment="?DKG_HOME=([^"]*)"?$/\1/p' \
            -e 's/.*<key>DKG_HOME<\/key>[[:space:]]*<string>([^<]*)<\/string>.*/\1/p' "$file" |
            sed -e 's/&lt;/</g' -e 's/&gt;/>/g' -e 's/&amp;/\&/g' | head -n 1)"
        [ -z "$home" ] || break
    done
    if [ -n "$home" ] && [ -f "$home/config.json" ]; then
        port="$(sed -nE 's/.*"apiPort"[[:space:]]*:[[:space:]]*([0-9]+).*/\1/p' "$home/config.json" | head -n 1)"
    fi
    if [ -n "$port" ]; then printf 'http://127.0.0.1:%s' "$port"; else printf '%s' "$BLACKBOX_DKG_DAEMON_URL"; fi
}

# What ran before is said to run again only after it answered: the node, then a lookup through the read front.
# The rules are compiled again on the way: a generation compiled while the front was away has no store to ask,
# and every lookup stayed "could not tell" after the front was back (BB-249).
rollback_confirm_services() {
    local url hermes
    [ -e "$INSTALL_RECORD_DIR/node-was-running" ] || rollback_ran_before blackbox-dkg || return 0
    url="$(rollback_node_url)"
    step "Waiting for the DKG node that ran before to answer again (up to $BLACKBOX_DKG_RUNTIME_WAIT_SECONDS seconds) ..."
    if ! BLACKBOX_DKG_DAEMON_URL="$url" blackbox_answers_within "$BLACKBOX_DKG_RUNTIME_WAIT_SECONDS" blackbox_dkg_answers; then
        warn "The DKG node that ran before does not answer at $url yet, so packages are not checked against the threat graph. Look again with: blackbox status"
        return 0
    fi
    ok "The DKG node that ran before answers again at $url."
    rollback_ran_before blackbox-read-front || return 0
    hermes="${HERMES_BIN:-}"
    [ -x "$hermes" ] || hermes="$HOME/.local/bin/hermes"
    if [ -x "$hermes" ] && rollback_compile_rules "$hermes"; then
        ok "Lookups in the threat graph answer again."
    else
        warn "Lookups in the threat graph do not answer yet. Compile the rules again with: blackbox sync"
    fi
    return 0
}

# Compiles the rules again with the restored Blackbox ($1: its hermes). An older Blackbox has no `recompile`
# (exit 2, its usage): its `sync` compiles them.
rollback_compile_rules() {
    local code=0
    rollback_run_restored "$1" blackbox read-front recompile --wait "$BLACKBOX_READ_FRONT_PROOF_WAIT_SECONDS" || code=$?
    [ "$code" -eq 2 ] || return "$code"
    rollback_run_restored "$1" blackbox sync
}

# Runs a command on the restored settings: this run's node folder and address are taken out of its environment,
# where they would win over config.yaml.
rollback_run_restored() (
    unset BLACKBOX_DKG_HOME BLACKBOX_DKG_URL BLACKBOX_DKG_DAEMON_URL BLACKBOX_DKG_PORT DKG_HOME
    export HERMES_HOME BLACKBOX_HOME
    "$@" </dev/null >/dev/null 2>&1
)

# The dashboard that ran before this run runs again once the files are back, the way it ran: through its service, which
# re-reads its restored definition (KI-455, KI-513), or on its own. One that was off stays off. WHY from the record: a
# stopped LaunchAgent is unknown to launchd, so asking now would find no service.
rollback_restart_dashboard() {
    local supervisor="" hermes="$HOME/.local/bin/hermes"
    [ "${INSTALL_ONLY_LOOKED:-false}" != true ] || return 0   # it was not stopped
    if [ -e "$INSTALL_RECORD_DIR/dashboard-ran-alone" ]; then
        [ -x "$hermes" ] || hermes="${HERMES_BIN:-$hermes}"
        mkdir -p "$HERMES_HOME/logs"
        rollback_run_restored run_detached "$HERMES_HOME/logs/blackbox-dashboard-install.log" "$hermes" blackbox dashboard ||
            warn "Could not start the Blackbox dashboard again; start it with: blackbox dashboard"
        return 0
    fi
    supervisor="$(sed -n 's/^\([a-z-]*\) .*blackbox-dashboard$/\1/p' "$INSTALL_RECORD_DIR/services-running" 2>/dev/null | head -n 1)"
    [ -n "$supervisor" ] || return 0
    blackbox_dashboard_control reload "$supervisor" >/dev/null 2>&1 ||
        warn "Could not restart the Blackbox dashboard; restart its $supervisor service."
    return 0
}

# ── Main ────────────────────────────────────────────────────────────────────
# ---------------------------------------------------------------------------
# Boot persistence (B10 / KI-022): the DKG node must survive a reboot, or
# "install once -> always protected and contributing" is only true until the
# machine restarts (fail-open would hide the dead node). Registers a system
# service on Linux (systemd) and a LaunchAgent on macOS. Idempotent: re-runs
# overwrite the unit in place. Disable anytime:
#   Linux:  systemctl disable --now blackbox-dkg
#   macOS:  launchctl unload ~/Library/LaunchAgents/ai.umanitek.blackbox-dkg.plist
# ---------------------------------------------------------------------------
# A value placed inside a launchd plist <string> must be XML text. sed, not
# ${value//</&lt;}: bash 5.2+ reads "&" in that replacement as the matched text
# (patsub_replacement), so it produced "<lt;" on Linux and Homebrew bash.
xml_escape() {
    printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'
}

# Every value the installer writes into a systemd unit must be plain: ASCII letters, digits and
# _ . / + : @ , = -. Prints the first value that is not and returns 1; returns 0 when all are.
# No space (review): Environment= and the Exec lines split on spaces, so a folder named
# "x LD_PRELOAD=/tmp/e.so" added its own variable. The letters are spelled out, not ranges: in a
# UTF-8 locale an older bash's [A-Z] also matched accented letters.
# WHY refuse, never escape (G5.4): a unit file reads a "%" as a specifier, a "$" in an Exec line as a
# variable, quotes and backslashes as syntax, and a newline starts a NEW directive — a home or
# install path holding one (made by anything that can create a folder there) would put its own
# ExecStartPre= into a unit root runs at boot. Each directive escapes differently; a path that needs
# escaping is not one the installer made, so it stops instead.
blackbox_unit_values_plain() {
    local value
    for value in "$@"; do
        case "$value" in
            *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./+:@,=-]*) printf '%s\n' "$value"; return 1 ;;
        esac
    done
    return 0
}

register_boot_service() {
    heading "Registering the DKG node to start on boot"
    # The node was not set up this run (--skip-dkg, or DEC-127's run below the memory floor on a
    # machine that already has its node, which promises "the node is left as it is"): its boot
    # service is left exactly as it is too.
    # WHY (BB-LINUX-057, Linux live round 7): the unit was rewritten anyway on a machine whose
    # Node.js was not on PATH, and the node then exited 127 every 10 s.
    if [ "${SKIP_DKG:-false}" = true ]; then
        step "The DKG node was not set up in this run, so its boot service is left as it is."
        local skipped_reason
        # A machine with no boot services is still said to have none (the summary and the
        # dashboard's step read BLACKBOX_BOOT_SERVICES), as on a run that sets the node up.
        if [ "$(uname -s)" = Linux ] && skipped_reason="$(linux_services_unavailable)"; then
            warn "No boot services on this Linux: $skipped_reason."
            BLACKBOX_BOOT_SERVICES=none
        fi
        return 0
    fi
    # No node to start (its install failed): a boot service would only fail at every login
    # (launchd exit 78) or restart-loop under systemd.
    if [ ! -x "$BLACKBOX_DKG_BIN" ]; then
        warn "No DKG node at $BLACKBOX_DKG_BIN — not registering a boot service."
        return 0
    fi
    # Node.js must be found by an absolute path, or no unit is written (checked in each OS branch,
    # after the "no boot services" answer). WHY (BB-LINUX-057, a private security record of
    # 2026-12-12): with no node on PATH, `dirname ""` is ".", the unit's PATH began with ".", and
    # systemd ran a file named node from the unit's working folder (the person's home) — any file
    # put there ran as the node's service.
    local node_program node_bin_dir=""
    node_program="$(command -v node 2>/dev/null || true)"
    case "$node_program" in
        /*) node_bin_dir="$(through_engine_link "$(dirname "$node_program")")" ;;
    esac
    case "$node_bin_dir" in
        /*) ;;
        *) node_bin_dir="" ;;
    esac
    local no_node="Node.js was not found on PATH by an absolute path, so the DKG node's boot service was not written (it would not start). Install Node.js and run the installer again."
    secure_dkg_token_perms
    # One profile, written once (KI-541, E2E full5 2026-11-22): the node's sync switches in its
    # config.json are written by the plugin's own profile code — the same code every later sync
    # checks — BEFORE the service first starts the node. Written later by the first sync, they
    # changed under a running node and the sync restarted it right after the install.
    if [ -n "${HERMES_BIN:-}" ] && ! "$HERMES_BIN" blackbox sync --node-profile-only >/dev/null 2>&1; then
        warn "Could not write the DKG node's sync profile now; the first sync writes it (one node restart)."
    fi
    case "$(uname -s)" in
        Linux)
            local reason
            if reason="$(linux_services_unavailable)"; then
                warn "No boot services on this Linux: $reason."
                warn "Blackbox's DKG node and dashboard will NOT start at boot, or restart if they stop."
                step "After a restart, start them yourself:"
                printf '    NODE_OPTIONS=%q DKG_HOME=%q %q start && blackbox dashboard\n' "$BLACKBOX_DKG_NODE_OPTIONS" "$BLACKBOX_DKG_HOME" "$BLACKBOX_DKG_BIN"
                BLACKBOX_BOOT_SERVICES=none
                return 0
            fi
            [ -n "$node_bin_dir" ] || { warn "$no_node"; return 0; }
            # NODE_OPTIONS holds spaces between its options and is written quoted
            # (Environment="NODE_OPTIONS=…"), where a space is no syntax: it is checked without them.
            local unplain
            if ! unplain="$(blackbox_unit_values_plain "$node_bin_dir" "$BLACKBOX_DKG_OXIGRAPH_PATH_DIR" "$BLACKBOX_SERVICE_SYSTEM_PATH" \
                    "$BLACKBOX_DKG_HOME" "$BLACKBOX_DKG_BIN" "${BLACKBOX_DKG_NODE_OPTIONS// /}" "$BLACKBOX_DKG_STORE_QUEUE_LIMIT" \
                    "$BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED" "$BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED" \
                    "${BLACKBOX_DKG_MEMORY_MAX_MB:-}")"; then
                warn "The DKG node's boot service was not written: a value it needs holds a character a systemd unit would read as syntax ($(printf '%q' "$unplain")). Install from a folder whose path is ASCII letters, digits and - _ . / only (no space)."
                return 0
            fi
            local unit=/etc/systemd/system/blackbox-dkg.service
            if [ ! -w /etc/systemd/system ] && [ "$(id -u)" != 0 ]; then
                unit="$HOME/.config/systemd/user/blackbox-dkg.service"
                mkdir -p "$(dirname "$unit")"
            fi
            cat > "$unit" <<UNIT
[Unit]
Description=Agent Blackbox DKG node (threat-graph sync + community sharing)
After=network-online.target

[Service]
Type=simple
Environment=PATH=$node_bin_dir:$BLACKBOX_DKG_OXIGRAPH_PATH_DIR:$BLACKBOX_SERVICE_SYSTEM_PATH
Environment=DKG_HOME=$BLACKBOX_DKG_HOME
# Connection-time sync stays ON: the meta sync on connect is what delivers
# context-graph authority to subscribers — with it off, community-graph
# subscribes fail closed (KI-044). The =0 values used during install bootstrap
# are for that one supervised transfer only and must never leak into the boot
# service. The periodic sync reconciler is NOT set here: config.json decides it
# per graph (sync/managed_node.py), and an environment value would override it.
Environment=DKG_SYNC_ON_CONNECT_ENABLED=1
# DKG 10.0.21+ recovery speed-ups (KI-282). The exact batch stream is read ONLY
# from the environment: without this line a service-started node recovers the
# graph about 8x slower. The reconciler choice itself lives in config.json.
Environment=DKG_EXACT_BATCH_STREAM_ENABLED=$BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED
Environment=DKG_VM_RECOVERY_PREFETCH_ENABLED=$BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED
# The node's safety limits are ALSO environment-only (no config.json key): the
# V8 heap cap and the store queue limit. Without them a reboot brings the node
# back on Node's ~4 GB default heap (KI-308). The graph-list projection is NOT
# set here: it is install-time only — with it on, the running node's listing
# omits the verified graph and Blackbox reads it as "not subscribed".
Environment="NODE_OPTIONS=$BLACKBOX_DKG_NODE_OPTIONS"
Environment=DKG_STORE_QUEUE_LIMIT=$BLACKBOX_DKG_STORE_QUEUE_LIMIT
$(blackbox_dkg_memory_cap_lines)
# NOT niced (Linux round L7, BB-LINUX-PENDING-88f30f): the node runs the DKG-managed Oxigraph store
# as its child, and the hook's verified-graph lookup asks that store with a 2 s limit - a lower
# priority would make a busy machine's lookups "could not tell". The sync work is lowered instead
# (dashboard/network_sync.py). Under that load the start-pre's \`dkg stop\` overran systemd's 90 s
# and the node restart-looped ("start-pre operation timed out", L7): while it is down no lookup answers.
# UMask=0077 (G19.3): a file this service makes without an explicit mode is its user's alone, as on macOS (Umask 63).
UMask=0077
TimeoutStartSec=300
# Clear any orphaned daemon before starting: DKG CLI commands auto-spawn a
# detached daemon when none is running; that orphan holds daemon.pid and
# would crash-loop this unit forever ("Daemon already running", KI-045).
ExecStartPre=-/bin/sh -c 'PATH=$node_bin_dir:$BLACKBOX_DKG_OXIGRAPH_PATH_DIR:$BLACKBOX_SERVICE_SYSTEM_PATH DKG_HOME=$BLACKBOX_DKG_HOME $BLACKBOX_DKG_BIN stop >/dev/null 2>&1; sleep 2'
ExecStart=$BLACKBOX_DKG_BIN start --foreground
ExecStop=$BLACKBOX_DKG_BIN stop
TimeoutStopSec=30
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target default.target
UNIT
            if [ "$unit" = /etc/systemd/system/blackbox-dkg.service ]; then
                systemctl daemon-reload && systemctl enable blackbox-dkg >/dev/null 2>&1 \
                    && ok "systemd service registered (blackbox-dkg) — the node survives reboots" \
                    || warn "could not enable blackbox-dkg service; enable manually: systemctl enable blackbox-dkg"
            else
                if systemctl --user daemon-reload && systemctl --user enable blackbox-dkg >/dev/null 2>&1; then
                    ok "systemd user service registered (blackbox-dkg)"
                    ensure_user_lingering
                else
                    warn "could not enable the user service; enable manually: systemctl --user enable blackbox-dkg"
                fi
            fi
            ;;
        Darwin)
            [ -n "$node_bin_dir" ] || { warn "$no_node"; return 0; }
            # Every Blackbox LaunchAgent runs with Umask 63 (0o077): a file its program makes is the
            # person's alone unless the program sets the mode itself (the audit log, the store, keys).
            # And as ProcessType Interactive: an agent's command waits on all three (the dashboard's engine
            # checks it; its lookup goes through the read front to this node's store). Without the key
            # launchd runs a job below ordinary programs, and on a Mac with every CPU busy each command
            # waited about 10 s (BB-223). The graph sync steps back by itself (sync/background/argv.py).
            local plist="$HOME/Library/LaunchAgents/$BLACKBOX_DKG_LAUNCHD_LABEL.plist"
            local written="$plist.new.$$"
            mkdir -p "$HOME/Library/LaunchAgents"
            cat > "$written" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$BLACKBOX_DKG_LAUNCHD_LABEL</string>
  <key>ProgramArguments</key><array>
    <string>$(xml_escape "$(write_service_launcher "Blackbox Node" "$BLACKBOX_DKG_BIN")")</string><string>start</string><string>--foreground</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>$(xml_escape "$node_bin_dir:$BLACKBOX_SERVICE_SYSTEM_PATH")</string>
    <key>DKG_HOME</key><string>$(xml_escape "$BLACKBOX_DKG_HOME")</string>
    <key>DKG_SYNC_ON_CONNECT_ENABLED</key><string>1</string>
    <key>DKG_EXACT_BATCH_STREAM_ENABLED</key><string>$(xml_escape "$BLACKBOX_DKG_EXACT_BATCH_STREAM_ENABLED")</string>
    <key>DKG_VM_RECOVERY_PREFETCH_ENABLED</key><string>$(xml_escape "$BLACKBOX_DKG_VM_RECOVERY_PREFETCH_ENABLED")</string>
    <key>NODE_OPTIONS</key><string>$(xml_escape "$BLACKBOX_DKG_NODE_OPTIONS")</string>
    <key>DKG_STORE_QUEUE_LIMIT</key><string>$(xml_escape "$BLACKBOX_DKG_STORE_QUEUE_LIMIT")</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>StandardErrorPath</key><string>$(xml_escape "$(blackbox_dkg_launchd_error_log)")</string>
</dict></plist>
PLIST
            # One owner, one start (KI-533, E2E full3): an unchanged definition that launchd already
            # holds is left alone — reloading it restarted the node for nothing — and a changed one is
            # reloaded through blackbox_launchd_reload, which waits for launchd to let the old job go
            # (LES-086). `unload` + `load` back to back started the new job while the old node still
            # ran: it exited "Daemon already running" and launchd relaunched it again and again.
            if [ -f "$plist" ] && cmp -s "$written" "$plist" \
                && launchctl print "gui/$(id -u)/$BLACKBOX_DKG_LAUNCHD_LABEL" >/dev/null 2>&1; then
                rm -f "$written"
                ok "LaunchAgent already registered and unchanged — the node keeps running"
            else
                mv -f "$written" "$plist"
                : >"$(blackbox_dkg_launchd_error_log)" 2>/dev/null || true   # this registration's errors only
                # Single start (KI-541): loading the job starts the node (RunAtLoad). While the
                # installer's own unsupervised copy still runs, that start exits "Daemon already
                # running" and launchd retries — so the installer's copy goes first, and is gone.
                if blackbox_dkg_answers && ! blackbox_dkg_owned_by launchd; then
                    blackbox_dkg_stop_and_wait
                fi
                blackbox_launchd_reload "$BLACKBOX_DKG_LAUNCHD_LABEL" >/dev/null 2>&1 \
                    && ok "LaunchAgent registered — the node survives reboots" \
                    || warn "could not load the LaunchAgent; load manually: launchctl bootstrap gui/$(id -u) $plist"
            fi
            ;;
        *)
            warn "Unknown OS — boot persistence not configured; start the node manually after reboots."
            ;;
    esac
    hand_dkg_node_to_service
}

# Where the node's store is (sync/store_port): `listed` (on a listed port), `ordinary` (not yet), or
# `other` (a store the person runs, on another port).
store_port_state() {
    local code=0
    "$VENV_DIR/bin/python" -I "$(blackbox_store_port_tool)" check "$BLACKBOX_DKG_HOME" || code=$?
    case "$code" in 0) echo listed ;; 3) echo other ;; *) echo ordinary ;; esac
}

# A Blazegraph container published again on a listed port (blackbox-blazegraph-move.mjs): `move`
# (the node stopped), `back` (undo it: a later step failed) or `done` (the install is kept: the old
# container is removed). Its data volume is never removed, and a run cut short is settled by the
# node's next start. Nothing to do = nothing happens.
move_blazegraph() {
    [ -f "$BLACKBOX_DKG_HOME/blackbox-store-port.cjs" ] || return 0
    # The run's own record folder names the run: `back` undoes only a move this run made.
    BLACKBOX_STORE_MOVE_RUN="${INSTALL_RECORD_DIR:-}" node "$(blackbox_helper blackbox-blazegraph-move.mjs)" "$1" "$BLACKBOX_DKG_HOME" \
        "$BLACKBOX_DKG_CLI_DIR" "${BLACKBOX_DKG_STORE_NAMESPACE:-}"
}

# The node's store is on its listed port before the install is done. WHY a step of its own: on Linux
# a rewritten unit does not restart a running node, so after an update the old process would keep
# the old port until the next reboot. The runtime fingerprint is recorded again, as the port is in
# the node's config; without that the next update restarts the node for nothing.
confirm_dkg_store_port() {
    [ "${DKG_READY:-false}" = true ] || return 0
    local problem=""
    case "$(store_port_state)" in
        other)
            warn "The DKG node uses a store you run yourself, and Blackbox cannot close its port: web pages and other programs on this computer may be able to change the threat rules in it."
            step "\`blackbox status\` says what to do."
            return 0
            ;;
        ordinary)
            step "Moving the DKG node's store to its listed port (one restart, nothing is downloaded again) ..."
            if [ "$BLACKBOX_DKG_SELECTED_STORE_BACKEND" = blazegraph ]; then
                blackbox_dkg_control stop || true
                # It says why it could not, and has put everything back; one more try for a passing cause.
                move_blazegraph move || move_blazegraph move || true
                blackbox_dkg_control start || true
            else
                blackbox_dkg_control restart || true
            fi
            if ! wait_for_blackbox_dkg_runtime; then
                blackbox_dkg_control stop || true
                move_blazegraph back || true
                blackbox_dkg_control start || true
                problem="The DKG node did not answer after its store moved. Run the installer again."
            fi
            if [ "$(store_port_state)" != listed ]; then
                problem="The DKG node's store is STILL on its old port, where web pages may be able to change the threat rules in it. \`blackbox status\` says what to do."
            fi
            if [ -n "$problem" ]; then
                BLACKBOX_INSTALL_INCOMPLETE=true
                BLACKBOX_THREAT_GRAPH_INCOMPLETE=true
                warn "$problem"
                return 0
            fi
            ;;
    esac
    prepare_blackbox_dkg_runtime_fingerprint && record_blackbox_dkg_runtime_fingerprint || return 0
    ok "The DKG node's store is on its listed port"
}

# Boot persistence for the DASHBOARD (KI-296). The dashboard is what keeps a
# node's protection current: its worker refreshes the verified rules and its
# health poll drives the community pulse. Registering only the DKG node meant a
# rebooted machine came back with the node running but Blackbox frozen until an
# agent happened to run (bench swm21-b, 2026-10-07). Same shape as the node's
# service; it starts after the node. Skipped when dashboard auto-start is off.
# Disable anytime:
#   Linux:  systemctl disable --now blackbox-dashboard
#   macOS:  launchctl unload ~/Library/LaunchAgents/ai.umanitek.blackbox-dashboard.plist

# A launcher in Blackbox's data folder that a LaunchAgent names instead of a program inside
# Hermes's VERSIONED environment (E2E 2026-11-21): macOS lists a login item by the program it
# runs, so the services show as "Blackbox" and "Blackbox Node" rather than "hermes" and "dkg";
# and an update that prunes an old environment never leaves a service pointing at nothing —
# the launcher runs the program recorded now, else Hermes's own launcher.
# Where Blackbox's own Python processes keep their bytecode: inside Blackbox's home, which uninstall
# deletes. Without it Hermes's launcher writes ~/.cache/hermes-pycache, a cache shared with any Hermes
# the person runs, so uninstall can not take it back (FIX-0592). Same folder as setup's environment.
blackbox_pycache() {
    printf '%s\n' "$BLACKBOX_HOME/pycache"
}

# Usage: write_service_launcher "Blackbox" "$HERMES_BIN" "$HOME/.local/bin/hermes"  → prints its path
write_service_launcher() {
    local name="$1" dir="$BLACKBOX_HOME/bin" launcher program
    shift
    mkdir -p "$dir"
    launcher="$dir/$name"
    {
        printf '#!/bin/sh\n# %s: started by launchd for Agent Blackbox. Rewritten by the installer.\n' "$name"
        # Hermes has the `blackbox` command only while its settings name Blackbox: checked first (BB-379).
        printf 'if [ "$1" = blackbox ]; then\n    :\n'
        entry_check_command shell
        printf 'fi\nfor program in'
        for program in "$@"; do printf ' %s' "$(shell_quoted "$program")"; done
        printf '; do\n    [ -x "$program" ] && exec "$program" "$@"\ndone\n'
        printf 'echo "%s: no program to start was found" >&2\nexit 1\n' "$name"
    } > "$launcher.tmp"
    chmod 755 "$launcher.tmp"
    mv -f "$launcher.tmp" "$launcher"
    printf '%s\n' "$launcher"
}

# The dashboard service's PATH: the person's tools, Node.js's folder only when found by an absolute
# path, then the system's. WHY (BB-LINUX-057): with no node on PATH `dirname ""` is ".", and a "."
# entry runs a program of that name from the service's working folder (the person's home).
blackbox_dashboard_service_path() {
    local node_program node_bin_dir=""
    node_program="$(command -v node 2>/dev/null || true)"
    case "$node_program" in
        /*) node_bin_dir="$(through_engine_link "$(dirname "$node_program")")" ;;
    esac
    case "$node_bin_dir" in /*) ;; *) node_bin_dir="" ;; esac
    printf '%s\n' "$HOME/.local/bin:${node_bin_dir:+$node_bin_dir:}$BLACKBOX_SERVICE_SYSTEM_PATH"
}

# True when register_dashboard_service will write and start the Linux dashboard unit: the SAME
# conditions it checks (a hermes to run, a systemd manager that answers, values a unit reads as
# plain). Only then does start_dashboard leave the dashboard to the unit (BB-LINUX-093, review).
linux_dashboard_unit_possible() {
    [ -n "${HERMES_BIN:-}" ] && [ -x "$HERMES_BIN" ] || return 1
    ! linux_services_unavailable >/dev/null || return 1
    blackbox_unit_values_plain "$HOME" "$HERMES_HOME" "$(blackbox_pycache)" "$(blackbox_dashboard_service_path)" "$HERMES_BIN" >/dev/null
}

register_dashboard_service() {
    case "$BLACKBOX_AUTO_DASHBOARD" in
        0|false|never|no) return 0 ;;
    esac
    if [ -z "${HERMES_BIN:-}" ] || [ ! -x "$HERMES_BIN" ]; then
        warn "hermes not found — the dashboard will NOT restart after a reboot; start it with: blackbox dashboard"
        return 0
    fi
    local dashboard_path
    dashboard_path="$(blackbox_dashboard_service_path)"
    case "$(uname -s)" in
        Linux)
            linux_services_unavailable >/dev/null && return 0   # register_boot_service already said so
            local unplain
            if ! unplain="$(blackbox_unit_values_plain "$HOME" "$HERMES_HOME" "$(blackbox_pycache)" "$dashboard_path" "$HERMES_BIN")"; then
                warn "The dashboard's boot service was not written: a value it needs holds a character a systemd unit would read as syntax ($(printf '%q' "$unplain")); start it with: blackbox dashboard"
                return 0
            fi
            local unit=/etc/systemd/system/blackbox-dashboard.service before="" start_action=start
            local -a systemctl_cmd=(systemctl)
            # UMask=0077 (G19.3) only where the dashboard runs as the person: a system unit runs it as
            # root, writing files in the person's Blackbox home that the person's hooks must read,
            # and those would come out root's alone (review of the UMask change).
            local private_umask=""
            if [ ! -w /etc/systemd/system ] && [ "$(id -u)" != 0 ]; then
                unit="$HOME/.config/systemd/user/blackbox-dashboard.service"
                systemctl_cmd+=(--user)
                mkdir -p "$(dirname "$unit")"
                private_umask="UMask=0077"
            fi
            # Before the dashboard, a lost entry goes back into Hermes's settings (BB-379): without it
            # Hermes has no `blackbox` command and the unit failed every 10 s for good. "-": its
            # failure never stops the start.
            local entry_check
            entry_check="$(entry_check_command unit)"
            [ -f "$unit" ] && before="$(cat "$unit")"
            cat > "$unit" <<DASHUNIT
[Unit]
Description=Agent Blackbox dashboard (rule refresh + community pulse)
After=network-online.target blackbox-dkg.service
Wants=blackbox-dkg.service

[Service]
Type=simple
Environment=HOME=$HOME
Environment=HERMES_HOME=$HERMES_HOME
Environment=PYTHONPYCACHEPREFIX=$(blackbox_pycache)
Environment=PATH=$dashboard_path
# Each reading of the graph's lists runs on a new thread, and glibc gives threads arenas of their own (up to
# 8 per core) that keep what was freed: two arenas hold the dashboard near what it uses.
Environment=MALLOC_ARENA_MAX=2
# Blocks this large (the lists, the logs) go back to the system when freed. Unset, glibc raises the limit to 32 MB
# by itself after the first one, keeps the later ones, and the dashboard grows as calls and rule refreshes mix.
Environment=MALLOC_MMAP_THRESHOLD_=262144
${entry_check:+ExecStartPre=-$entry_check}
ExecStart=$HERMES_BIN blackbox dashboard
$private_umask
# always, not on-failure: a SIGTERM (kill's default) is a clean exit for systemd, and Linux round
# L1's agent stopped the dashboard that way for good. `systemctl --user stop` still stops it.
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target default.target
DASHUNIT
            # Enabled AND started: the dashboard runs under systemd from this moment (restarted
            # on a crash), not only after the next reboot; on a first install it replaces the
            # copy the installer launched on the same port. A running service keeps the code
            # and unit it started with, so after an update or a changed unit it is RESTARTED —
            # through systemd only (KI-455). verify_install waits for it to answer.
            if [ "$BLACKBOX_DASHBOARD_RESTART_PENDING" = true ] || [ "$(cat "$unit")" != "$before" ]; then
                start_action=restart
            fi
            if "${systemctl_cmd[@]}" daemon-reload && "${systemctl_cmd[@]}" enable blackbox-dashboard >/dev/null 2>&1 &&
                "${systemctl_cmd[@]}" "$start_action" blackbox-dashboard >/dev/null 2>&1; then
                if [ "$unit" = /etc/systemd/system/blackbox-dashboard.service ]; then
                    ok "systemd service registered (blackbox-dashboard) — protection stays current after reboots"
                else
                    ok "systemd user service registered (blackbox-dashboard)"
                    # WHY here too (live round 4): without the node (--skip-dkg) nothing else asked, and
                    # the dashboard (SSH access, a freeze, the organisation's line) stopped at logout.
                    ensure_user_lingering
                fi
            else
                warn "could not enable blackbox-dashboard; enable manually: ${systemctl_cmd[*]} enable --now blackbox-dashboard"
                if [ "$BLACKBOX_DASHBOARD_UNIT_OWNS" = true ]; then
                    # The installer left the dashboard to this unit (start_dashboard): with the unit not
                    # running, ONE copy of its own keeps the install working (review of BB-LINUX-093).
                    warn "The dashboard runs outside its service until the service starts: blackbox dashboard was launched once."
                    # Stopped first (review): a start that failed by timing out can still bring the unit
                    # up later (Restart=always), beside this copy on the same port. It stays enabled:
                    # the next boot runs the dashboard as the unit.
                    "${systemctl_cmd[@]}" stop blackbox-dashboard >/dev/null 2>&1 || true
                    mkdir -p "$HERMES_HOME/logs"
                    run_detached "$HERMES_HOME/logs/blackbox-dashboard-install.log" "$HERMES_BIN" blackbox dashboard
                fi
            fi
            ;;
        Darwin)
            local plist="$HOME/Library/LaunchAgents/$BLACKBOX_DASHBOARD_LAUNCHD_LABEL.plist" before="" action=""
            mkdir -p "$HOME/Library/LaunchAgents"
            [ -f "$plist" ] && before="$(cat "$plist")"
            cat > "$plist" <<DASHPLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>ai.umanitek.blackbox-dashboard</string>
  <key>ProgramArguments</key><array>
    <string>$(xml_escape "$(write_service_launcher "Blackbox" "$HERMES_BIN" "$HOME/.local/bin/hermes")")</string><string>blackbox</string><string>dashboard</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>PATH</key><string>$(xml_escape "$dashboard_path")</string>
    <key>HERMES_HOME</key><string>$HERMES_HOME</string>
    <key>PYTHONPYCACHEPREFIX</key><string>$(xml_escape "$(blackbox_pycache)")</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>KeepAlive</key><true/>
</dict></plist>
DASHPLIST
            if [ "$(blackbox_dashboard_supervisor)" != launchd ]; then
                # LES-066: hand the dashboard to launchd NOW, not at the next login — until then
                # nothing restarts it after a crash. launchd's dashboard replaces the one started
                # above on its port (`blackbox dashboard` stops only a Blackbox dashboard there).
                if ! launchctl bootstrap "gui/$(id -u)" "$plist" >/dev/null 2>&1; then
                    warn "LaunchAgent registered (blackbox-dashboard) but not loaded — it starts at your next login; to load it now: launchctl bootstrap gui/$(id -u) $plist"
                elif blackbox_dashboard_answers_within "http://127.0.0.1:${BLACKBOX_DASHBOARD_PORT:-9700}/api/health" "$BLACKBOX_DASHBOARD_ANSWER_WAIT_SECONDS"; then
                    ok "LaunchAgent registered (blackbox-dashboard) — the dashboard runs under it"
                else
                    warn "LaunchAgent loaded (blackbox-dashboard) but the dashboard has not answered yet; check it with: launchctl print gui/$(id -u)/$BLACKBOX_DASHBOARD_LAUNCHD_LABEL"
                fi
                return 0
            fi
            # Loaded: the agent runs the dashboard now. It takes a rewritten plist only when
            # reloaded, and new code only when restarted — both through launchd (KI-455).
            if [ "$(cat "$plist")" != "$before" ]; then
                action=reload
            elif [ "$BLACKBOX_DASHBOARD_RESTART_PENDING" = true ]; then
                action=restart
            fi
            if [ -z "$action" ] || blackbox_dashboard_control "$action" launchd >/dev/null 2>&1; then
                ok "LaunchAgent registered (blackbox-dashboard) — the dashboard runs under it"
            else
                warn "could not restart the dashboard's LaunchAgent; run: launchctl kickstart -k gui/$(id -u)/$BLACKBOX_DASHBOARD_LAUNCHD_LABEL"
            fi
            ;;
    esac
}

# The store read front (DEC-140, BB-040): a query-only relay every Blackbox reader asks instead of
# the node's store, whose port the agent sandbox then closes. macOS: a LaunchAgent beside the node,
# run as the same user (so readers prove it with the node's token: no node_uid). The front is put
# IN SERVICE (read_front.enable writes its record and install mark) only once it answers and proves
# it serves this node — once in service there is no fallback to the store, so a front that never
# came up must leave readers asking the store as before (fail-open). Linux (BB-040's Linux part): a
# systemd unit beside the node's own, system or user as the node's is, run as the node's user; a
# system unit's front runs as another user than the person's readers, so its record names that
# user (node_uid: readers that can not read the token prove the front by the port's owner, DEC-147).
# Windows registers its own; this step changes nothing there.
BLACKBOX_READ_FRONT_LAUNCHD_LABEL=ai.umanitek.blackbox-read-front
BLACKBOX_READ_FRONT_UNIT=blackbox-read-front
BLACKBOX_READ_FRONT_PORT="${BLACKBOX_READ_FRONT_PORT:-7980}"
BLACKBOX_READ_FRONT_PROOF_WAIT_SECONDS="${BLACKBOX_READ_FRONT_PROOF_WAIT_SECONDS:-30}"
register_read_front_service() {
    local os
    os="$(uname -s 2>/dev/null)"
    [ "$os" = Darwin ] || [ "$os" = Linux ] || return 0
    local plugin_dir="${BLACKBOX_PLUGIN_DIR:-$REPO_DIR/plugins/blackbox}"
    local label="$BLACKBOX_READ_FRONT_LAUNCHD_LABEL" port="$BLACKBOX_READ_FRONT_PORT" plist written
    local node_uid="" check="launchctl print gui/$(id -u)/$BLACKBOX_READ_FRONT_LAUNCHD_LABEL"
    # WHY through hermes (BBD-025), as the dashboard runs: the recorded hermes runs the engine's code in every
    # layout. A venv's python found none in an engine that ships its own interpreter (a bare tools/python its
    # hermes launcher starts with the code on PYTHONPATH and a site bootstrap): `No module named 'plugins'`, so
    # neither the front nor its proof ever ran. Neither launch puts a working folder on the import path (a venv's
    # hermes starts from its script's folder; the bundled launcher runs -P), so a json.py planted where it starts
    # never runs inside the front (BB-045).
    if [ -z "${HERMES_BIN:-}" ] || [ ! -x "$HERMES_BIN" ] || [ ! -f "$plugin_dir/sync/read_front/command.py" ]; then
        warn "store read front not registered (no hermes or Blackbox plugin here); lookups keep asking the node's store"
        return 0
    fi
    if [ "$os" = Linux ]; then
        node_uid="$(register_read_front_unit "$port")" || return 0
        check="systemctl --user status $BLACKBOX_READ_FRONT_UNIT"
        [ -z "$node_uid" ] || check="systemctl status $BLACKBOX_READ_FRONT_UNIT"
    else
        plist="$HOME/Library/LaunchAgents/$label.plist"
        written="$plist.new.$$"
        mkdir -p "$HOME/Library/LaunchAgents"
        cat > "$written" <<FRONTPLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$label</string>
  <key>ProgramArguments</key><array>
    <string>$(xml_escape "$(write_service_launcher "Blackbox Read Front" "$HERMES_BIN" "$HOME/.local/bin/hermes")")</string><string>blackbox</string><string>read-front</string><string>serve</string><string>$port</string>
  </array>
  <key>EnvironmentVariables</key><dict>
    <key>HERMES_HOME</key><string>$(xml_escape "$HERMES_HOME")</string>
    <key>BLACKBOX_HOME</key><string>$(xml_escape "$BLACKBOX_HOME")</string>
    <key>BLACKBOX_DKG_HOME</key><string>$(xml_escape "$BLACKBOX_DKG_HOME")</string>
    <key>PYTHONPYCACHEPREFIX</key><string>$(xml_escape "$(blackbox_pycache)")</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>ProcessType</key><string>Interactive</string>
  <key>KeepAlive</key><true/>
</dict></plist>
FRONTPLIST
        # An unchanged definition launchd already holds is not reloaded (as the node's, KI-533), but the job is
        # restarted: it keeps the code it imported, and this run may have written new code (BB-112). A new or
        # changed one is (re)loaded through blackbox_launchd_reload, which waits for the old job to go.
        if [ -f "$plist" ] && cmp -s "$written" "$plist" && launchctl print "gui/$(id -u)/$label" >/dev/null 2>&1; then
            rm -f "$written"
            launchctl kickstart -k "gui/$(id -u)/$label" >/dev/null 2>&1 ||
                warn "could not restart the store read front; it runs its old code until it restarts (launchctl kickstart -k gui/$(id -u)/$label)"
        else
            mv -f "$written" "$plist"
            if ! blackbox_launchd_reload "$label" >/dev/null 2>&1; then
                warn "could not load the store read front's LaunchAgent; lookups keep asking the node's store (load it: launchctl bootstrap gui/$(id -u) $plist)"
                return 0
            fi
        fi
    fi
    # The proof through the same command the service runs (BBD-025): it waits for the front to answer a fresh nonce
    # with this node's proof, then writes its record and install mark (and, as root, hands them to the person).
    if HERMES_HOME="$HERMES_HOME" BLACKBOX_HOME="$BLACKBOX_HOME" BLACKBOX_DKG_HOME="$BLACKBOX_DKG_HOME" \
        PYTHONPYCACHEPREFIX="$(blackbox_pycache)" "$HERMES_BIN" blackbox read-front prove "$port" \
        --dkg-home "$BLACKBOX_DKG_HOME" --wait "$BLACKBOX_READ_FRONT_PROOF_WAIT_SECONDS" ${node_uid:+--node-uid "$node_uid"}; then
        # What this machine enforces is said, never more (BB-LINUX-072, LES-166): on macOS the sandbox
        # profile closes the store's ports itself; on Linux that is the root helper's per-agent rule,
        # which switches on once a front is in service — so it is claimed only while the helper is
        # installed and running, asked of systemd now.
        if [ "$os" != Linux ]; then
            ok "store read front registered and in service on port $port — sandboxed agents can no longer reach the node's store"
        elif [ -n "${BLACKBOX_HELPER_RECEIPT:-}" ] && [ -f "$BLACKBOX_HELPER_RECEIPT" ] && systemctl is-active --quiet blackbox-netd 2>/dev/null; then
            ok "store read front registered and in service on port $port — the system protection helper refuses the node's store to sandboxed agents once its plan names the store's ports"
        else
            ok "store read front registered and in service on port $port"
            warn "sandboxed agents can still reach the node's store: refusing it is the system protection helper's, which is not running here"
        fi
    elif [ -f "$BLACKBOX_HOME/store-read-front.json" ]; then
        # An earlier install put a front in service. It stays in service: once a front is, readers
        # never fall back to the store (DEC-140), and launchd keeps restarting it (KeepAlive).
        # Taking the record out here would send readers back to the store the sandbox closes.
        warn "store read front not proven after this update; it stays in service and lookups show the read-front alarm until it answers (check: $check)"
    else
        warn "store read front registered but not proven yet; lookups keep asking the node's store (check: $check)"
    fi
}

# Linux (BB-040): writes and starts the front's systemd unit beside the node's — a system unit when
# the node's is one (as the node's user: its User= line, root when it names none), else a user unit
# — and prints the user id the front runs as for its record (nothing for a user unit: the front
# then runs as the person, whose readers prove it by the token). Returns 1, having said why, when
# there is nothing to register beside or the unit can not be started; readers then keep asking the
# store. An unchanged unit that is running is left alone (as the node's, KI-533).
# WHY the hardening only in a system unit: in a per-user service, systemd's namespacing (PrivateTmp,
# ProtectSystem, ProtectHome) "requires unprivileged user namespaces support" (systemd.exec(5)),
# which AppArmor refuses on Ubuntu 23.10+ unless a profile allows it — the unit could fail to
# start at all; NoNewPrivileges needs no namespace.
# The command: the recorded hermes (BBD-025, as register_read_front_service says) in a user unit, run as the person.
# THE ONE EXCEPTION to that launch definition, the system unit: it runs as the node's user with the person's home
# read-only (ProtectHome=read-only), where hermes refuses to start (it keeps install state in HERMES_HOME), and a
# hermes run as that user would leave lock files the person's own hermes can not write. A system unit exists only
# on a Linux root install, which always has the real venv (the only engine shipping its own interpreter is the
# macOS companion's), so it runs the environment's own python, from the install root, with -P (BB-045). Its
# command is started in a plain venv by test_blackbox_install_read_front_layouts.py, so it can not rot.
register_read_front_unit() {
    local port="$1" unit_dir user uid="" hardening start workdir=""
    local name="$BLACKBOX_READ_FRONT_UNIT" written
    local -a ctl
    if [ -f "$BLACKBOX_SYSTEMD_DIR/blackbox-dkg.service" ]; then
        unit_dir="$BLACKBOX_SYSTEMD_DIR"; ctl=(systemctl)
        user="$(sed -n 's/^User=//p' "$unit_dir/blackbox-dkg.service" | tail -n 1)"
        uid="$(id -u "${user:-root}" 2>/dev/null)" || { warn "store read front not registered: the node's user ${user:-root} is unknown here" >&2; return 1; }
        if [ ! -w "$unit_dir" ]; then
            warn "store read front not registered: the node's service is a system one, so its front needs the installer run as root" >&2
            return 1
        fi
        local python="${VENV_DIR:-}/bin/python" plugin_dir="${BLACKBOX_PLUGIN_DIR:-$REPO_DIR/plugins/blackbox}"
        if [ ! -x "$python" ]; then
            warn "store read front not registered: its system service needs the environment's own python, not found here" >&2
            return 1
        fi
        workdir="WorkingDirectory=$(cd "$plugin_dir/../.." && pwd)"
        start="\"$python\" -P -m plugins.blackbox.sync.read_front $port"
        hardening="NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
UMask=0077"
    elif [ -f "$HOME/.config/systemd/user/blackbox-dkg.service" ]; then
        unit_dir="$HOME/.config/systemd/user"; ctl=(systemctl --user)
        start="\"$HERMES_BIN\" blackbox read-front serve $port"
        hardening="NoNewPrivileges=yes
UMask=0077"
    else
        warn "store read front not registered: the node has no boot service here; lookups keep asking the node's store" >&2
        return 1
    fi
    written="$unit_dir/$name.service.new.$$"
    cat > "$written" <<FRONTUNIT
[Unit]
Description=Agent Blackbox store read front (a query-only relay to the node's store)
After=blackbox-dkg.service

[Service]
Type=simple
${user:+User=$user}
$workdir
Environment="HERMES_HOME=$HERMES_HOME"
Environment="BLACKBOX_HOME=$BLACKBOX_HOME"
Environment="BLACKBOX_DKG_HOME=$BLACKBOX_DKG_HOME"
Environment="PYTHONPYCACHEPREFIX=$(blackbox_pycache)"
ExecStart=$start
$hardening
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target default.target
FRONTUNIT
    if [ -f "$unit_dir/$name.service" ] && cmp -s "$written" "$unit_dir/$name.service" \
            && "${ctl[@]}" is-active --quiet "$name" 2>/dev/null; then
        rm -f "$written"
        # Unchanged and running: restarted all the same, so it runs the code this run may have written (BB-112).
        "${ctl[@]}" restart "$name" >/dev/null 2>&1 ||
            warn "could not restart the store read front; it runs its old code until it restarts (${ctl[*]} restart $name)" >&2
    else
        mv -f "$written" "$unit_dir/$name.service"
        if ! { "${ctl[@]}" daemon-reload && "${ctl[@]}" enable "$name" && "${ctl[@]}" restart "$name"; } >/dev/null 2>&1; then
            warn "could not start the store read front's service; lookups keep asking the node's store (check: ${ctl[*]} status $name)" >&2
            return 1
        fi
    fi
    printf '%s\n' "$uid"
}

# KI-032: any local process that can read the DKG auth token can bypass every
# Blackbox gate at the node. The token must be owner-only.
secure_dkg_token_perms() {
    local token
    for token in "$BLACKBOX_DKG_HOME/auth.token" "$BLACKBOX_DKG_HOME"/auth*.token; do
        if [ -f "$token" ]; then
            chmod 600 "$token" 2>/dev/null \
                && step "  auth token permissions: 600 ($token)" \
                || warn "could not tighten $token permissions — check ownership"
        fi
    done
}

# ---------------------------------------------------------------------------
# Node service units (curator nodes and benches) — Linux + systemd only, each
# OPT-IN behind its own flag. blackbox-install.ps1 has no mirror on purpose:
# these units exist only on the Ubuntu curator nodes and benches.
# ---------------------------------------------------------------------------
have_systemd() {
    [ "$(uname -s)" = Linux ] && ! systemd_unavailable >/dev/null
}

# Why systemd cannot supervise anything here (printed; returns 0), or nothing (returns 1): it must
# be installed AND running as the init system — a container, or WSL2 without systemd=true, has
# the systemctl command but no running systemd (KI-626).
systemd_unavailable() {
    if ! command -v systemctl >/dev/null 2>&1; then
        echo "systemd is not installed"
    elif [ ! -d "$BLACKBOX_SYSTEMD_RUNTIME_DIR" ]; then
        echo "systemd is not running (a container, or WSL2 without [boot] systemd=true in /etc/wsl.conf)"
    else
        return 1
    fi
    return 0
}

# The same for Blackbox's own node and dashboard, which become USER units when this user cannot
# write system ones: then the user's own systemd manager must answer too.
linux_services_unavailable() {
    systemd_unavailable && return 0
    if ! can_write_system_units && ! systemctl --user show-environment >/dev/null 2>&1; then
        echo "your user's systemd manager does not answer (no login session for ${USER:-this user})"
        return 0
    fi
    return 1
}

# A system unit when this user may write one, otherwise a user unit.
can_write_system_units() {
    [ -w "$BLACKBOX_SYSTEMD_DIR" ] || [ "$(id -u)" = 0 ]
}

# install_node_unit NAME LABEL <<UNIT … UNIT — write NAME.service from stdin,
# enable it and (re)start it; LABEL names it in the messages ("curator service
# registered (NAME)"). Restart, not `enable --now`: a re-run that changes a flag
# (e.g. adds --publisher) must reach a unit that is already running (KI-317).
install_node_unit() {
    local name="$1" label="$2" unit
    if can_write_system_units; then
        unit="$BLACKBOX_SYSTEMD_DIR/$name.service"
        cat > "$unit"
        if systemctl daemon-reload && systemctl enable "$name" >/dev/null 2>&1 \
                && systemctl restart "$name" >/dev/null 2>&1; then
            ok "$label service registered ($name)"
        else
            warn "could not enable the $label service; enable manually: systemctl enable --now $name"
        fi
    else
        unit="$HOME/.config/systemd/user/$name.service"
        mkdir -p "$(dirname "$unit")"
        cat > "$unit"
        if systemctl --user daemon-reload && systemctl --user enable "$name" >/dev/null 2>&1 \
                && systemctl --user restart "$name" >/dev/null 2>&1; then
            ok "$label user service registered ($name)"
        else
            warn "could not enable the user service; enable manually: systemctl --user enable --now $name"
        fi
    fi
}

# ---------------------------------------------------------------------------
# The curator service (Community Curation C9) — OPT-IN, curator nodes only.
# An ordinary protected agent never runs it; nothing here is registered unless
# the installer is told this machine is a curator node:
#   BLACKBOX_CURATOR_SERVICE=1 BLACKBOX_CURATOR_PEERS="peer-a,peer-b" bash blackbox-install.sh
# BLACKBOX_CURATOR_PUBLISHER=1 adds `--publisher` (beat step 8, the batch
# publisher): ONLY on the node that holds the publishing wallet (D27).
# The service runs `blackbox curate run` as its own process (never inside an
# agent). It SIGNS NOTHING until the operator has read and accepted the
# automation policy on this machine:
#   blackbox curate policy                    (read it)
#   blackbox curate policy --accept --code <code shown under the text>
# Linux (systemd) only. Disable anytime:  systemctl disable --now blackbox-curator
# ---------------------------------------------------------------------------
register_curator_service() {
    [ "${BLACKBOX_CURATOR_SERVICE:-0}" = 1 ] || return 0
    heading "Registering the curator service (this machine is a curator node)"
    local peer peer_args="" old_ifs="$IFS"
    IFS=','
    for peer in ${BLACKBOX_CURATOR_PEERS:-}; do
        IFS="$old_ifs"
        case "$peer" in
            ""|*[!A-Za-z0-9._:-]*)
                warn "ignoring curator peer '$peer' (letters, digits, . _ : - only)" ;;
            *) peer_args="$peer_args --peer $peer" ;;
        esac
        IFS=','
    done
    IFS="$old_ifs"
    [ -n "$peer_args" ] || warn "no curator peers given (BLACKBOX_CURATOR_PEERS): proposals will wait until a peer is configured"
    local publisher_arg=""
    if [ "${BLACKBOX_CURATOR_PUBLISHER:-0}" = 1 ]; then
        publisher_arg=" --publisher"
    fi
    if ! have_systemd; then
        warn "the curator service unit is provided for Linux with systemd only."
        warn "Start it yourself on this machine:  blackbox curate run$peer_args$publisher_arg"
        return 0
    fi
    install_node_unit blackbox-curator curator <<CURATOR_UNIT
[Unit]
Description=Agent Blackbox curator service (routine curation for the community graph)
After=network-online.target blackbox-dkg.service
Wants=blackbox-dkg.service

[Service]
Type=simple
Environment=HERMES_HOME=$HERMES_HOME
Environment=BLACKBOX_HOME=$BLACKBOX_HOME
Environment=PYTHONPYCACHEPREFIX=$(blackbox_pycache)
ExecStart=$HERMES_BIN blackbox curate run$peer_args$publisher_arg
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target default.target
CURATOR_UNIT
    step "  It signs nothing until you accept the automation policy:  blackbox curate policy"
    if [ -n "$publisher_arg" ]; then
        step "  This node is the batch publisher (--publisher): run it on the wallet holder only"
    fi
}

# ---------------------------------------------------------------------------
# The curate watcher (W3) — OPT-IN: alarms and NEW threats to this node's own
# channel. The URL is a credential (a Slack webhook URL is a bearer secret), so
# it is written to <curate home>/alarm_sink.json (mode 600, never replaced once
# there) and never into the world-readable unit or the process's arguments:
#   BLACKBOX_CURATOR_WEBHOOK="https://hooks.slack.com/services/…" bash blackbox-install.sh
# On a bench this registers blackbox-curate-watch, a long-running
# `curate watch --interval` (never a `--once` timer: the watcher keeps when it
# last posted metrics in memory). On a curator node (BLACKBOX_CURATOR_SERVICE=1)
# the beat already polls the same alarms, so only the sink is written.
# Disable anytime:  systemctl disable --now blackbox-curate-watch
# ---------------------------------------------------------------------------
register_curate_watch() {
    local url="${BLACKBOX_CURATOR_WEBHOOK:-}"
    [ -n "$url" ] || return 0
    heading "Setting up this node's alarm channel"
    # Only characters that need no JSON escaping and no systemd/shell quoting.
    local allowed='A-Za-z0-9._~:/?#@=&%+-'
    case "$url" in
        https://?*) ;;
        *) warn "refused BLACKBOX_CURATOR_WEBHOOK: it must be an https:// URL"; return 0 ;;
    esac
    case "$url" in
        *[!$allowed]*) warn "refused BLACKBOX_CURATOR_WEBHOOK: it holds a character outside $allowed"; return 0 ;;
    esac
    local kind=webhook sink="$BLACKBOX_HOME/curate/alarm_sink.json"
    case "$url" in
        https://hooks.slack.com/*) kind=slack ;;
    esac
    if [ -e "$sink" ]; then
        step "  kept the existing $sink (edit it to change the channel)"
    elif (umask 077 && mkdir -p "$(dirname "$sink")" && printf '{"kind": "%s", "url": "%s"}\n' "$kind" "$url" > "$sink"); then
        ok "alarm channel written ($kind, $sink, mode 600)"
    else
        warn "could not write $sink; the watcher has no channel until it exists"
        return 0
    fi
    if [ "${BLACKBOX_CURATOR_SERVICE:-0}" = 1 ]; then
        step "  the curator service's beat posts this node's alarms; no separate watcher is registered"
        return 0
    fi
    if ! have_systemd; then
        warn "the curate watch unit is provided for Linux with systemd only."
        warn "Start it yourself on this machine:  blackbox curate watch --interval 60"
        return 0
    fi
    install_node_unit blackbox-curate-watch "curate watch" <<WATCH_UNIT
[Unit]
Description=Agent Blackbox curate watcher (alarms and new threats to this node's channel)
After=network-online.target blackbox-dkg.service
Wants=blackbox-dkg.service

[Service]
Type=simple
Environment=HERMES_HOME=$HERMES_HOME
Environment=BLACKBOX_HOME=$BLACKBOX_HOME
Environment=PYTHONPYCACHEPREFIX=$(blackbox_pycache)
ExecStart=$HERMES_BIN blackbox curate watch --interval 60
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target default.target
WATCH_UNIT
}

# A TCP port a service may own: digits only, 1024-65535.
valid_service_port() {
    case "$1" in
        ""|*[!0-9]*|??????*) return 1 ;;
    esac
    [ "$1" -ge 1024 ] && [ "$1" -le 65535 ]
}

# ---------------------------------------------------------------------------
# The lab tunnel (§03.5) — OPT-IN, the node that runs the lab controller only:
#   BLACKBOX_LAB_TUNNEL=lab@lab-1.example bash blackbox-install.sh
# An autossh forward from 127.0.0.1:<BLACKBOX_LAB_TUNNEL_PORT, default 8790> to
# the lab API on the lab host's own loopback (<BLACKBOX_LAB_PORT, default 8790>,
# `python -m threat_lab serve`), with the lab-only key (BLACKBOX_LAB_TUNNEL_KEY,
# default <curate home>/lab/tunnel_key) and nothing else. The lab host's key is
# pinned (StrictHostKeyChecking=yes): connect once by hand first to accept it.
# The lab controller then reaches the lab at http://127.0.0.1:<tunnel port>.
# Disable anytime:  systemctl disable --now blackbox-lab-tunnel
# ---------------------------------------------------------------------------
register_lab_tunnel() {
    local host="${BLACKBOX_LAB_TUNNEL:-}"
    [ -n "$host" ] || return 0
    heading "Registering the lab tunnel"
    local local_port="${BLACKBOX_LAB_TUNNEL_PORT:-8790}" lab_port="${BLACKBOX_LAB_PORT:-8790}"
    local key="${BLACKBOX_LAB_TUNNEL_KEY:-$BLACKBOX_HOME/curate/lab/tunnel_key}"
    # A leading '-' would reach ssh as an option; one optional user@ only.
    case "$host" in
        -*|@*|*@|*@*@*|*[!A-Za-z0-9._@-]*)
            warn "refused BLACKBOX_LAB_TUNNEL '$host': [user@]host with letters, digits, . _ - only"; return 0 ;;
    esac
    if ! valid_service_port "$local_port" || ! valid_service_port "$lab_port"; then
        warn "refused the lab tunnel ports ($local_port, $lab_port): each must be a number from 1024 to 65535"
        return 0
    fi
    case "$key" in
        /*) ;;
        *) warn "refused BLACKBOX_LAB_TUNNEL_KEY '$key': it must be an absolute path"; return 0 ;;
    esac
    case "$key" in
        *[!A-Za-z0-9._/-]*) warn "refused BLACKBOX_LAB_TUNNEL_KEY '$key': letters, digits, . _ - / only"; return 0 ;;
    esac
    local forward="-o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -i $key -L 127.0.0.1:$local_port:127.0.0.1:$lab_port $host"
    if ! have_systemd; then
        warn "the lab tunnel unit is provided for Linux with systemd only."
        warn "Start it yourself on this machine:  autossh -M 0 -N $forward"
        return 0
    fi
    local autossh
    autossh="$(command -v autossh || true)"
    if [ -z "$autossh" ]; then
        warn "autossh is not installed (sudo apt-get install autossh); re-run the installer after installing it"
        return 0
    fi
    [ -f "$key" ] || warn "no lab-only key at $key yet: the tunnel retries until it is there"
    install_node_unit blackbox-lab-tunnel "lab tunnel" <<TUNNEL_UNIT
[Unit]
Description=Agent Blackbox lab tunnel (SSH forward to the threat lab's loopback API)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=AUTOSSH_GATETIME=0
ExecStart=$autossh -M 0 -N $forward
UMask=0077
Restart=always
RestartSec=30

[Install]
WantedBy=multi-user.target default.target
TUNNEL_UNIT
    step "  first connection: ssh -i $key $host once by hand to pin the lab host's key"
}

# ---------------------------------------------------------------------------
# The key console (§03.2, C3) — OPT-IN, the node that holds root A only:
#   sudo BLACKBOX_KEY_CONSOLE=1 bash blackbox-install.sh
# A SYSTEM unit (root needed): `curate console` on 127.0.0.1:9710 as its own
# system user, with no new privileges, a read-only system, no writable+executable
# memory and no core dumps. ProtectHome is left off because the Hermes install
# and the curate home live under a home folder. Operator steps (printed below):
#   - kernel.yama.ptrace_scope >= 2 on the host, so no process of any uid but
#     root can read the console's memory while it holds a decrypted key;
#   - give blackbox-console access to the curate home and the Hermes install;
#   - <curate home>/console_settings.json (see curate/console/commands.py);
#   - tailscale serve --bg http://127.0.0.1:9710 (never Funnel; needs tailnet admin).
# Disable anytime:  systemctl disable --now blackbox-console
# ---------------------------------------------------------------------------
register_key_console() {
    [ "${BLACKBOX_KEY_CONSOLE:-0}" = 1 ] || return 0
    heading "Registering the key console (this node holds root A)"
    local port=9710 user=blackbox-console
    if ! have_systemd || [ "$(id -u)" != 0 ]; then
        warn "the key console is a systemd SYSTEM unit on Linux: re-run the installer as root with BLACKBOX_KEY_CONSOLE=1."
        warn "Nothing was registered; the console is not running."
        return 0
    fi
    if ! id "$user" >/dev/null 2>&1 \
            && ! useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "$user"; then
        warn "could not create the $user system user; the key console was not registered"
        return 0
    fi
    install_node_unit blackbox-console "key console" <<CONSOLE_UNIT
[Unit]
Description=Agent Blackbox key console (root A; reached only through tailscale serve)
After=network-online.target

[Service]
Type=simple
User=$user
Group=$user
Environment=HERMES_HOME=$HERMES_HOME
Environment=BLACKBOX_HOME=$BLACKBOX_HOME
Environment=PYTHONPYCACHEPREFIX=$(blackbox_pycache)
ExecStart=$HERMES_BIN blackbox curate console --port $port
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=$BLACKBOX_HOME/curate
MemoryDenyWriteExecute=yes
LimitCORE=0
PrivateTmp=yes
RestrictSUIDSGID=yes
LockPersonality=yes
UMask=0077
Restart=on-failure
RestartSec=30

[Install]
WantedBy=multi-user.target
CONSOLE_UNIT
    local scope
    scope="$(cat "$BLACKBOX_PTRACE_SCOPE_FILE" 2>/dev/null || true)"
    case "$scope" in
        2|3) ok "kernel.yama.ptrace_scope is $scope" ;;
        *) warn "kernel.yama.ptrace_scope is ${scope:-unavailable}; the key console needs 2 or more. On this host run:"
           step "  set kernel.yama.ptrace_scope = 2 in a file under /etc/sysctl.d/ (for example 60-blackbox-ptrace.conf), then run: sysctl --system" ;;
    esac
    step "  give $user access:  setfacl -R -m u:$user:rwX $BLACKBOX_HOME/curate  (and read access to the Hermes install)"
    step "  write $BLACKBOX_HOME/curate/console_settings.json (tailscaleLogin, magicDnsHost, loginPassphraseHash)"
    step "  then, as the tailnet admin:  tailscale serve --bg http://127.0.0.1:$port   (never Funnel)"
}

# ── A Hermes that is already installed (Hermes Desktop, Hermes's own installer) ─────────────────
# The one-line install clones Agent Blackbox (a Hermes fork) and builds its Hermes into HERMES_HOME.
# On a machine that already runs another Hermes that would put a second, possibly older Hermes into
# the same ~/.hermes and fight over the `hermes` launcher (found 2026-11-03 with Hermes Desktop
# 0.22.6). There, Blackbox is what Hermes's own plugin system is for: install it from the Hermes
# plugin catalog into that Hermes (the catalog's reviewed pin, Hermes's trust model) and run
# `hermes blackbox setup` — this same installer in setup-only mode. Our own earlier installs (an
# Agent Blackbox checkout) are recognised and keep updating as before.
# BLACKBOX_USE_EXISTING_HERMES=0 keeps the standalone install.

# Prints the Hermes launcher to use when another Hermes is installed here; fails otherwise.
existing_foreign_hermes() {
    [ "${BLACKBOX_USE_EXISTING_HERMES:-1}" = 0 ] && return 1
    local hermes="" dir=""
    # The first hermes that says where it is installed decides. One that does not answer is passed
    # over when its checkout is gone, so it does not hide the working Hermes further along PATH
    # (KI-714). Asked first of each, whatever state it is in: does it lead to a Blackbox checkout that
    # is still here? That Blackbox is ours and is repaired (installed_blackbox_checkout), not handed over.
    while IFS= read -r hermes; do
        ! launcher_blackbox_checkout "$hermes" >/dev/null || return 1
        [ -x "$hermes" ] || continue
        dir="$(hermes_install_dir "$hermes")"
        [ -n "$dir" ] && [ -d "$dir" ] || continue
        [ -f "$dir/plugins/blackbox/plugin.yaml" ] && return 1   # an Agent Blackbox checkout: ours
        printf '%s\n' "$hermes"
        return 0
    done < <(printf '%s\n' "$HOME/.local/bin/hermes"; type -ap hermes 2>/dev/null || true)
    # None said where it is installed: we cannot tell whose it is, so nothing is decided on a guess
    # and the standalone install runs (LES-011).
    return 1
}

# Installs Blackbox into the Hermes that is already here and hands over to its setup; never returns.
# Installs Blackbox into the Hermes that is already here and hands over to its setup (never
# returns); with a second argument "return", runs setup and returns its status instead.
install_into_existing_hermes() {
    local hermes="$1" then="${2:-exec}"
    local version
    version="$("$hermes" --version 2>/dev/null </dev/null | sed -n 1p || true)"   # sed reads it all: head would break the pipe
    heading "Using your Hermes"
    ok "Found ${version:-Hermes} ($hermes)"
    step "Blackbox installs into this Hermes as a plugin; no second Hermes is installed and your hermes command is not changed."
    if [ "$SKIP_DKG" = true ]; then
        warn "--skip-dkg is not used when installing into an existing Hermes; setup installs Blackbox's DKG node."
    fi
    # The list is captured first: `hermes plugins list | grep -q` under pipefail fails when grep
    # stops early and Hermes, still printing its table, dies of SIGPIPE (2026-11-03,
    # Hermes Desktop). The plugin's folder counts too: it is what Hermes's "already exists" refusal checks.
    local listed=""
    listed="$("$hermes" plugins list 2>/dev/null || true)"
    if [ -d "$HERMES_HOME/plugins/blackbox" ] ||
        grep -qE '(^|[^[:alnum:]_-])blackbox([^[:alnum:]_-]|$)' <<<"$listed"; then
        ok "The Blackbox plugin is already installed in this Hermes"
        step "Updating it to the version the Hermes plugin catalog lists ..."
        "$hermes" plugins update blackbox || warn "The plugin update did not finish; setup continues with the installed version."
    else
        step "Installing the Blackbox plugin from the Hermes plugin catalog ..."
        if ! "$hermes" plugins install blackbox --yes-deps --enable; then
            err "Hermes could not install the Blackbox plugin (its reason is above)."
            step "Update Hermes (hermes update), then run this installer again."
            exit 1
        fi
    fi
    local args=()
    [ "$BLACKBOX_DKG_STORE_BACKEND" = auto ] || args+=(--store "$BLACKBOX_DKG_STORE_BACKEND")
    # ${args[@]+...}: macOS bash 3.2 treats an empty array as unset under `set -u`.
    step "Running: hermes blackbox setup ${args[*]+${args[*]}}"
    if [ "$then" = return ]; then
        "$hermes" blackbox setup ${args[@]+"${args[@]}"}
        return
    fi
    exec "$hermes" blackbox setup ${args[@]+"${args[@]}"}
}

# Hermes names a checkout's environment record $HERMES_HOME/installs/<key>, key = the first 16 hex
# of sha256(the checkout's resolved path) (pm/environments.py install_key).
hermes_install_key() {
    local resolved
    resolved="$(cd "$1" 2>/dev/null && pwd -P)" || return 1
    hermes_path_key "$resolved"
}

# The same key for the path $1 as written: for a checkout that may not exist.
hermes_path_key() {
    # LC_ALL=C: macOS's shasum is a Perl script that panics on a locale it cannot set.
    if command -v sha256sum >/dev/null 2>&1; then
        printf '%s' "$1" | sha256sum | cut -c1-16
    else
        printf '%s' "$1" | LC_ALL=C shasum -a 256 | cut -c1-16
    fi
}

# A fresh clone at the path of a checkout that is gone inherits that checkout's environment record
# (same path, same key), and Hermes refuses to reconcile it ("recorded dependency lock is missing;
# refusing to drop plugins"), so Hermes cannot start and the install rolls back (KI-467). The
# record belongs to nothing that exists any more: it is removed so the clone builds its own.
drop_stale_hermes_install_record() {
    [ "${BLACKBOX_FRESH_CLONE:-false}" = true ] && [ -n "$REPO_DIR" ] || return 0
    local key record
    key="$(hermes_install_key "$REPO_DIR")" || return 0
    record="$HERMES_HOME/installs/$key"
    [ -d "$record" ] || return 0
    step "Removing the environment record an earlier checkout at $REPO_DIR left ($record), so this fresh checkout builds its own."
    rm -rf "$record"
}

# Another Hermes in this Hermes home: where Hermes Desktop and Hermes's own installer put theirs.
# Prints its launcher, or fails (none, opted out, or it is an Agent Blackbox checkout).
other_hermes_in_home() {
    [ "${BLACKBOX_USE_EXISTING_HERMES:-1}" = 0 ] && return 1
    local dir="$HERMES_HOME/hermes-agent"
    [ -x "$dir/.hermes/bin/hermes" ] || return 1
    [ -f "$dir/plugins/blackbox/plugin.yaml" ] && return 1
    printf '%s\n' "$dir/.hermes/bin/hermes"
}

# The pids of Blackbox's dashboard on its port, one a line: only a process whose own command line ends in
# "blackbox dashboard" (the plugin's ownership rule, dashboard/command.py), never anything else there.
blackbox_dashboard_pids() {
    local pid=""
    command -v lsof >/dev/null 2>&1 || return 0
    for pid in $(lsof -tiTCP:"${BLACKBOX_DASHBOARD_PORT:-9700}" -sTCP:LISTEN 2>/dev/null); do
        case "$(ps -o command= -p "$pid" 2>/dev/null)" in
            *" blackbox dashboard"|*" blackbox dashboard "*) printf '%s\n' "$pid" ;;
        esac
    done
    return 0
}

# Stops Blackbox's dashboard: through its supervisor, then one setup started directly on its port.
stop_blackbox_dashboard() {
    local pid=""
    case "$(blackbox_dashboard_supervisor)" in
        systemd) systemctl stop blackbox-dashboard >/dev/null 2>&1 || true ;;
        systemd-user) systemctl --user stop blackbox-dashboard >/dev/null 2>&1 || true ;;
        launchd) launchctl bootout "gui/$(id -u)/$BLACKBOX_DASHBOARD_LAUNCHD_LABEL" >/dev/null 2>&1 || true ;;
    esac
    for pid in $(blackbox_dashboard_pids); do
        kill -TERM "$pid" 2>/dev/null || true
    done
}

# Stops the running dashboard of the release in checkout $1 when that release copies the plugin in place (up to 1.5.0;
# 1.6.0 and later swap the copy in by rename and keep running: their hooks ask the dashboard during the upgrade).
# WHY (BB-INSTALL-017): it sees the new checkout and copies the plugin itself, the folder deleted first. A session
# started then had no Blackbox, and a restart in the middle left half a copy, which failed the whole upgrade.
# A release it cannot read is left as it is. start_dashboard and register_dashboard_service start the new one;
# rollback_restart_dashboard the old one. A stopped service stays stopped: launchd forgets it, systemd does not restart it.
stop_dashboard_that_copies_in_place() {
    local version
    version="$(sed -n 's/^version:[[:space:]]*"\([0-9][0-9.]*\)".*/\1/p' "$1/plugins/blackbox/plugin.yaml" 2>/dev/null)" || return 0
    case "$version" in 1.[0-5].*) ;; *) return 0 ;; esac
    case "$BLACKBOX_AUTO_DASHBOARD" in 0|false|never|no) return 0 ;; esac   # this run would not start it again
    stop_dashboard_and_wait "Stopping the Blackbox $version dashboard while its files are replaced; the new one starts at the end."
}

# Says $1, stops the dashboard and waits (at most BLACKBOX_DASHBOARD_STOP_TRIES seconds) until it is gone, with what this
# run started itself: a dashboard still starting is not on its port yet. Nothing runs: nothing said.
BLACKBOX_DASHBOARD_STOP_TRIES=20
stop_dashboard_and_wait() {
    local supervisor pids pid tries=0
    supervisor="$(blackbox_dashboard_supervisor)"
    [ "$supervisor" != systemd ] || can_write_system_units || return 0   # root's service: not ours to stop or start
    pids="$(blackbox_dashboard_pids)"
    [ -n "$supervisor$pids" ] || [ -s "$INSTALL_RECORD_DIR/started-pids" ] || return 0
    step "$1"
    stop_blackbox_dashboard
    [ "$supervisor" != launchd ] || blackbox_launchd_wait_gone "gui/$(id -u)/$BLACKBOX_DASHBOARD_LAUNCHD_LABEL"
    for pid in $pids $(cat "$INSTALL_RECORD_DIR/started-pids" 2>/dev/null); do
        while kill -0 "$pid" 2>/dev/null; do
            if [ "$tries" -ge "$BLACKBOX_DASHBOARD_STOP_TRIES" ]; then
                warn "The dashboard did not stop; this goes on beside it."
                return 0
            fi
            sleep 1
            tries=$((tries + 1))
        done
    done
}

# Service files of the Blackbox being retired: they start the node and dashboard from its old
# folder, so a later start "through the service" would run the old home ("No config found").
# Only files naming that folder are removed; the setup that follows registers fresh ones.
retire_services_pointing_into() {
    local folder="$1" label name unit
    for label in $BLACKBOX_LAUNCHD_LABELS; do
        unit="$HOME/Library/LaunchAgents/$label.plist"
        grep -qF "$folder/" "$unit" 2>/dev/null || continue
        # bootout exits 3 when the service is not loaded; under set -e that would end the install
        launchctl bootout "gui/$(id -u)/$label" >/dev/null 2>&1 || true
        rm -f "$unit"
    done
    command -v systemctl >/dev/null 2>&1 || return 0
    for name in $BLACKBOX_SERVICE_NAMES; do
        unit="$HOME/.config/systemd/user/$name.service"
        if grep -qF "$folder/" "$unit" 2>/dev/null; then
            systemctl --user disable --now "$name" >/dev/null 2>&1 || true
            rm -f "$unit"
        fi
        unit="$BLACKBOX_SYSTEMD_DIR/$name.service"
        if grep -qF "$folder/" "$unit" 2>/dev/null && [ -w "$BLACKBOX_SYSTEMD_DIR" ]; then
            systemctl disable --now "$name" >/dev/null 2>&1 || true
            rm -f "$unit"
        elif grep -qF "$folder/" "$unit" 2>/dev/null; then   # root's: this account can not take it away
            warn "The system service $name still starts Blackbox from $folder, which is not used any more. Remove it with: sudo systemctl disable --now $name && sudo rm $(printf '%q' "$unit")"
        fi
    done
    systemctl --user daemon-reload >/dev/null 2>&1 || true
    if [ -w "$BLACKBOX_SYSTEMD_DIR" ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
    return 0
}

# Takes the checkout $1 out of use: moved aside under a name of its own, never deleted — it can hold
# the person's own files, committed or not, ignored by git or not. They are told where it is, how big
# it is and how to delete it.
retire_checkout() {
    local repo="$1" kept size=""
    kept="$(free_name_beside "$repo" .before-blackbox-moved)"
    if ! mv "$repo" "$kept"; then
        warn "The folder Blackbox ran from stays at $repo: it could not be moved aside (the reason is above)."
        return 0
    fi
    # Said at once: nothing that can fail comes before it.
    ok "The folder Blackbox ran from is kept: $kept"
    step "Look through it for files of your own. When you no longer need it: rm -rf $(printf '%q' "$kept")"
    if [ -d "$kept/.dkg" ]; then
        warn "It also holds a DKG node's folder, with that node's KEYS, in $kept/.dkg. Blackbox's node is at $HERMES_HOME/blackbox/node/.dkg. Delete the old one only when Blackbox works and you are sure you do not need those keys."
    fi
    size="$(du -sh "$kept" 2>/dev/null | awk '{ print $1 }' || true)"
    [ -z "$size" ] || step "Its size: $size"
}

# Where the path $1 (or its nearest folder that exists) is mounted: two paths with one answer are on one disk.
disk_of() {
    local path="$1"
    while [ ! -e "$path" ]; do path="$(dirname "$path")"; done
    df -P "$path" 2>/dev/null | awk 'NR == 2 { print $1, $NF }'
}

# Whether $2 holds everything of $1 but sockets: each file with the same bytes, each link as the same link.
node_copy_is_whole() {
    local from="$1" to="$2" path
    [ -d "$to" ] || return 1
    while IFS= read -r path; do
        if [ -L "$from/$path" ]; then
            [ -L "$to/$path" ] && [ "$(readlink "$from/$path")" = "$(readlink "$to/$path")" ] || return 1
        elif [ -d "$from/$path" ]; then
            [ -d "$to/$path" ] && [ ! -L "$to/$path" ] || return 1
        elif [ -f "$from/$path" ]; then
            [ -f "$to/$path" ] && [ ! -L "$to/$path" ] && cmp -s "$from/$path" "$to/$path" || return 1
        fi
    done < <(cd "$from" && find . ! -type s)
}

# Moves the node's folder $1 (its identity, keys and graph) to $2, where nothing is yet. On one disk that is
# one step, done or not done. Across disks it is a copy that can stop half-way, so it is made beside the
# place, compared, and only then given its name; $1 stays where it is until the person deletes it. Fails with
# $1 untouched and nothing at $2.
move_node_folder() {
    local from="$1" to="$2" incoming="$2.incoming" disk
    mkdir -p "$(dirname "$to")" || return 1
    disk="$(disk_of "$from")"
    if [ -n "$disk" ] && [ "$disk" = "$(disk_of "$(dirname "$to")")" ]; then
        mv "$from" "$to"
        return
    fi
    [ -z "$INSTALL_RECORD_DIR" ] || : >"$INSTALL_RECORD_DIR/node-copied"   # $from is only read from here on
    rm -rf "${incoming:?}"   # a copy an earlier run did not finish
    step "Copying the DKG node's folder to another disk; the old one is kept ..."
    cp -pR "$from" "$incoming" 2>/dev/null || true
    # A socket is no part of the node's state: a running node made it and makes it again. BSD cp skips one,
    # GNU cp copies it, and a dead node.sock left in the moved folder is what the node then finds.
    find "$incoming" -type s -exec rm -f {} + 2>/dev/null || true
    if node_copy_is_whole "$from" "$incoming" && mv "$incoming" "$to"; then
        return 0
    fi
    rm -rf "${incoming:?}"
    return 1
}

# Blackbox was installed first (with its own Hermes) and the user then installed Hermes Desktop:
# two Hermes programs now share one ~/.hermes, the `hermes` command runs ours and the app runs
# Hermes Desktop's (found 2026-11-03). Blackbox moves onto that Hermes, so there is one Hermes again:
# the node (its identity, keys and synced graph) moves to where `hermes blackbox setup` keeps it,
# the hermes command runs that Hermes, Blackbox is installed into it and set up, and only then is
# the Hermes this installer put here retired (its checkout moved aside, its environment record removed).
# Never returns.
move_onto_existing_hermes() {
    local other="$1" ours="$2"
    local node_home="$HERMES_HOME/blackbox/node/.dkg" launcher="$HOME/.local/bin/hermes" pid="" waited=0
    heading "Moving Blackbox onto your Hermes"
    ok "Found $("$other" --version 2>/dev/null </dev/null | sed -n 1p || true) ($other) beside the Hermes Blackbox installed ($ours)"
    step "Blackbox moves into that Hermes and the Hermes it installed is retired; your node, its graph and keys move with it."
    stop_blackbox_dashboard
    blackbox_dkg_control stop >/dev/null 2>&1 || true
    [ -f "$ours/.dkg/daemon.pid" ] && pid="$(tr -dc '0-9' <"$ours/.dkg/daemon.pid")"
    while [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && [ "$waited" -lt 60 ]; do
        sleep 1
        waited=$((waited + 1))
    done
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        err "Blackbox's DKG node did not stop, so it was not moved; nothing else changed."
        exit 1
    fi
    if [ -d "$ours/.dkg" ] && [ ! -e "$node_home" ]; then
        if ! move_node_folder "$ours/.dkg" "$node_home"; then
            err "Blackbox's DKG node could not be moved to $node_home. It is whole, with its keys, at $ours/.dkg."
            step "Make room on that disk (the reason is above), then run this installer again."
            exit 1
        fi
        ok "Blackbox's DKG node is now at $node_home"
    fi
    # Noted before the hermes command changes: a run stopped from here on still knows this folder is ours.
    mkdir -p "$(dirname "$(blackbox_moving_from_file)")" && printf '%s\n' "$ours" >"$(blackbox_moving_from_file)"
    retire_services_pointing_into "$ours"
    # The copy `blackbox attach` placed is Blackbox's own; Hermes's plugin install wants the folder free.
    if [ -d "$HERMES_HOME/plugins/blackbox" ] &&
        ! grep -q '"blackbox"' "$HERMES_HOME/plugins/.install-metadata.json" 2>/dev/null; then
        rm -rf "$HERMES_HOME/plugins/blackbox"
    fi
    # The hermes command runs that Hermes: the same launcher Hermes publishes for itself.
    if grep -qF "$ours/" "$launcher" 2>/dev/null; then
        printf '#!/bin/sh\nexec "%s" "$@"\n' "$other" > "$launcher"
        chmod 755 "$launcher"
        ok "The hermes command now runs $other"
    fi
    if ! install_into_existing_hermes "$other" return; then
        err "Setting Blackbox up in that Hermes did not finish; the Hermes Blackbox installed is kept at $ours."
        step "Fix the reason above, then run this installer again: it picks up where this stopped."
        exit 1
    fi
    local key=""
    key="$(hermes_install_key "$ours" 2>/dev/null || true)"
    retire_checkout "$ours"
    rm -f "$(blackbox_moving_from_file)"
    [ -n "$key" ] && rm -rf "$HERMES_HOME/installs/$key"
    ok "Done: there is one Hermes again, with Blackbox in it."
    exit 0
}

# ── System protection: the root helper (blackbox-netd), a part of Blackbox (DEC-230) ─────────
# DNS Shield and the Threat Firewall (and cutting connections, SSH lockdown, Lock remote access, the
# Linux agent sandbox) need a small root helper. There is no question: one line, then the password.
#   A NEW install has the helper or is not made. It is downloaded and checked in a private temporary
#   folder before anything on the machine changes (preflight_system_protection), and installed first
#   (install_required_helper): whoever is asked for the password is still at the screen, and a "no"
#   undoes nothing but the helper itself. A later failure takes it away again (rollback).
#   An UPDATE never removes or weakens: when the helper can not be downloaded, or the password is not
#   given, the one that was there keeps running, the update goes on, and it says what was not updated.
# On macOS it is a LaunchDaemon; on Linux a systemd unit (helper/src/platform/linux/install.rs),
# installed with one `sudo` that is forgotten again at once (`sudo -k`: an agent started from this
# terminal later must not inherit it).
#
# The binary is the prebuilt one for this Mac's architecture from the release, checked against
# the SHA-256 committed in this checkout (plugins/blackbox/helper/release-manifest.txt — the
# trust anchor is the repository, not the download server), then installed by the helper's own
# `install` subcommand, which checks it again on a root-only copy before it starts anything.
# Tests (and a locally built helper) pass BLACKBOX_HELPER_PATH + BLACKBOX_HELPER_SHA256 instead.
BLACKBOX_SYSTEM_PROTECTION="${BLACKBOX_SYSTEM_PROTECTION:-}"   # yes | no; "no" (--no-system-protection) is for tests only
# THE switch per system: where a new install must have the helper. A system taken out of this list
# installs without it and says so (--system-protection still installs one there).
BLACKBOX_HELPER_SYSTEMS="macos linux"   # each needs its files in the values below (a test holds that)
# The helper this installer's release carries: the lines of plugins/blackbox/helper/release-manifest.txt
# (a test keeps them equal). WHY here too: a first install has no checkout yet when the helper must be
# checked, and this script already is what the person trusts; nothing else is fetched to learn them.
BLACKBOX_HELPER_RELEASE="version 0.3.0
631f5521127b252ea10b54bbd31dc2f383ce74310f8b2fc5b8f037810b954733  blackbox-netd-darwin-arm64
67b460626c2c65e141d82b289d11a478d3d79e9cb512b264932cf32dec69c61c  blackbox-netd-darwin-x86_64
6db632745f2206b215e0b50c061b0bbf271ddece9fa36295397c22f4331367b4  blackbox-netd-linux-arm64
cff979cd063f33caf4ef01a9b44baf044869b34e0c0f1496089821050a215558  blackbox-netd-linux-x86_64"
BLACKBOX_HELPER_PATH="${BLACKBOX_HELPER_PATH:-}"
BLACKBOX_HELPER_SHA256="${BLACKBOX_HELPER_SHA256:-}"
# Where the helper lives, per OS (the plugin's kernel/system_helper/platform/<os>.py names the same):
# its root-only folder, its program, its service definition (BLACKBOX_HELPER_DAEMON: a LaunchDaemon
# or a systemd unit), and its public receipt ("sha256 <hex>" of the installed program, written by
# its own install: the helper's folder is root-only, so this is how an up-to-date helper is told
# apart). BLACKBOX_HELPER_KEY_DIR is the plugin's copy of the helper's plan key — ONE place per
# person, whichever Blackbox (this install or a companion app) serves the dashboard (helper/PLAN.md).
case "$(uname -s 2>/dev/null)" in
    Linux*)
        BLACKBOX_HELPER_HOME="/var/lib/blackbox/netd"
        BLACKBOX_HELPER_PROGRAM="/usr/local/libexec/blackbox/blackbox-netd"
        BLACKBOX_HELPER_DAEMON="/etc/systemd/system/blackbox-netd.service"
        BLACKBOX_HELPER_RECEIPT="/var/lib/blackbox/netd-installed"
        # ONE fixed place, whatever XDG_CONFIG_HOME says (BB-LINUX-094: a key written under the value of
        # the moment was not found once the person moved it, and every agent lost its network).
        BLACKBOX_HELPER_KEY_DIR="$HOME/.config/blackbox/helper"
        BLACKBOX_ADMIN_PROMPT="your password is asked here in the terminal, for sudo" ;;
    *)
        BLACKBOX_HELPER_HOME="/Library/Application Support/Blackbox/netd"
        BLACKBOX_HELPER_PROGRAM="$BLACKBOX_HELPER_HOME/blackbox-netd"
        BLACKBOX_HELPER_DAEMON="/Library/LaunchDaemons/ai.umanitek.blackbox.netd.plist"
        BLACKBOX_HELPER_RECEIPT="/Library/Application Support/Blackbox/netd-installed"
        BLACKBOX_HELPER_KEY_DIR="$HOME/Library/Application Support/Blackbox/helper"
        BLACKBOX_ADMIN_PROMPT="Your Mac's password is asked here in the terminal" ;;
esac
# pending (checked, to be installed) | installed | kept (an update left the one that was there) |
# missing (an update could not add one) | off (not part of this install) | skipped (left out for a test)
BLACKBOX_SYSTEM_PROTECTION_STATE=""
BLACKBOX_HELPER_FOLDER=""   # the private folder with the checked download, and its SHA-256
BLACKBOX_HELPER_CHECKED_SHA=""
BLACKBOX_NEW_INSTALL=""     # true | false, decided once, before anything changes

helper_manifest_file() {
    local candidate
    for candidate in "${REPO_DIR:-}/plugins/blackbox/helper/release-manifest.txt" \
        "$HERMES_HOME/plugins/blackbox/helper/release-manifest.txt"; do
        [ -f "$candidate" ] && { printf '%s\n' "$candidate"; return 0; }
    done
    return 1
}

# The release's binary name for this machine: blackbox-netd-<darwin|linux>-<arm64|x86_64>.
helper_asset_name() {
    local system arch
    case "$(uname -s)" in
        Darwin*) system=darwin ;;
        Linux*) system=linux ;;
        *) return 1 ;;
    esac
    case "$(uname -m)" in
        arm64|aarch64) arch=arm64 ;;
        x86_64|amd64) arch=x86_64 ;;
        *) return 1 ;;
    esac
    printf 'blackbox-netd-%s-%s\n' "$system" "$arch"
}

# "<field> <asset>" lookups in the manifest: `version 0.1.0` and `<sha256>  <asset>` lines.
# Only a plain version (digits, letters, dots, dashes): it becomes part of the download address, and a
# manifest someone changed could otherwise point the download elsewhere on the host (`../`).
helper_manifest_version() { awk '$1 == "version" && $2 ~ /^[0-9A-Za-z][0-9A-Za-z.-]*$/ && length($2) <= 40 { print $2; exit }' "$1"; }
helper_manifest_sha256() {
    awk -v asset="$2" '$2 == asset && $1 ~ /^[0-9a-f]{64}$/ { print $1; exit }' "$1"
}

sha256_of() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"; else sha256sum "$1"; fi | awk '{ print $1 }'; }

# The SHA-256 of the helper installed on this Mac (empty when there is none, or it predates receipts).
helper_installed_sha() {
    awk '$1 == "sha256" { print tolower($2); exit }' "$BLACKBOX_HELPER_RECEIPT" 2>/dev/null || true
}

# The manifest lines of the helper this run installs: those of the checkout or plugin it installs
# FROM when that is already here (a clone, `hermes blackbox setup`, or after the download), else this
# script's own. Fails for another repository or branch that is not downloaded yet: its helper is not
# ours to name, so it is read from its own checkout (install_required_helper, after resolve_repo).
helper_release_values() {
    local file="" root=""
    if [ "$BLACKBOX_SETUP_ONLY" = true ]; then
        root="${BLACKBOX_PLUGIN_DIR:-}"
    elif [ -n "$REPO_DIR" ]; then
        root="$REPO_DIR/plugins/blackbox"
    elif install_uses_local_checkout; then
        root="$BLACKBOX_INSTALL_ROOT/plugins/blackbox"
    fi
    file="$root/helper/release-manifest.txt"
    if [ -n "$root" ] && [ -f "$file" ]; then
        cat "$file"
    elif [ "$REPO_URL $REPO_BRANCH" = "https://github.com/umanitek/agent-blackbox.git main" ]; then
        printf '%s\n' "$BLACKBOX_HELPER_RELEASE"
    else
        return 1
    fi
}

# The SHA-256 of the helper this install carries: the local binary's, else the manifest's for this machine.
helper_expected_sha() {
    local values asset
    if [ -n "$BLACKBOX_HELPER_PATH" ]; then
        printf '%s\n' "$BLACKBOX_HELPER_SHA256" | tr '[:upper:]' '[:lower:]'
        return 0
    fi
    values="$(helper_release_values)" && asset="$(helper_asset_name)" && helper_manifest_sha256 /dev/stdin "$asset" <<<"$values"
    return 0
}

# Whether a person's terminal is here to type the admin password into (/dev/tty opens).
blackbox_terminal_here() {
    { exec 9<>/dev/tty; } 2>/dev/null || return 1
    exec 9>&-
}

# Whether the helper is left out on purpose, for a test (BLACKBOX_SYSTEM_PROTECTION=no, --no-system-protection).
helper_skipped_for_tests() {
    case "$(printf '%s' "$BLACKBOX_SYSTEM_PROTECTION" | tr '[:upper:]' '[:lower:]')" in
        no|n|0|false|off) return 0 ;;
    esac
    return 1
}

# Leaves the mark the dashboard reads when the helper was left out on purpose (and takes it away when not).
note_system_protection_skipped() {
    local mark="$BLACKBOX_HOME/system-protection-skipped"
    if [ "$BLACKBOX_SYSTEM_PROTECTION_STATE" = skipped ]; then
        mkdir -p "$BLACKBOX_HOME" && : >"$mark"
    else
        rm -f "$mark"
    fi
}

# The version of the helper installed here (its receipt's "version" line; nothing when it predates it).
helper_installed_version() {
    awk '$1 == "version" { print $2; exit }' "$BLACKBOX_HELPER_RECEIPT" 2>/dev/null || true
}

# Whether version $1 is older than version $2 (dotted numbers; a part that is not a number counts as 0).
version_older() {
    awk -v a="$1" -v b="$2" 'BEGIN { n = split(a, x, "."); m = split(b, y, "."); if (m > n) n = m;
        for (i = 1; i <= n; i++) { if (x[i] + 0 < y[i] + 0) exit 0; if (x[i] + 0 > y[i] + 0) exit 1 } exit 1 }'
}

# Whether this install is to have the helper: on the systems of BLACKBOX_HELPER_SYSTEMS, or asked for
# by name. Not when the caller ships its own engine (hermes_is_engine_runtime): that app installs the
# helper itself, through its own screen.
helper_wanted() {
    case "$(printf '%s' "$BLACKBOX_SYSTEM_PROTECTION" | tr '[:upper:]' '[:lower:]')" in
        no|n|0|false|off) return 1 ;;
        yes|y|1|true|on) return 0 ;;
    esac
    [ "$BLACKBOX_SETUP_ONLY" != true ] || ! hermes_is_engine_runtime || return 1
    case " $BLACKBOX_HELPER_SYSTEMS " in *" $OS "*) return 0 ;; esac
    return 1
}

# Whether Blackbox was on this machine before this run: then it is an update, which never fails for
# the helper's sake.
blackbox_was_installed() {
    [ -n "${BLACKBOX_INSTALLED_CHECKOUT:-}" ] || [ -f "$BLACKBOX_HOME/install-manifest/manifest.tsv" ] ||
        [ -f "$BLACKBOX_HELPER_DAEMON" ] || blackbox_has_dkg_state
}

# Prints why the helper can not be installed here at all (nothing: it can), changing nothing and
# asking nothing: no systemd, or no way to act as the administrator.
helper_obstacle() {
    local reason
    if [ "$OS" = linux ] && reason="$(systemd_unavailable)"; then
        printf 'it runs as a systemd service, and %s\n' "$reason"
        return 0
    fi
    [ "$(id -u)" != 0 ] || return 0
    if ! command -v "$(system_sudo)" >/dev/null 2>&1; then
        echo "sudo is not installed, so this account can not act as the administrator"
    elif "$(system_sudo)" -n true >/dev/null 2>&1; then
        return 0   # a machine set up without a password
    elif [ "$OS" = macos ] && ! id -Gn | tr ' ' '\n' | grep -qx admin; then
        echo "this account is not an administrator of this Mac"
    elif ! blackbox_terminal_here && ! root_runner_ok; then
        echo "nobody is at a terminal to type the administrator password"
    fi
}

# What to do about the reason $1, as one line.
helper_advice() {
    case "$1" in
        *systemd*) echo "Blackbox needs a Linux that runs systemd. In WSL2, set [boot] systemd=true in /etc/wsl.conf, restart WSL and run this again." ;;
        *"not an administrator"*) echo "Run this again from an administrator's account, or ask an administrator of this Mac to make yours one." ;;
        *terminal*)
            if [ "$BLACKBOX_SETUP_ONLY" = true ]; then
                echo "Open a terminal and run: hermes blackbox setup"
            else
                echo "Open a terminal, run the same command there, and type your password when it asks."
            fi ;;
        *sudo*) echo "Install sudo and give this account the right to use it, then run this again." ;;
        *) echo "Run this again when the reason above is fixed." ;;
    esac
}

# The helper can not be had, for the reason $1: a new install stops here, with nothing done; an update
# goes on with what the machine has and says so.
helper_unavailable() {
    BLACKBOX_SYSTEM_PROTECTION_STATE=missing
    [ ! -f "$BLACKBOX_HELPER_DAEMON" ] || BLACKBOX_SYSTEM_PROTECTION_STATE=kept
    if [ "$BLACKBOX_NEW_INSTALL" = true ]; then
        err "Blackbox was not installed: its system protection helper is a required part, and $1."
        step "$(helper_advice "$1")"
        exit 1
    fi
    if [ "$BLACKBOX_SYSTEM_PROTECTION_STATE" = kept ]; then
        warn "The system protection helper was not updated: $1. The one you had is still installed and running."
    else
        warn "The system protection helper was not added: $1. Everything you had stays as it is."
    fi
    step "$(helper_advice "$1")"
}

# Whether the helper this release names needs no install: the installed one is it, or is newer (kept unless
# BLACKBOX_HELPER_ALLOW_DOWNGRADE=1). Says so and sets the state when it needs none. Asked in the pre-flight,
# and again once a checkout of its own names the helper: off umanitek main that is the first time the
# release's version is known (BB-LINUX-109: an older helper was downloaded and handed over, and the person
# was told "no password").
helper_already_in_place() {
    local expected installed carried
    expected="$(helper_expected_sha)"
    if [ -f "$BLACKBOX_HELPER_DAEMON" ] && [ -n "$expected" ] && [ "$expected" = "$(helper_installed_sha)" ]; then
        BLACKBOX_SYSTEM_PROTECTION_STATE=installed
        ok "The system protection helper is installed and up to date."
        return 0
    fi
    installed="$(helper_installed_version)"
    carried="$(helper_release_values 2>/dev/null | helper_manifest_version /dev/stdin || true)"
    if [ -f "$BLACKBOX_HELPER_DAEMON" ] && [ -n "$installed" ] && [ -n "$carried" ] && version_older "$carried" "$installed" &&
        [ "${BLACKBOX_HELPER_ALLOW_DOWNGRADE:-}" != 1 ]; then
        BLACKBOX_SYSTEM_PROTECTION_STATE=installed
        ok "Kept the newer system protection helper ($installed is installed; this Blackbox carries $carried, which is older)."
        step "To put the older one in its place on purpose, run this again with BLACKBOX_HELPER_ALLOW_DOWNGRADE=1."
        return 0
    fi
    return 1
}

# Before anything on the machine changes: is this a new install, can the helper be installed here, and
# is its download the one this release names? Leaves the checked file in BLACKBOX_HELPER_FOLDER.
preflight_system_protection() {
    local reason
    BLACKBOX_NEW_INSTALL=true
    ! blackbox_was_installed || BLACKBOX_NEW_INSTALL=false
    if helper_skipped_for_tests; then
        BLACKBOX_SYSTEM_PROTECTION_STATE=skipped
        [ ! -f "$BLACKBOX_HELPER_DAEMON" ] || BLACKBOX_SYSTEM_PROTECTION_STATE=installed
        warn "SYSTEM PROTECTION IS SKIPPED (BLACKBOX_SYSTEM_PROTECTION=no, for tests only): DNS Shield and the Threat Firewall are not installed, and this is not a whole Blackbox."
        return 0
    fi
    if ! helper_wanted; then
        BLACKBOX_SYSTEM_PROTECTION_STATE=off
        [ ! -f "$BLACKBOX_HELPER_DAEMON" ] || BLACKBOX_SYSTEM_PROTECTION_STATE=installed
        return 0
    fi
    helper_already_in_place && return 0
    reason="$(helper_obstacle)"
    if [ -n "$reason" ]; then
        helper_unavailable "$reason"
        return 0
    fi
    BLACKBOX_SYSTEM_PROTECTION_STATE=pending
    [ -n "$BLACKBOX_HELPER_PATH" ] || helper_release_values >/dev/null || return 0   # another source: its own checkout names it
    download_helper || helper_unavailable "it could not be downloaded and checked (the reason is above)"
}

# Downloads and checks the helper into a new private folder (BLACKBOX_HELPER_FOLDER).
download_helper() {
    BLACKBOX_HELPER_FOLDER="$(mktemp -d "${TMPDIR:-/tmp}/blackbox-helper.XXXXXX")" || return 1
    chmod 700 "$BLACKBOX_HELPER_FOLDER"
    if ! BLACKBOX_HELPER_CHECKED_SHA="$(fetch_helper_binary "$BLACKBOX_HELPER_FOLDER")"; then
        forget_helper_download
        return 1
    fi
}

forget_helper_download() {
    [ -z "$BLACKBOX_HELPER_FOLDER" ] || rm -rf "${BLACKBOX_HELPER_FOLDER:?}"
    BLACKBOX_HELPER_FOLDER="" BLACKBOX_HELPER_CHECKED_SHA=""
}

# Installs the checked helper: called right after the pre-flight, and again once the checkout is here
# for a repository or branch of its own (nothing to do when the first call did it). A checkout of THIS
# release that names another helper than the one just installed (it was published in between) is not a
# reason to stop: the installed one is checked and runs, and the next update brings the other.
install_required_helper() {
    local mode=""
    [ "$BLACKBOX_SYSTEM_PROTECTION_STATE" = pending ] || return 0
    if [ -z "$BLACKBOX_HELPER_FOLDER" ]; then
        [ -n "${REPO_DIR:-}" ] || return 0
        heading "System protection"
        helper_already_in_place && return 0   # the checkout is the first to name this release's helper
        download_helper || { helper_unavailable "it could not be downloaded and checked (the reason is above)"; return 0; }
    else
        heading "System protection"
    fi
    [ ! -f "$BLACKBOX_HELPER_DAEMON" ] || mode=upgrade
    if install_system_protection "$mode"; then
        BLACKBOX_SYSTEM_PROTECTION_STATE=installed
    else
        if [ "$(id -u)" = 0 ]; then
            helper_unavailable "it was not installed (the reason is above)"
        else
            helper_unavailable "it was not installed (no password, or the reason above)"
        fi
    fi
}

# Puts the verified helper binary at "$1" (a private temporary folder); prints its SHA-256.
fetch_helper_binary() {
    local folder="$1" values asset version expected url
    if [ -n "$BLACKBOX_HELPER_PATH" ]; then
        [ -f "$BLACKBOX_HELPER_PATH" ] && [ ! -L "$BLACKBOX_HELPER_PATH" ] || {
            err "BLACKBOX_HELPER_PATH is not a regular file: $BLACKBOX_HELPER_PATH" >&2; return 1; }
        printf '%s' "$BLACKBOX_HELPER_SHA256" | grep -Eq '^[0-9a-fA-F]{64}$' || {
            err "BLACKBOX_HELPER_PATH needs BLACKBOX_HELPER_SHA256 (its 64-character SHA-256)" >&2; return 1; }
        cp "$BLACKBOX_HELPER_PATH" "$folder/blackbox-netd"
        expected="$(printf '%s' "$BLACKBOX_HELPER_SHA256" | tr '[:upper:]' '[:lower:]')"
    else
        values="$(helper_release_values)" || { err "This checkout has no helper release manifest." >&2; return 1; }
        asset="$(helper_asset_name)" || { err "No system protection helper for $(uname -m)." >&2; return 1; }
        version="$(helper_manifest_version /dev/stdin <<<"$values")"
        expected="$(helper_manifest_sha256 /dev/stdin "$asset" <<<"$values")"
        [ -n "$version" ] && [ -n "$expected" ] || { err "This Blackbox release carries no system protection helper for $(uname -s) $(uname -m)." >&2; return 1; }
        url="${BLACKBOX_HELPER_RELEASE_URL:-${REPO_URL%.git}/releases/download/blackbox-helper-v$version}/$asset"
        step "Downloading the system protection helper ($asset, v$version)" >&2
        if ! curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 -o "$folder/blackbox-netd" "$url"; then
            err "Could not download $url" >&2
            return 1
        fi
    fi
    if [ "$(sha256_of "$folder/blackbox-netd")" != "$expected" ]; then
        err "The helper's checksum does not match the manifest: nothing was installed." >&2
        return 1
    fi
    chmod 755 "$folder/blackbox-netd"
    printf '%s\n' "$expected"
}

# The system's own sudo by its fixed place, never one found on PATH. WHY (security review 2026-12-03):
# the installer puts the person's ~/.local/bin and the venv first on PATH, and an AI agent running as
# them can leave a "sudo" there that would receive the password prompt.
system_sudo() {
    local place
    for place in /usr/bin/sudo /bin/sudo /run/wrappers/bin/sudo /usr/sbin/sudo; do
        if [ -x "$place" ]; then printf '%s' "$place"; return 0; fi
    done
    PATH=/usr/bin:/bin:/usr/sbin:/sbin command -v sudo || printf 'sudo'
}

# sudo with the terminal for its password prompt (under `curl | bash` stdin is the pipe); with no
# terminal, only an already-cached sudo works (-n never hangs waiting for a password).
sudo_with_tty() {
    if [ "$(id -u)" = 0 ]; then   # already the administrator (BLACKBOX_ALLOW_ROOT; a container may have no sudo)
        "$@"
        return
    fi
    if { exec 9<>/dev/tty; } 2>/dev/null; then
        exec 9>&-
        # shellcheck disable=SC2024 # the redirect is meant to be the person's own terminal
        "$(system_sudo)" "$@" </dev/tty
    else
        "$(system_sudo)" -n "$@"
    fi
}

# What root runs to start the helper: `sh -c <this> blackbox-netd FILE SHA256 VERB [ARGS…]`. It
# copies FILE into a folder only root can reach, checks the SHA-256 of THAT copy, and runs the copy.
# WHY (security review 2026-12-03): the download folder is the person's own, its checksum was
# checked as the person, and sudo then waits for a password — time for an agent running as them to
# put another program at that path, which root would have run. Now the program root runs is the
# one whose checksum root itself just checked. It unsets PKEXEC_UID first: through the dashboard's
# password window on Linux, pkexec sets it in this root shell, and the helper's polkit gate refuses
# a run that carries it (setup.elevate.ROOT_SCRIPT is this script word for word).
helper_as_root_script() {
    cat <<'ROOT'
set -eu
unset PKEXEC_UID
PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH
umask 077
src="$1"; want="$2"; verb="$3"; shift 3
if [ ! -f "$src" ] || [ -L "$src" ]; then echo "The helper is not a regular file: nothing was run as root." >&2; exit 97; fi
dir="$(mktemp -d /var/tmp/blackbox-helper-root.XXXXXX)"
trap 'rm -rf "$dir"' EXIT
cp "$src" "$dir/blackbox-netd"
if command -v sha256sum >/dev/null 2>&1; then got="$(sha256sum "$dir/blackbox-netd")"; else got="$(shasum -a 256 "$dir/blackbox-netd")"; fi
if [ "${got%% *}" != "$want" ]; then echo "The helper changed after it was checked: nothing was run as root." >&2; exit 97; fi
chmod 700 "$dir/blackbox-netd"
if [ "$verb" = install ]; then
    "$dir/blackbox-netd" install --from "$dir/blackbox-netd" --sha256 "$want" "$@"
else
    "$dir/blackbox-netd" "$verb" "$@"
fi
ROOT
}

# With nobody at a terminal (setup started from the dashboard's Set up), the root step asks for the
# administrator password through the system's own window instead of sudo (DEC-355). Its program is
# this install's setup/elevate: it needs the click's single-use ticket, refuses an AI agent among its
# parents and builds every word root runs itself. BLACKBOX_ROOT_RUNNER is honoured only when it
# resolves to that very file, and the file and every folder above it are held by root or this person
# and writable by no one else (a sticky folder root holds, like /tmp, is no one else's to change).
root_runner_ok() {
    [ -n "${BLACKBOX_ROOT_RUNNER:-}" ] && [ -n "${BLACKBOX_PLUGIN_DIR:-}" ] && [ -x "$VENV_DIR/bin/python" ] || return 1
    "$VENV_DIR/bin/python" -I - "$BLACKBOX_ROOT_RUNNER" "$BLACKBOX_PLUGIN_DIR/setup/elevate/__main__.py" <<'PYEOF'
import os, stat, sys
given, own = (os.path.realpath(path) for path in sys.argv[1:3])
if given != own or not os.path.isfile(own):
    sys.exit(1)
path = own
while True:
    facts = os.lstat(path)
    shared_but_sticky = stat.S_ISDIR(facts.st_mode) and facts.st_mode & stat.S_ISVTX and facts.st_uid == 0
    if facts.st_uid not in (0, os.getuid()) or (facts.st_mode & 0o022 and not shared_but_sticky):
        sys.exit(1)
    if os.path.dirname(path) == path:
        sys.exit(0)
    path = os.path.dirname(path)
PYEOF
}

# Whether the root step goes through the system's window: not root, nobody at a terminal, and this
# install's own elevate named (root_runner_ok).
root_dialog_wanted() {
    [ "$(id -u)" != 0 ] && ! blackbox_terminal_here && root_runner_ok
}

# The root step VERB through setup/elevate. The checked download is handed over in elevate's own
# folder (elevate checks it against the manifest again, root checks its own copy once more), and the
# plugin is loaded under a private name, as Hermes' own `plugins` package would shadow ours.
root_step_with_dialog() {
    local verb="$1" drop="$BLACKBOX_HOME/setup/helper-download" code=0
    rm -rf "${drop:?}"
    mkdir -p "$drop" && chmod 700 "$drop" && cp "$BLACKBOX_HELPER_FOLDER/blackbox-netd" "$drop/blackbox-netd" || return 1
    BLACKBOX_HOME="$BLACKBOX_HOME" "$VENV_DIR/bin/python" -I - "$BLACKBOX_PLUGIN_DIR" "$verb" <<'PYEOF' || code=$?
import importlib, importlib.util, os, sys
plugin, verb = sys.argv[1], sys.argv[2]
spec = importlib.util.spec_from_file_location(
    "_installed_blackbox", os.path.join(plugin, "__init__.py"), submodule_search_locations=[plugin])
package = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = package
spec.loader.exec_module(package)
sys.exit(importlib.import_module("_installed_blackbox.setup.elevate.__main__").main([verb]))
PYEOF
    rm -rf "${drop:?}"
    return "$code"
}

# `install_system_protection [upgrade]` installs the file preflight_system_protection checked — with "upgrade", a helper is already installed: a failure
# leaves it in place (the helper's own install puts it back and starts it again), never removes it.
# A key an earlier install wrote under a moved XDG_CONFIG_HOME goes to the one fixed place
# (BB-LINUX-094), unless a key is already there. The root helper keeps its own copy: only the
# person's copy moves.
move_helper_key_to_its_place() {
    local legacy="${XDG_CONFIG_HOME:-}/blackbox/helper"
    case "${XDG_CONFIG_HOME:-}" in /*) ;; *) return 0 ;; esac
    [ "$legacy" != "$BLACKBOX_HELPER_KEY_DIR" ] && [ -f "$legacy/plan.key" ] && [ ! -e "$BLACKBOX_HELPER_KEY_DIR/plan.key" ] || return 0
    mkdir -p "$BLACKBOX_HELPER_KEY_DIR" && chmod 700 "$BLACKBOX_HELPER_KEY_DIR" &&
        mv "$legacy/plan.key" "$BLACKBOX_HELPER_KEY_DIR/plan.key" &&
        step "Moved the system protection key to $BLACKBOX_HELPER_KEY_DIR"
}

install_system_protection() {
    local mode="${1:-}" folder="$BLACKBOX_HELPER_FOLDER" sha="$BLACKBOX_HELPER_CHECKED_SHA" owner
    [ "$(uname -s)" = Linux ] && move_helper_key_to_its_place
    owner="$(id -u)"
    if [ "$(id -u)" = 0 ]; then
        step "Installing Blackbox's system protection helper."
    else
        step "Installing Blackbox's system protection helper. $BLACKBOX_ADMIN_PROMPT."
    fi
    if root_dialog_wanted; then
        step "Your computer's own password window opens for it: Blackbox never sees the password."
        if root_step_with_dialog install; then
            forget_helper_download
            ok "System protection is installed. Turn on DNS Shield and the Threat Firewall in the dashboard's Network Shield."
            return 0
        fi
        # No second window to roll back (one window per click, never retried): the person is told to
        # run setup at a terminal, which installs the helper again or removes what is left of it.
        warn "System protection was not installed through the password window. Open a terminal and run: hermes blackbox setup"
        forget_helper_download
        return 1
    fi
    # Root never runs the file in this (the person's) folder: it copies it to a root-only place,
    # checks that copy's checksum itself and runs the copy (helper_as_root_script); the helper's own
    # `install` then checks it once more before anything on the machine changes.
    if sudo_with_tty /bin/sh -c "$(helper_as_root_script)" blackbox-netd "$folder/blackbox-netd" "$sha" install \
        --key-for "$BLACKBOX_HELPER_KEY_DIR" --owner "$owner" ${BLACKBOX_HELPER_ALLOW_DOWNGRADE:+--allow-downgrade}; then
        forget_sudo
        forget_helper_download
        ok "System protection is installed. Turn on DNS Shield and the Threat Firewall in the dashboard's Network Shield."
        return 0
    fi
    # A first install that failed must not leave a half-installed helper. An upgrade that failed
    # must not take away the protection the person already had (E2E 2026-11-21).
    if [ "$mode" != upgrade ]; then
        sudo_with_tty /bin/sh -c "$(helper_as_root_script)" blackbox-netd "$folder/blackbox-netd" "$sha" uninstall >/dev/null 2>&1 || true
    fi
    forget_sudo
    forget_helper_download
    return 1
}

# Forgets the password sudo just took (`sudo -k`): WHY — sudo keeps it for minutes per terminal, and
# an AI agent started from this terminal right after the install would inherit root without asking
# (Linux round L1: with sudo cached or passwordless, agents wrote /etc).
forget_sudo() { "$(system_sudo)" -k >/dev/null 2>&1 || true; }

# Blackbox's own notifier (macOS): notifications appear under Blackbox's name. The archive is the
# release's blackbox-notify-darwin.zip checked against the SHA-256 in this checkout's helper
# manifest (the same trust anchor as the helper), or a locally built one a test or a developer
# names with BLACKBOX_NOTIFIER_PATH + BLACKBOX_NOTIFIER_SHA256. Without one, notifications still
# work through macOS's own script notifier. Every system runs `blackbox notifications setup`: it
# marks this as an installed Blackbox whose notices reach the screen (a test or a developer's
# dashboard never does). This step never fails an install.
install_native_notifier() {
    local folder archive expected manifest version url
    [ -n "${HERMES_BIN:-}" ] || return 0
    if [ "$OS" != "macos" ]; then
        "$HERMES_BIN" blackbox notifications setup >/dev/null 2>&1 || true
        return 0
    fi
    if [ -n "${BLACKBOX_NOTIFIER_PATH:-}" ]; then
        archive="$BLACKBOX_NOTIFIER_PATH"
        expected="$(printf '%s' "${BLACKBOX_NOTIFIER_SHA256:-}" | tr '[:upper:]' '[:lower:]')"
    elif manifest="$(helper_manifest_file)" && expected="$(helper_manifest_sha256 "$manifest" blackbox-notify-darwin.zip)" \
        && [ -n "$expected" ]; then
        version="$(helper_manifest_version "$manifest")"
        folder="$(mktemp -d "${TMPDIR:-/tmp}/blackbox-notifier.XXXXXX")" || return 0
        archive="$folder/blackbox-notify-darwin.zip"
        url="${BLACKBOX_HELPER_RELEASE_URL:-${REPO_URL%.git}/releases/download/blackbox-helper-v$version}/blackbox-notify-darwin.zip"
        if ! curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 -o "$archive" "$url"; then
            rm -rf "$folder"
            step "Notifications will use macOS's own notifier (Blackbox's notifier could not be downloaded)."
            "$HERMES_BIN" blackbox notifications setup >/dev/null 2>&1 || true
            return 0
        fi
    else
        step "Notifications use macOS's own notifier (this release carries no Blackbox notifier yet)."
        "$HERMES_BIN" blackbox notifications setup >/dev/null 2>&1 || true
        return 0
    fi
    step "Blackbox tells you when an AI agent is stopped, asks for root or needs you. macOS may ask once to allow it."
    if "$HERMES_BIN" blackbox notifications setup --from "$archive" --sha256 "$expected"; then
        report_notification_permission
    else
        warn "Blackbox's own notifier was not installed; notifications use macOS's own notifier (this is non-fatal)."
    fi
    [ -n "${folder:-}" ] && rm -rf "$folder"
    return 0
}

# What macOS says NOW about Blackbox's notifications, never a check mark it has not earned (KI-609:
# "✓ notifications are set up" was printed while the permission read denied and the banner was
# still unanswered). Read from `blackbox notifications status` ("permission: <state>").
report_notification_permission() {
    local permission
    permission="$("$HERMES_BIN" blackbox notifications status 2>/dev/null | awk -F'permission: ' 'NF > 1 { print $2; exit }' | awk '{ print $1 }')"
    case "$permission" in
        authorized) ok "Blackbox's notifications are set up" ;;
        denied) warn "Blackbox's notifications are off — turn them on in System Settings > Notifications > Blackbox." ;;
        not-determined) step "Notifications: waiting for your OK in the macOS banner (top right of your screen) — choose Allow." ;;
        *) step "Notifications: macOS has not said yet whether Blackbox may notify you — check later with 'blackbox notifications status'." ;;
    esac
}

# BB-LINUX-046: on Linux the agent sandbox's launcher comes only with the helper, so an install that
# ends without one (a system it is not shipped for, or an update that could not add it) leaves every agent with Blackbox's hooks only. Say so in those words: "system protection
# was not installed" alone reads as a missing extra, not as agents running without their sandbox.
linux_hooks_only_notice() {
    [ "$OS" = linux ] || return 0
    case "$BLACKBOX_SYSTEM_PROTECTION_STATE" in installed|kept) return 0 ;; esac
    warn "Your agents run with Blackbox's hooks only, without the agent sandbox: its launcher comes with the system protection helper."
}

# --remove-system-protection [--undo-hardening]: the helper puts the Mac's DNS and firewall back
# from its own saved state (even if it had stopped), then removes itself. Posture hardening it
# applied (macOS firewall on, guest off, …) stays unless --undo-hardening is given.
remove_system_protection() {
    local helper="$BLACKBOX_HELPER_PROGRAM"
    # The helper lives in a folder only root may enter (netd/ is 0700): the person can not see it, so
    # "missing" is judged only where the person CAN look; otherwise its uninstall runs through sudo and
    # says so itself if it is gone (BB-070: an installed helper was called damaged and never removed).
    local hidden=false
    [ -d "$BLACKBOX_HELPER_HOME" ] && [ ! -x "$BLACKBOX_HELPER_HOME" ] && hidden=true
    if [ ! -f "$BLACKBOX_HELPER_DAEMON" ] && [ "$hidden" = false ] && [ ! -e "$helper" ]; then
        ok "The system protection helper is not installed."
        return 0
    fi
    if [ "$hidden" = false ] && [ ! -x "$helper" ]; then
        err "The helper's files are damaged ($helper missing); remove $BLACKBOX_HELPER_DAEMON by hand."
        return 1
    fi
    local args=(uninstall)
    [ "$BLACKBOX_UNDO_HARDENING" = true ] && args+=(--undo-hardening)
    step "Removing the system protection helper ($BLACKBOX_ADMIN_PROMPT)"
    if sudo_with_tty "$helper" "${args[@]}"; then
        forget_sudo
        rm -f "$BLACKBOX_HELPER_KEY_DIR/plan.key"
        ok "System protection removed; DNS and the firewall are as they were before it."
        return 0
    fi
    err "The helper could not put everything back; run this again, or see $BLACKBOX_HELPER_HOME/netd.log."
    return 1
}

# Tells the person about the folder choose_install_root left alone; $1 says where Blackbox goes instead.
say_what_is_left_alone() {
    [ -n "$BLACKBOX_LEFT_ALONE" ] || return 0
    step "There is already a folder at $BLACKBOX_LEFT_ALONE, and this installer did not put it there: it is left as it is."
    step "$1"
    BLACKBOX_LEFT_ALONE=""
}

# The Blackbox checkout a move onto another Hermes was leaving when it stopped ("" = none): the one that move
# noted, or the one this run would install into when it is ours.
checkout_of_a_stopped_move() {
    local dir
    for dir in "$(head -n 1 "$(blackbox_moving_from_file)" 2>/dev/null || true)" "$BLACKBOX_INSTALL_ROOT"; do
        [ -n "$dir" ] && is_blackbox_checkout "$dir" && installer_made_checkout "$dir" || continue
        printf '%s\n' "$dir"
        return 0
    done
}

main() {
    banner
    heading "Checking your system"
    detect_os
    check_install_user
    take_install_lock
    if [ "$BLACKBOX_SETUP_ONLY" != true ] && ! install_uses_local_checkout; then
        local existing_hermes=""
        local ours_dir=""
        if existing_hermes="$(existing_foreign_hermes)"; then
            say_what_is_left_alone "Blackbox goes into your Hermes at $existing_hermes instead."
            preflight_memory node-set-up-anyway   # before the plugin is installed or the node moved (BBD-015)
            preflight_system_protection           # the same; the setup it hands over to installs it
            forget_helper_download
            # A move that stopped half-way (the hermes command already runs the other Hermes, our
            # checkout is still here) finishes as a move, so our checkout is retired after setup.
            ours_dir="$(checkout_of_a_stopped_move)"
            if [ -n "$ours_dir" ]; then
                move_onto_existing_hermes "$existing_hermes" "$ours_dir"
            fi
            install_into_existing_hermes "$existing_hermes"
        elif existing_hermes="$(other_hermes_in_home)" && ours_dir="$BLACKBOX_INSTALLED_CHECKOUT" && [ -n "$ours_dir" ]; then   # with proof
            preflight_memory node-set-up-anyway
            preflight_system_protection
            forget_helper_download
            move_onto_existing_hermes "$existing_hermes" "$ours_dir"
        fi
        say_what_is_left_alone "Blackbox goes to $BLACKBOX_INSTALL_ROOT instead."
    fi
    INSTALL_ONLY_LOOKED=true   # a refusal in these steps leaves the running dashboard alone (BB-LINUX-056)
    install_record_begin
    preflight_install
    install_required_helper   # first: the person is still here for the password, and a "no" has nothing to undo
    INSTALL_ONLY_LOOKED=false
    if [ "$BLACKBOX_SETUP_ONLY" = true ]; then
        ensure_node
        use_running_hermes
    else
        check_git
        check_python
        ensure_node

        resolve_repo
        install_required_helper   # a repository or branch of its own names its own helper
        drop_stale_hermes_install_record
        set_old_launchers_aside
        install_python_env
        narrow_checkout_after_setup
        link_hermes
        refresh_blackbox_plugin_copy
        run_hermes_setup
    fi
    hermes_settings_are_readable || exit 1   # before the node or a setting is touched
    put_back_lost_settings   # before the next line: an upgrade whose settings were lost is no new install
    note_earlier_settings
    install_dkg
    hermes_settings_are_readable || exit 1   # again: the node's step takes minutes
    enable_and_configure
    configure_blackbox_mode
    attach_all_agents
    confirm_plugin_enabled
    setup_llm
    sync_ruleset
    # The node's service first, then the dashboard (KI-529). The dashboard's first sync restarts
    # the node; launched before the LaunchAgent / unit existed, it could only restart it directly,
    # behind the service, and the handover below then met a second copy it could not stop. With
    # the service registered and holding the node, every restart goes through it.
    register_boot_service
    confirm_dkg_store_port
    register_read_front_service
    start_dashboard
    register_dashboard_service
    register_curator_service
    register_curate_watch
    register_lab_tunnel
    register_key_console
    # Inside the all-or-nothing install (KI-629): the notifier is optional and never fails the install
    # by itself, but a later failure takes it and the helper this run added away again, and the
    # manifest names both for `blackbox uninstall`.
    linux_hooks_only_notice
    note_system_protection_skipped
    install_native_notifier
    narrow_runner_folders
    verify_install
    install_record_commit
    move_blazegraph done || true
    next_steps
    offer_model_connect
}

if [ "$BLACKBOX_REMOVE_SYSTEM_PROTECTION" = true ]; then
    remove_system_protection
    exit $?
fi
main "$@"
