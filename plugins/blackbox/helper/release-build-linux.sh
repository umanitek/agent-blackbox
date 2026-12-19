#!/usr/bin/env bash
# Builds the Linux release binaries of the system protection helper, reproducibly (BB-LINUX-046).
#
#   plugins/blackbox/helper/release-build-linux.sh [--arch x86_64|arm64|both] [--out DIR] [--once] [--allow-dirty]
#
# What it makes: one static (musl) `blackbox-netd` per architecture, named as the installer asks for
# them (`helper_asset_name` in scripts/blackbox-install.sh): blackbox-netd-linux-x86_64 and
# blackbox-netd-linux-arm64. The sandbox launcher and the investigators' collector are the SAME
# program installed under other names (src/platform/linux/install.rs), so there is nothing else to ship.
# It prints the two `<sha256>  <asset>` lines for release-manifest.txt and writes them to
# DIR/SHA256SUMS-linux (its work folder is inside DIR too, removed at the end). It never uploads anything and never edits the manifest: the release does
# both, assets first (see the manifest's own header).
#
# What a run leaves: an earlier run's binaries and SHA256SUMS-linux are removed first, and the new
# binaries reach DIR only once EVERY architecture asked for passed, so a failed run leaves none.
# --once and --allow-dirty keep their binaries but print no manifest line and write no sums.
#
# How it is reproducible: every build runs in ONE builder image pinned by digest (the Rust toolchain,
# gcc for ring's C code and musl all come from it), from a copy of the crate at a fixed path, with
# `--locked` dependencies. Each architecture is built TWICE, each time in a fresh container from a
# fresh copy, and the script refuses to print a line unless both builds are byte-identical. Anyone
# can re-run it on the release commit and must get the hashes in the manifest.
#
# Each program is also checked on the host for a home-folder path or this machine's or account's name
# (release-check-private.sh): such a build is refused before anything is written.
#
# Needs: a running Docker (or a compatible CLI: BLACKBOX_DOCKER=podman) able to run linux/amd64 and
# linux/arm64 images (natively, or through emulation), and network access to crates.io. Runs on a
# Linux build machine or CI; on a Mac only with a Linux VM behind Docker.

set -euo pipefail

# rust:1.100.0-alpine3.22, the multi-architecture index (linux/amd64 + linux/arm64/v8), 2026-12-12.
# Change the toolchain only together with a release: a new image gives new hashes.
BUILDER_IMAGE="docker.io/library/rust:1.100.0-alpine3.22@sha256:f8ddfd4b265d9a9e7fd7c36821af4a55771aee2ac3894294687a66c709319be9"
HELPER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DOCKER="${BLACKBOX_DOCKER:-docker}"

usage() { sed -n '4p' "${BASH_SOURCE[0]}" | sed 's/^# *//' >&2; exit 2; }
fail() { printf 'release-build-linux: %s\n' "$1" >&2; exit 1; }

arches="x86_64 arm64"
out_dir="$HELPER_DIR/target/release-linux"
builds_per_arch=2
allow_dirty=0
while [ $# -gt 0 ]; do
    case "$1" in
        --arch)
            [ $# -ge 2 ] || usage
            case "$2" in x86_64|arm64) arches="$2" ;; both) arches="x86_64 arm64" ;; *) usage ;; esac
            shift 2 ;;
        --out) [ $# -ge 2 ] || usage; out_dir="$2"; shift 2 ;;
        --once) builds_per_arch=1; shift ;;   # a quick look; prints no manifest line (not proven reproducible)
        --allow-dirty) allow_dirty=1; shift ;;   # a test build; prints no manifest line (matches no commit)
        -h|--help) usage ;;
        *) usage ;;
    esac
done

# Whatever this run ends in, an earlier run's results must not read as its own: clear them first.
ASSETS="blackbox-netd-linux-x86_64 blackbox-netd-linux-arm64 SHA256SUMS-linux"
for name in $ASSETS; do rm -f "$out_dir/$name"; done

command -v "$DOCKER" >/dev/null 2>&1 || fail "no '$DOCKER' on PATH: the build runs in the pinned builder image"
"$DOCKER" info >/dev/null 2>&1 || fail "'$DOCKER' is installed but its engine is not running"

# A release binary must match a commit: refuse uncommitted changes to the crate unless told otherwise.
# WHY ignored files count too: the builder gets the whole crate folder but target/ (see INNER), so a
# gitignored file is built from like any other while `git status` calls the crate clean.
commit="unknown"
if git -C "$HELPER_DIR" rev-parse --git-dir >/dev/null 2>&1; then
    commit="$(git -C "$HELPER_DIR" rev-parse --short=10 HEAD)"
    changed="$(git -C "$HELPER_DIR" status --porcelain -- .
               git -C "$HELPER_DIR" ls-files --others --ignored --exclude-standard -- . ':(exclude)target')"
    if [ "$allow_dirty" = 0 ] && [ -n "$changed" ]; then
        fail "the helper crate has uncommitted changes (commit them, or --allow-dirty for a test build):
$changed"
    fi
fi

# Run inside the builder as root, in a fresh container. WHY a copy at a fixed path, without the
# host's target/: the binary embeds source paths (panic locations), so every build must see the same
# ones whatever the host's checkout is called; and a host target/ could hold gigabytes or stale objects.
# WHY readelf: a binary with an ELF interpreter is dynamically linked and would not run on a machine
# without the build's libc — the release must be static.
# shellcheck disable=SC2016 # expanded inside the container, not here
INNER='set -eu
mkdir -p /build/helper
cd /src && tar -cf - --exclude=./target . | tar -xf - -C /build/helper
cd /build/helper
cargo build --release --locked --target "$TRIPLE"
program="target/$TRIPLE/release/blackbox-netd"
if readelf -lW "$program" | grep -q INTERP; then echo "the build is not static (it names an ELF interpreter)" >&2; exit 3; fi
cp "$program" /out/blackbox-netd'

sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{ print $1 }'; }

# The ELF machine field (bytes 18-19, little-endian): 3e 00 = x86-64, b7 00 = AArch64.
elf_machine_ok() {
    local file="$1" want="$2" magic machine
    magic="$(od -An -tx1 -N5 "$file" | tr -d ' \n')"
    machine="$(od -An -tx1 -j18 -N2 "$file" | tr -d ' \n')"
    [ "$magic" = "7f454c4602" ] && [ "$machine" = "$want" ]
}

build_once() {   # build_once ARCH DEST_DIR
    local arch="$1" dest="$2" platform triple
    case "$arch" in
        x86_64) platform=linux/amd64; triple=x86_64-unknown-linux-musl ;;
        arm64) platform=linux/arm64; triple=aarch64-unknown-linux-musl ;;
    esac
    mkdir -p "$dest"
    "$DOCKER" run --rm --pull=missing --platform "$platform" \
        -v "$HELPER_DIR:/src:ro" -v "$dest:/out" \
        -e "TRIPLE=$triple" -e CARGO_HOME=/cargo -e CARGO_TERM_COLOR=never \
        -e "RUSTFLAGS=--remap-path-prefix=/build/helper=helper --remap-path-prefix=/cargo=cargo" \
        "$BUILDER_IMAGE" /bin/sh -c "$INNER" >&2 \
        || fail "the $arch build failed in the builder image"
    [ -f "$dest/blackbox-netd" ] || fail "the $arch build left no program"
}

# WHY beside the output, not in TMPDIR: the builder mounts this folder, and on a Mac Docker runs in a VM that
# shares only some folders (Colima: the home folder, not /var/folders). A folder it does not share is an empty
# one inside the VM, so every build "left no program" (LES-288). The output folder is one the person chose.
mkdir -p "$out_dir"
out_dir="$(cd "$out_dir" && pwd)"   # Docker mounts only absolute paths
work="$(mktemp -d "$out_dir/.work.XXXXXX")"
# WHY said loudly: the builder runs as root. What it writes lands in folders this script made, so the person
# can remove it; a folder the container made itself could not be, and must not sit unseen in the output folder.
remove_work() {
    rm -rf "$work" 2>/dev/null || [ ! -e "$work" ] \
        || printf 'release-build-linux: WARNING: could not remove its work folder %s (the builder ran as root): remove it with sudo rm -rf\n' "$work" >&2
}
trap remove_work EXIT
lines=""
for arch in $arches; do
    asset="blackbox-netd-linux-$arch"
    case "$arch" in x86_64) machine=3e00 ;; arm64) machine=b700 ;; esac
    first=""
    for run in $(seq 1 "$builds_per_arch"); do
        printf 'Building %s (build %s of %s) in %s\n' "$asset" "$run" "$builds_per_arch" "$BUILDER_IMAGE" >&2
        build_once "$arch" "$work/$arch-$run"
        elf_machine_ok "$work/$arch-$run/blackbox-netd" "$machine" || fail "the $arch build is not a 64-bit ELF for $arch"
        # On the host, not in the builder: the names to look for are the build machine's own.
        "$HELPER_DIR/release-check-private.sh" "$work/$arch-$run/blackbox-netd" || fail "the $arch build names the machine or person that built it"
        sha="$(sha256_of "$work/$arch-$run/blackbox-netd")"
        if [ -z "$first" ]; then
            first="$sha"
        elif [ "$sha" != "$first" ]; then
            fail "the $arch build is not reproducible: $first then $sha from the same source and image (nothing was written)"
        fi
    done
    lines="$lines$first  $asset"$'\n'
done

# Every architecture passed: only now does anything reach the output folder (a failed run leaves none).
for arch in $arches; do
    install -m 755 "$work/$arch-1/blackbox-netd" "$out_dir/blackbox-netd-linux-$arch"
done

if [ "$builds_per_arch" -lt 2 ]; then
    printf 'Built with --once: not proven reproducible, so no manifest line is printed. Binaries in %s\n' "$out_dir" >&2
    exit 0
fi
if [ "$allow_dirty" = 1 ]; then
    printf 'Built with --allow-dirty: the source may not match commit %s, so no manifest line is printed. Binaries in %s\n' "$commit" "$out_dir" >&2
    exit 0
fi
printf '%s' "$lines" > "$out_dir/SHA256SUMS-linux"
printf 'Helper commit %s, builder %s. Reproduced twice per architecture.\n' "$commit" "$BUILDER_IMAGE" >&2
printf 'Binaries and SHA256SUMS-linux are in %s. The release adds these lines to release-manifest.txt:\n' "$out_dir" >&2
printf '%s' "$lines"
