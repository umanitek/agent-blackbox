#!/usr/bin/env bash
# Builds the macOS release binaries of the system protection helper.
#
#   plugins/blackbox/helper/release-build-macos.sh [--arch arm64|x86_64|both] [--out DIR] [--once] [--allow-dirty] [--sign]
#
# What it makes: blackbox-netd-darwin-arm64 and blackbox-netd-darwin-x86_64, named as the installer asks for
# them (`helper_asset_name` in scripts/blackbox-install.sh). It prints their `<sha256>  <asset>` lines for
# release-manifest.txt and writes them to DIR/SHA256SUMS-darwin. It uploads nothing, installs nothing and
# never edits the manifest.
#
# Each processor's program is built TWICE, from `--locked` dependencies in fresh target folders, and refused
# unless both builds are byte-identical. Source paths are renamed (--remap-path-prefix), and
# release-check-private.sh refuses a file that still names the account or the machine. What a failed run
# leaves: nothing. --once and --allow-dirty keep their files but print no manifest line and write no sums.
#
# SIGNING. Without --sign both files get an ad-hoc signature (no identity: valid, trusted by nobody), so both
# processors' files behave alike. With --sign they are signed for distribution and notarised, which needs:
#   1. a "Developer ID Application" certificate with its key in this Mac's login keychain
#      (an "Apple Development" one is for testing only and is refused);
#   2. once, at the terminal of the person who owns the Apple account, notary credentials kept in the keychain:
#        xcrun notarytool store-credentials <profile>
#   3. BLACKBOX_SIGN_IDENTITY="Developer ID Application: <name> (<team id>)" and
#      BLACKBOX_NOTARY_PROFILE=<profile> in the environment of this script: both are names, never secrets;
#   4. a yes to the certificate's name: everyone who downloads the helper can read it, and an individual's
#      certificate holds that person's name. The script shows it and asks; with no terminal,
#      BLACKBOX_PUBLISH_NAME must hold that same name.
# Nothing secret is read, printed or written here. Apple keeps the notarisation ticket online: a bare program
# can not carry it (stapler takes apps, disk images and packages only).
#
# Needs: a Mac with Xcode's command line tools and Rust RUST_VERSION with both Apple targets.
# BLACKBOX_BUILD_JOBS limits the compiler processes (default 2).

set -euo pipefail

# Change the toolchain only together with a release: another one gives other hashes.
RUST_VERSION="1.100.0"
IDENTIFIER="ai.umanitek.blackbox.netd"
HELPER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

usage() { sed -n '4p' "${BASH_SOURCE[0]}" | sed 's/^# *//' >&2; exit 2; }
fail() { printf 'release-build-macos: %s\n' "$1" >&2; exit 1; }

arches="arm64 x86_64"
out_dir="$HELPER_DIR/target/release-darwin"
builds_per_arch=2
allow_dirty=0
sign=0
while [ $# -gt 0 ]; do
    case "$1" in
        --arch)
            [ $# -ge 2 ] || usage
            case "$2" in x86_64|arm64) arches="$2" ;; both) arches="arm64 x86_64" ;; *) usage ;; esac
            shift 2 ;;
        --out) [ $# -ge 2 ] && [ -n "$2" ] || usage; out_dir="$2"; shift 2 ;;
        --once) builds_per_arch=1; shift ;;   # a quick look; prints no manifest line (not proven reproducible)
        --allow-dirty) allow_dirty=1; shift ;;   # a test build; prints no manifest line (matches no commit)
        --sign) sign=1; shift ;;
        *) usage ;;
    esac
done

# Whatever this run ends in, an earlier run's results must not read as its own: clear them first.
for name in blackbox-netd-darwin-arm64 blackbox-netd-darwin-x86_64 SHA256SUMS-darwin; do
    rm -f "${out_dir:?}/${name:?}"
done

[ "$(uname -s)" = Darwin ] || fail "the macOS helper is built on a Mac"
[ "$(rustc --version 2>/dev/null | awk '{ print $2 }')" = "$RUST_VERSION" ] || fail "this needs Rust $RUST_VERSION (rustup toolchain install $RUST_VERSION)"
if [ "$sign" = 1 ]; then   # refused now, not after twenty minutes of building
    case "${BLACKBOX_SIGN_IDENTITY:-}" in
        "Developer ID Application: "*) ;;
        *) fail "--sign needs BLACKBOX_SIGN_IDENTITY, a \"Developer ID Application: …\" certificate's name" ;;
    esac
    [ -n "${BLACKBOX_NOTARY_PROFILE:-}" ] || fail "--sign needs BLACKBOX_NOTARY_PROFILE (xcrun notarytool store-credentials <profile>)"
    security find-identity -v -p codesigning | grep -qF "\"$BLACKBOX_SIGN_IDENTITY\"" || fail "that certificate is not in this Mac's keychain"
    printf 'The released files will carry this name, and everyone who downloads them can read it:\n\n    %s\n\n' "$BLACKBOX_SIGN_IDENTITY" >&2
    if [ "${BLACKBOX_PUBLISH_NAME:-}" != "$BLACKBOX_SIGN_IDENTITY" ]; then
        agreed=""
        if [ -t 0 ]; then
            printf 'Publish it? Type yes: ' >&2
            IFS= read -r agreed || true
        fi
        [ "$agreed" = yes ] || fail "nobody said yes to publishing that name (type yes, or set BLACKBOX_PUBLISH_NAME to it)"
    fi
fi

# A release binary must match a commit: refuse uncommitted changes to the crate, ignored files included
# (a build script reads them like any other), unless told otherwise.
commit="unknown"
if git -C "$HELPER_DIR" rev-parse --git-dir >/dev/null 2>&1; then
    commit="$(git -C "$HELPER_DIR" rev-parse --short=10 HEAD)"
    changed="$(git -C "$HELPER_DIR" status --porcelain -- .
               git -C "$HELPER_DIR" ls-files --others --ignored --exclude-standard -- . ':(exclude)target')"
    [ "$allow_dirty" = 1 ] || [ -z "$changed" ] ||
        fail "the helper crate has uncommitted changes (commit them, or --allow-dirty for a test build):
$changed"
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/blackbox-helper-release.XXXXXX")"
work="$(cd "${work:?}" && pwd -P)"
trap 'rm -rf "${work:?}"' EXIT
sha256_of() { shasum -a 256 "$1" | awk '{ print $1 }'; }

build_once() {   # build_once ARCH TARGET_DIR -> the program's path
    local arch="$1" target_dir="$2" triple
    case "$arch" in arm64) triple=aarch64-apple-darwin ;; x86_64) triple=x86_64-apple-darwin ;; esac
    # The flags in their own separator (0x1f), so a folder with a space in its path is renamed too.
    ( cd "$HELPER_DIR" &&
        CARGO_TARGET_DIR="$target_dir" \
        CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HELPER_DIR=helper"$'\x1f'"--remap-path-prefix=$target_dir=target"$'\x1f'"--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"$'\x1f'"--remap-path-prefix=${RUSTUP_HOME:-$HOME/.rustup}=rustup" \
        cargo build --release --locked -j "${BLACKBOX_BUILD_JOBS:-2}" --target "$triple" ) >&2 || fail "the $arch build failed"
    printf '%s\n' "$target_dir/$triple/release/blackbox-netd"
}

mkdir -p "$work/done"
for arch in $arches; do
    asset="blackbox-netd-darwin-$arch"
    first=""
    for run in $(seq 1 "$builds_per_arch"); do
        printf 'Building %s (build %s of %s)\n' "$asset" "$run" "$builds_per_arch" >&2
        program="$(build_once "$arch" "$work/$arch-$run")"
        [ "$(lipo -archs "$program" 2>/dev/null)" = "$arch" ] || fail "the $arch build is not a program for $arch"
        sha="$(sha256_of "$program")"
        [ -z "$first" ] || [ "$sha" = "$first" ] ||
            fail "the $arch build is not reproducible: $first then $sha from the same source (nothing was written)"
        first="$sha"
    done
    cp "$program" "$work/done/$asset"
    if [ "$sign" = 1 ]; then
        codesign --force --identifier "$IDENTIFIER" --options runtime --timestamp --sign "$BLACKBOX_SIGN_IDENTITY" "$work/done/$asset"
    else
        codesign --force --identifier "$IDENTIFIER" --options runtime --sign - "$work/done/$asset"
    fi
    codesign --verify --strict "$work/done/$asset" || fail "the $arch file's signature is not valid"
    # The file as it is released, its signature included.
    "$HELPER_DIR/release-check-private.sh" --published-name "$([ "$sign" = 0 ] || printf '%s' "$BLACKBOX_SIGN_IDENTITY")" "$work/done/$asset" ||
        fail "the $arch file names this machine or its person (above); nothing was written"
done

if [ "$sign" = 1 ]; then
    ( cd "$work/done" && zip -q "$work/notarise.zip" blackbox-netd-darwin-* )
    xcrun notarytool submit "$work/notarise.zip" --keychain-profile "$BLACKBOX_NOTARY_PROFILE" --wait --timeout 30m >"$work/notary.txt" 2>&1 || true
    grep -q 'status: Accepted' "$work/notary.txt" || { cat "$work/notary.txt" >&2; fail "Apple did not accept the files; nothing was written"; }
fi

mkdir -p "$out_dir"
lines=""
for arch in $arches; do
    asset="blackbox-netd-darwin-$arch"
    install -m 755 "$work/done/$asset" "$out_dir/$asset"
    lines="$lines$(sha256_of "$out_dir/$asset")  $asset"$'\n'
done
if [ "$builds_per_arch" -lt 2 ] || [ "$allow_dirty" = 1 ]; then
    printf 'Built with --once or --allow-dirty: no manifest line is printed. Files in %s\n' "$out_dir" >&2
    exit 0
fi
printf '%s' "$lines" > "$out_dir/SHA256SUMS-darwin"
printf 'Helper commit %s, Rust %s, %s. Reproduced twice per processor. Files and SHA256SUMS-darwin are in %s\n' \
    "$commit" "$RUST_VERSION" "$([ "$sign" = 1 ] && echo 'signed and notarised' || echo 'ad-hoc signature')" "$out_dir" >&2
printf '%s' "$lines"
