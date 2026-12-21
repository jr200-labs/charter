#!/usr/bin/env bash
# Run Charter from a temporary directory. Compatible with Bash 3.2 on macOS.
set -euo pipefail

die() { printf 'Charter setup: %s\n' "$*" >&2; exit 1; }

main() {
    local repo=${1:-} action=${2:-init} platform asset base tool digest actual file
    [[ $# -le 2 && $repo =~ ^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$ ]] ||
        die 'Usage: bash setup.sh OWNER/REPO [init|plan|status]'
    case "$action" in
        init|plan|status) ;;
        *) die 'Choose init, plan or status.' ;;
    esac

    platform="$(uname -s)/$(uname -m)"
    case "$platform" in
        Darwin/arm64) asset=charter-aarch64-apple-darwin ;;
        Linux/x86_64) asset=charter-x86_64-unknown-linux-gnu ;;
        *) die "No published binary for $platform. Use Apple silicon macOS or x86-64 Linux with glibc." ;;
    esac
    for tool in curl gh kubectl; do
        command -v "$tool" >/dev/null || die "Install $tool first."
    done
    if command -v sha256sum >/dev/null; then
        checksum() { sha256sum "$1"; }
    elif command -v shasum >/dev/null; then
        checksum() { shasum -a 256 "$1"; }
    else
        die 'Install sha256sum or shasum first.'
    fi
    gh auth status --hostname github.com >/dev/null 2>&1 || die 'Sign in with gh auth login first.'
    if [[ $action == init ]]; then
        if [[ -z ${SOPS_AGE_KEY_FILE:-} ]]; then
            printf 'Path to your existing age key file (enter a path only): ' >&2
            IFS= read -r SOPS_AGE_KEY_FILE </dev/tty || die 'Set SOPS_AGE_KEY_FILE and retry.'
            case "$SOPS_AGE_KEY_FILE" in
                '~/'*) SOPS_AGE_KEY_FILE="$HOME/${SOPS_AGE_KEY_FILE:2}" ;;
            esac
        fi
        [[ -f $SOPS_AGE_KEY_FILE && -r $SOPS_AGE_KEY_FILE ]] || die 'Cannot read the age key file.'
        export SOPS_AGE_KEY_FILE
    fi

    umask 077
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/charter.XXXXXXXX")
    trap 'rm -rf -- "$tmp"' EXIT
    base=https://github.com/jr200-labs/charter/releases/latest/download
    printf 'Downloading %s…\n' "$asset" >&2
    for tool in "$asset" "$asset.sha256"; do
        curl -qfsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 \
            "$base/$tool" -o "$tmp/$tool"
    done
    read -r digest file < "$tmp/$asset.sha256"
    [[ $digest =~ ^[0-9a-f]{64}$ && $file == "$asset" ]] || die 'Invalid release checksum file.'
    actual=$(checksum "$tmp/$asset")
    [[ ${actual%% *} == "$digest" ]] || die 'Checksum mismatch. Stopping before setup.'
    chmod 700 "$tmp/$asset"
    "$tmp/$asset" bootstrap "$action" --repo "$repo" </dev/null
}

main "$@"
