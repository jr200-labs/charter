#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export PATH="$work:$PATH" TMPDIR="$work"
printf '#!/bin/bash\necho cli_tag: charter-v0.4.0\nexit 0\n' >"$work/gh"
cp "$work/gh" "$work/kubectl"
cat >"$work/uname" <<'SH'
#!/bin/bash
case "$1" in
    -s) echo Darwin ;;
    -m) echo arm64 ;;
esac
SH
cat >"$work/curl" <<'SH'
#!/bin/bash
set -eu
[[ $* == *"/download/charter-v0.4.0/"* ]]
while [[ $1 != -o ]]; do shift; done
case "$2" in
    */charter-aarch64-apple-darwin)
        printf '#!/bin/bash\nprintf "%%s\\n" "$*" >"$TMPDIR/args"\nexit 3\n' >"$2" ;;
    */charter-aarch64-apple-darwin.sha256)
        cd "$(dirname "$2")"
        shasum -a 256 charter-aarch64-apple-darwin >"$2"
        if [[ ${CORRUPT:-} == 1 ]]; then echo changed >>charter-aarch64-apple-darwin; fi ;;
    *) exit 1 ;;
esac
SH
chmod +x "$work"/{gh,kubectl,uname,curl}
code=0
bash -s -- example/operations <setup.sh || code=$?
[[ $code == 3 && $(cat "$work/args") == 'bootstrap init --repo example/operations' ]]
rm "$work/args"
code=0
bash -s -- example/operations reset <setup.sh || code=$?
[[ $code == 3 && $(cat "$work/args") == 'bootstrap reset --repo example/operations' ]]
rm "$work/args"
if bash -s -- example/operations reset --yes <setup.sh 2>/dev/null; then exit 1; fi
[[ ! -e $work/args ]]
if CORRUPT=1 bash -s -- example/operations <setup.sh 2>"$work/error"; then exit 1; fi
grep -q 'Checksum mismatch' "$work/error"
[[ ! -e $work/args ]]
! compgen -G "$work/charter.*" >/dev/null || exit 1
