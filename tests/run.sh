#!/bin/sh
# Offline checks: every EXPECT marker is reported, nothing else is, and the CLI errors are right.
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")" || exit 2
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
export SCANNITO_HOME="$tmp/none"
fail=0
bad() { echo "FAIL: $*"; fail=1; }

for f in vuln/*; do
    awk '{ s = $0; while (match(s, /EXPECT CWE-[0-9]+/)) { print NR " " substr(s, RSTART + 7, RLENGTH - 7); s = substr(s, RSTART + RLENGTH) } }' "$f" | sort >"$tmp/want"
    "$bin" scan "$f" | awk '/\[CWE-[0-9]+, /{ match($0, /CWE-[0-9]+/); c = substr($0, RSTART, RLENGTH); getline; n = split($0, a, ":"); print a[n-1] " " c }' | sort >"$tmp/got"
    diff "$tmp/want" "$tmp/got" >"$tmp/diff" || { bad "$f (< missed, > unexpected)"; cat "$tmp/diff"; }
done
for f in safe/*; do
    "$bin" scan "$f" >"$tmp/out" || { bad "false positive in $f"; cat "$tmp/out"; }
done

echo 'package main' >"$tmp/x.go"
"$bin" scan "$tmp/x.go" 2>"$tmp/err"; [ $? -eq 2 ] || bad "unsupported language must exit 2"
grep -q 'unsupported language: Go' "$tmp/err" || bad "unsupported language message"
"$bin" scan "$tmp/missing" 2>/dev/null; [ $? -eq 2 ] || bad "missing path must exit 2"
"$bin" 2>/dev/null; [ $? -eq 2 ] || bad "no arguments must exit 2"
[ $fail -eq 0 ] && echo "all tests passed"
exit $fail
