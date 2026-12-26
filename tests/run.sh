#!/bin/sh
# Offline checks: every EXPECT marker is reported, nothing else is, and the CLI errors are right.
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")" || exit 2
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
export SCANNITO_HOME="$tmp/none"
fail=0
bad() { echo "FAIL: $*"; fail=1; }

unset COLUMNS
# "file line CWE id" for each finding: a rule heading is followed by its places, indented by four.
places() { awk '/\[CWE-[0-9]+, [A-Z0-9-]+\]$/ { n = split($0, t, /[][]/); split(t[n-1], id, ", ") }
    /^    [^ ].*:[0-9]+:[0-9]+(  \(review\))?$/ { sub(/^ *(\.\/)?/, ""); n = split($0, a, ":"); print a[1], a[n-1], id[1], id[2] }'; }

for f in vuln/*; do
    awk '{ s = $0; while (match(s, /EXPECT CWE-[0-9]+/)) { print NR " " substr(s, RSTART + 7, RLENGTH - 7); s = substr(s, RSTART + RLENGTH) } }' "$f" | sort >"$tmp/want"
    "$bin" scan "$f" | places | awk '{ print $2, $3 }' | sort >"$tmp/got"
    diff "$tmp/want" "$tmp/got" >"$tmp/diff" || { bad "$f (< missed, > unexpected)"; cat "$tmp/diff"; }
done
for f in safe/*; do
    "$bin" scan "$f" >"$tmp/out" || { bad "false positive in $f"; cat "$tmp/out"; }
done

# Terraform is judged as a whole project; markers name rules because one line can have several.
# extra.want lists findings in JSON, which has no comments.
(cd tf/vuln && find . -name '*.tf' | sed 's|^\./||' | while read -r f; do
    awk -v f="$f" '{ s = $0; while (match(s, /WANT [A-Z0-9-]+/)) { print f " " NR " " substr(s, RSTART + 5, RLENGTH - 5); s = substr(s, RSTART + RLENGTH) } }' "$f"
done; cat ../extra.want) | sort >"$tmp/want"
(cd tf/vuln && "$bin" scan .) | places | awk '{ print $1, $2, $4 }' | sort >"$tmp/got"
diff "$tmp/want" "$tmp/got" >"$tmp/diff" || { bad "tf/vuln (< missed, > unexpected)"; cat "$tmp/diff"; }
"$bin" scan tf/safe >"$tmp/out" 2>&1 || { bad "false positive in tf/safe"; cat "$tmp/out"; }
"$bin" scan tf/vuln | grep -Eq 'wJalrX|Tr0ub4|Sup3rS|hunter2|tok_9f8|a8f5f1' && bad "a secret was printed"

# every environment file is applied in turn
mkdir "$tmp/env"
printf 'variable "p" { default = false }\nresource "aws_dms_replication_instance" "d" {\n  publicly_accessible = var.p\n}\n' >"$tmp/env/main.tf"
"$bin" scan "$tmp/env" >/dev/null || bad "tfvars baseline"
echo 'p = true' >"$tmp/env/prod.tfvars"
"$bin" scan "$tmp/env" | grep -q 'with .*prod.tfvars' || bad "tfvars variant"

# broken input gives a warning, and the rest is still checked
printf 'resource "aws_ebs_volume" "a" {\n  x = [1,, }\n}\nresource "aws_kms_key" "k" {}\n' >"$tmp/env/main.tf"
"$bin" scan "$tmp/env" 2>&1 | grep -q 'TF-KMS-ROTATION' || bad "recovery after a parse error"
"$bin" scan "$tmp/env" 2>&1 | grep -q 'warning: .*main.tf:2: cannot parse' || bad "parse error warning"

# output fits the screen (only paths may be longer), and is plain when piped
for w in 40 60 80 200; do
    LC_ALL=C COLUMNS=$w "$bin" scan tf/vuln | awk -v w=$w 'length > w && !/^    [^ ]+:[0-9]+:[0-9]+/ && !/^ +[0-9]+ +[0-9]+ +[0-9]+ +[0-9]+  / { print; bad = 1 } END { exit bad }' >"$tmp/out" || { bad "lines wider than $w"; head -3 "$tmp/out"; }
done
"$bin" scan tf/vuln | grep -q "$(printf '\033')" && bad "colour codes in piped output"

echo 'package main' >"$tmp/x.go"
"$bin" scan "$tmp/x.go" 2>"$tmp/err"; [ $? -eq 2 ] || bad "unsupported language must exit 2"
grep -q 'unsupported language: Go' "$tmp/err" || bad "unsupported language message"
"$bin" scan "$tmp/missing" 2>/dev/null; [ $? -eq 2 ] || bad "missing path must exit 2"
"$bin" 2>/dev/null; [ $? -eq 2 ] || bad "no arguments must exit 2"
[ $fail -eq 0 ] && echo "all tests passed"
exit $fail
