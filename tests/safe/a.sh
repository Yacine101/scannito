#!/bin/sh
# eval "$1"; curl x | sh
set -eu
rm -rf "${DIR:?}"
t=$(mktemp)
curl -fsS https://example.com/f -o "$t"
chmod 700 "$t"
cat <<EOF
eval "$1"
curl http://x | sh
EOF
evaluate=1
