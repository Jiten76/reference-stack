#!/usr/bin/env bash
# Makes the one file to upload to Cloud Shell, from committed files only: bash package.sh ANUMATI-CHECKOUT OUT.tgz
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); stack=$(cd "$here/../.." && pwd); anumati=$(cd "$1" && pwd); out=$2
for r in "$stack" "$anumati"; do
  [ -z "$(git -C "$r" status --short)" ] || { echo "$r has changes that are not committed"; exit 1; }
done
tmp=$(mktemp -d); mkdir -p "$tmp/in/stack" "$tmp/in/anumati" "$tmp/google-test"
git -C "$stack" archive HEAD | tar -x -C "$tmp/in/stack"
git -C "$anumati" archive HEAD src tools frozen expectations pyproject.toml | tar -x -C "$tmp/in/anumati"
printf 'stack %s\nanumati %s\n' "$(git -C "$stack" rev-parse HEAD)" "$(git -C "$anumati" rev-parse HEAD)" > "$tmp/in/versions.txt"
export COPYFILE_DISABLE=1  # a Mac's tar adds files of its own
tar -czf "$tmp/google-test/package.tgz" -C "$tmp/in" .
cp "$here/test.sh" "$here/fill_boot.py" "$here/limits.py" "$here/machines.txt" "$stack/cloud/first-boot.sh" "$tmp/google-test/"
tar -czf "$out" -C "$tmp" google-test
echo "$out"; cat "$tmp/in/versions.txt"
