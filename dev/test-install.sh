#!/bin/sh
# Tests install.sh against a local server: dev/test-install.sh <directory with the release files>.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
cp -R "$1" "$work/dist"
mkdir "$work/home"

port=${PORT:-18099}
python3 -m http.server "$port" --bind 127.0.0.1 --directory "$work/dist" >/dev/null 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; rm -rf "$work"' EXIT
curl -fsS --retry 20 --retry-connrefused --retry-delay 1 -o /dev/null "http://127.0.0.1:$port/checksums.txt"

install() {
	HOME=$work/home SONDA_DOWNLOAD_URL=http://127.0.0.1:$port sh <"$root/install.sh"
}
bin=$work/home/.local/bin

# Replaces the installed binary; writing into one that has just run can fail with "text file busy".
place() {
	echo "$1" >"$work/placeholder"
	mv -f "$work/placeholder" "$bin/sonda"
}

echo "== fresh install"
install
"$bin/sonda" --version

echo "== upgrade replaces the old binary"
place old
install
"$bin/sonda" --version

echo "== a wrong checksum installs nothing"
place kept
for file in "$work"/dist/sonda_*; do echo tampered >>"$file"; done
if install; then
	echo "a tampered binary was installed" >&2
	exit 1
fi
test "$(cat "$bin/sonda")" = kept

echo "== a missing release installs nothing"
rm "$work"/dist/*
if install; then
	echo "an install without a release succeeded" >&2
	exit 1
fi
test "$(cat "$bin/sonda")" = kept
test "$(ls -A "$bin")" = sonda
echo ok
