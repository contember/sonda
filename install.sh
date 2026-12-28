#!/bin/sh
# Installs or upgrades the Sonda CLI in ~/.local/bin from the latest GitHub release.
set -eu

fail() {
	echo "error: $*" >&2
	exit 1
}

# The body is a function so that a partly downloaded script does nothing.
main() {
	url=${SONDA_DOWNLOAD_URL:-https://github.com/contember/sonda/releases/latest/download}
	dir=$HOME/.local/bin

	case $(uname -s) in
	Darwin) os=darwin ;;
	Linux) os=linux ;;
	*) fail "no binary for $(uname -s); see https://github.com/contember/sonda/releases" ;;
	esac
	case $(uname -m) in
	arm64 | aarch64) arch=arm64 ;;
	x86_64 | amd64) arch=amd64 ;;
	*) fail "no binary for $(uname -m); install with Go instead" ;;
	esac
	file=sonda_${os}_${arch}

	mkdir -p "$dir"
	[ ! -d "$dir/sonda" ] || fail "$dir/sonda is a directory"
	# In the target directory, so that the final mv replaces a running binary atomically.
	tmp=$(mktemp -d "$dir/.sonda.XXXXXX")
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 1' HUP INT TERM

	curl -fsSL -o "$tmp/checksums.txt" "$url/checksums.txt"
	curl -fsSL -o "$tmp/$file" "$url/$file"

	want=$(awk -v file="$file" '$2 == file { print $1 }' "$tmp/checksums.txt")
	if command -v sha256sum >/dev/null; then
		got=$(sha256sum "$tmp/$file")
	else
		got=$(shasum -a 256 "$tmp/$file")
	fi
	[ -n "$want" ] && [ "${got%% *}" = "$want" ] || fail "checksum of $file does not match, nothing was installed"

	chmod 755 "$tmp/$file"
	version=$("$tmp/$file" --version) || fail "$file does not run on this machine, nothing was installed"
	mv -f "$tmp/$file" "$dir/sonda"
	echo "installed $version to $dir/sonda"

	found=$(command -v sonda || true)
	case $found in
	"$dir/sonda" | "$dir//sonda") ;;
	'') echo "$dir is not in PATH; add it: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
	*) echo "warning: PATH finds $found first; remove it or put $dir before it" ;;
	esac
}

main
