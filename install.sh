#!/bin/sh
# Set AKV_INSTALL_DIR to choose a different installation directory.
set -eu

die() {
    echo "akv: $*" >&2
    exit 1
}

os=$(uname -s)
arch=$(uname -m)
case "$os" in
    Linux) platform=unknown-linux-gnu ;;
    Darwin) platform=apple-darwin ;;
    *) die "Unsupported OS: $os" ;;
esac
case "$arch" in
    x86_64) cpu=x86_64 ;;
    aarch64|arm64) cpu=aarch64 ;;
    *) die "Unsupported architecture: $arch" ;;
esac
asset=akv-$cpu-$platform

# Stage on the destination filesystem so only a verified file is renamed into place.
dir=${AKV_INSTALL_DIR:-"$HOME/.local/bin"}
case "$dir" in
    /*) ;;
    *) dir=$PWD/$dir ;;
esac
mkdir -p "$dir"
[ ! -d "$dir/akv" ] || die "$dir/akv is a directory"
tmp=$(mktemp -d "$dir/.akv.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

download() {
    curl -q --proto '=https' --fail --silent --show-error --location \
        --output "$tmp/$1" "https://github.com/jkoessle/akv-tui-rs/releases/latest/download/$1" \
        || die "Could not download $1"
    [ -s "$tmp/$1" ] || die "Empty release asset: $1"
}

download SHA256SUMS
download "$asset"
if command -v sha256sum >/dev/null 2>&1; then
    digest=$(sha256sum < "$tmp/$asset")
elif command -v shasum >/dev/null 2>&1; then
    digest=$(shasum -a 256 < "$tmp/$asset")
else
    die "Install sha256sum or shasum to verify downloads"
fi

# Match exactly one canonical checksum line; never open paths from the manifest.
expected=$(awk -v asset="$asset" '$2 == asset { print }' "$tmp/SHA256SUMS")
[ "$expected" = "${digest%% *}  $asset" ] || die "SHA-256 verification failed for $asset"

chmod 755 "$tmp/$asset"
mv -f "$tmp/$asset" "$dir/akv"
echo "Installed akv to $dir/akv"

