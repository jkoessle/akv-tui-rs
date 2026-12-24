#!/bin/sh
# Exercise the installer offline. Only platform detection and GitHub are synthetic.
set -eu
installer=$(pwd)/install.sh
sandbox=$(mktemp -d)
trap 'rm -rf "$sandbox"' EXIT
cd "$sandbox"
export AKV_INSTALL_DIR="$sandbox/custom bin" PATH="$sandbox/bin:$PATH"
export OS=Linux ARCH=x86_64
mkdir bin release
cat > bin/uname <<'EOF'
#!/bin/sh
case "$1" in
    -s) echo "$OS" ;;
    -m) echo "$ARCH" ;;
    *) exit 1 ;;
esac
EOF
cat > bin/curl <<'EOF'
#!/bin/sh
set -eu
fail=false
asset=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --output|-o) shift; output=$1 ;;
        --fail|-f) fail=true ;;
        https://github.com/jkoessle/akv-tui-rs/releases/latest/download/*) asset=${1##*/} ;;
    esac
    shift
done
test -n "$asset" || exit 22
if [ "${HTTP_ERROR:-}" = "$asset" ] && "$fail"; then exit 22; fi
cp "release/$asset" "$output"
EOF
chmod +x bin/*

checksums() {
    if command -v sha256sum >/dev/null 2>&1; then
        (cd release && sha256sum akv-* > SHA256SUMS)
    else
        (cd release && shasum -a 256 akv-* > SHA256SUMS)
    fi
}

# A successful install must select this platform, replace an old binary and
# never use the caller's working directory as scratch space.
printf 'unrelated' > akv
while read -r os arch target; do
    printf '%s' "$target" > "release/akv-$target"
    checksums
    OS=$os ARCH=$arch /bin/sh "$installer"
    test -x "$AKV_INSTALL_DIR/akv"
    cmp "release/akv-$target" "$AKV_INSTALL_DIR/akv"
done <<'EOF'
Linux x86_64 x86_64-unknown-linux-gnu
Linux aarch64 aarch64-unknown-linux-gnu
Darwin x86_64 x86_64-apple-darwin
Darwin arm64 aarch64-apple-darwin
EOF

cp "$AKV_INSTALL_DIR/akv" previous
expect_failure() {
    if /bin/sh "$installer" > output 2>&1; then
        echo "Unexpected install: $1" >&2
        exit 1
    fi
    cmp previous "$AKV_INSTALL_DIR/akv"
    test "$(find "$AKV_INSTALL_DIR" -mindepth 1)" = "$AKV_INSTALL_DIR/akv"
}

OS=FreeBSD expect_failure 'unsupported OS'
ARCH=riscv64 expect_failure 'unsupported architecture'
asset=akv-x86_64-unknown-linux-gnu
HTTP_ERROR=$asset expect_failure 'binary HTTP failure'
HTTP_ERROR=SHA256SUMS expect_failure 'checksum HTTP failure'
rm release/SHA256SUMS
expect_failure 'missing checksum file'
checksums
printf 'tampered' > "release/$asset"
expect_failure 'checksum mismatch'
checksums
cat release/SHA256SUMS release/SHA256SUMS > duplicates
mv duplicates release/SHA256SUMS
expect_failure 'ambiguous checksums'
rm "release/$asset"
checksums
cp release/akv-aarch64-unknown-linux-gnu "release/$asset"
expect_failure 'matching checksum for a different platform only'
: > "release/$asset"
checksums
expect_failure 'empty binary even with a matching checksum'
rm "release/$asset"
expect_failure 'missing binary'
test "$(cat akv)" = unrelated
echo 'Installer tests passed'
