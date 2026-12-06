#!/usr/bin/env bash
# Run in an already-synced Android 16 source checkout, on its normal build host.
set -eo pipefail
if [[ $# != 3 ]]; then
    echo 'Usage: veux_build_hosttools.sh <AOSP checkout> <valid lunch target> <output directory>' >&2
    exit 2
fi
root="$(realpath "$1")"
target="$2"
destination="$(realpath -m "$3")"
mkdir -p "$destination"
if [[ ! -f "$root/build/envsetup.sh" ]]; then
    echo 'AOSP build/envsetup.sh missing' >&2
    exit 1
fi
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
(
    cd "$root"
    source build/envsetup.sh
    lunch "$target"
    if [[ "$(get_build_var PLATFORM_SDK_VERSION)" != 36 ]]; then
        echo 'An Android 16 (SDK 36) source checkout is required' >&2
        exit 1
    fi
    m otatools-package dist DIST_DIR="$work"
)
bundle="$work/otatools.zip"
test -s "$bundle"
unzip -Z1 "$bundle" > "$work/entries"
for name in checkvintf apexd_host deapexer; do
    grep -Fxq "bin/$name" "$work/entries"
done
unzip -tq "$bundle"
install -m 0644 "$bundle" "$destination/otatools.zip"
(cd "$destination" && sha256sum otatools.zip > otatools.zip.sha256)
echo "Built and pinned bundle: $destination/otatools.zip"
cat "$destination/otatools.zip.sha256"
