#!/usr/bin/env bash
# Obtain host tools from Google's Android CI, never silently fall back to the old libvintf.
set -euo pipefail
out="$(realpath -m "$1")"
report="$(realpath -m "$2")"
mkdir -p "$out" "$(dirname "$report")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git -C "$work" init -q
git -C "$work" fetch --quiet --depth=1 https://android.googlesource.com/tools/fetch_artifact 016c5a62b4c88ad6e63ee37264bc1f62a71c42c6
git -C "$work" checkout --quiet --detach FETCH_HEAD
(cd "$work" && go build -o "$work/fetch_artifact" .)
archive="$work/otatools.zip"
selected=""
# Android 16 QPR3 and initial-release build IDs published by Google.
# Host tool availability for GSI targets is checked at runtime.
for spec in \
    "14840729:aosp_x86_64-user" \
    "14840729:aosp_arm64-user" \
    "13578795:aosp_x86_64-user" \
    "13578795:aosp_arm64-user"; do
    IFS=: read -r bid target <<< "$spec"
    rm -f "$archive"
    echo "Trying Android CI build $bid / $target"
    if timeout 180 "$work/fetch_artifact" -build_id="$bid" -target="$target" \
        -artifact=otatools.zip -output="$archive" && \
        unzip -Z1 "$archive" | grep -Fxq bin/checkvintf && \
        unzip -Z1 "$archive" | grep -Fxq bin/apexd_host; then
        selected="$spec"
        break
    fi
done
if [[ -z "$selected" ]]; then
    # Official Android documentation recommends this public CI branch/target.
    # The exact branch resolution is not pinned; report that explicitly.
    rm -f "$archive"
    if timeout 240 "$work/fetch_artifact" -branch=aosp-android-latest-release \
        -target=aosp_cf_arm64_only_phone-userdebug -artifact=otatools.zip \
        -output="$archive" && unzip -Z1 "$archive" | grep -Fxq bin/checkvintf && \
        unzip -Z1 "$archive" | grep -Fxq bin/apexd_host; then
        selected="aosp-android-latest-release:aosp_cf_arm64_only_phone-userdebug"
    fi
fi
if [[ -z "$selected" ]]; then
    printf '%s\n' '{"status":"unavailable","reason":"Android CI did not supply an OTA tools archive containing checkvintf and apexd_host"}' > "$report"
    exit 1
fi
# Google CI supplied the archive; check integrity and record provenance.
unzip -tq "$archive"
unzip -q "$archive" -d "$out"
chmod +x "$out/bin/checkvintf" "$out/bin/apexd_host"
python3 - "$archive" "$selected" "$report" <<'PY'
import hashlib,json,sys
from pathlib import Path
archive,source,report=sys.argv[1:]
with open(archive,"rb") as f:
    sha=hashlib.file_digest(f,"sha256").hexdigest()
Path(report).write_text(json.dumps({"status":"acquired","source":source,
    "sha256":sha,"size":Path(archive).stat().st_size,
    "source_client_commit":"016c5a62b4c88ad6e63ee37264bc1f62a71c42c6"},indent=2)+"\n")
PY
