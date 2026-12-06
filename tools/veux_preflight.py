#!/usr/bin/env python3
"""Read-only input inventory for experimental veux ColorOS 16 port."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PROFILE = json.loads((ROOT / "devices/veux/profile.json").read_text())

def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(8 * 1024 * 1024), b""):
            sha.update(chunk)
    return sha.hexdigest()

def inventory(path, payload_tool):
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)):
            raise ValueError("duplicate archive entries")
        metadata = {}
        key = "META-INF/com/android/metadata"
        if key in names:
            if archive.getinfo(key).file_size > 1024 * 1024:
                raise ValueError("oversized OTA metadata")
            for line in archive.read(key).decode("utf-8", errors="strict").splitlines():
                k, sep, v = line.partition("=")
                if sep:
                    metadata[k] = v
        if "payload.bin" in names:
            with archive.open("payload.bin") as stream:
                if stream.read(4) != b"CrAU":
                    raise ValueError("invalid payload header")
            if not payload_tool:
                raise ValueError("payload-extract not found; pass --payload-tool")
            result = subprocess.run(
                [payload_tool, "list", str(path.resolve())],
                check=True, capture_output=True, text=True, timeout=180,
            )
            # Match the upstream engine's payload-extract list table.
            parts = set()
            for line in result.stdout.splitlines()[2:]:
                fields = line.split()
                if fields and re.fullmatch(r"[a-z][a-z0-9_]*", fields[0]):
                    parts.add(fields[0])
            if not parts:
                raise ValueError("unable to inventory payload partitions")
            kind = "payload"
        else:
            parts = {PurePosixPath(n).stem for n in names if n.endswith(".img")}
            kind = "images"
            if not parts:
                raise ValueError("no payload or partition images found")
        return {"archive": str(path.resolve()), "sha256": digest(path),
                "type": kind, "partitions": sorted(parts), "metadata": metadata}

def check(base, donor):
    issues = []
    devices = set(re.split(r"[,|\s]+", base["metadata"].get("pre-device", "")))
    if not devices.intersection(PROFILE["devices"]):
        issues.append("Base OTA metadata does not identify veux/peux; do not infer identity from filename.")
    for role, info, required in (
        ("base", base, PROFILE["base_logical_partitions"] + PROFILE["base_boot_partitions"]),
        ("donor", donor, PROFILE["donor_required_partitions"]),
    ):
        missing = set(required) - set(info["partitions"])
        if missing:
            issues.append(f"{role}: missing partitions: {', '.join(sorted(missing))}")
        if info["metadata"].get("pre-build") or info["metadata"].get("pre-build-incremental"):
            issues.append(f"{role}: possible incremental OTA; use a full package.")
    sdk = donor["metadata"].get("post-sdk-level")
    if sdk != str(PROFILE["donor_android_sdk"]):
        issues.append("Donor OTA does not explicitly declare Android SDK 36.")
    if base["sha256"] == donor["sha256"]:
        issues.append("Base and donor are the same archive.")
    return issues

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("donor", type=Path)
    parser.add_argument("--payload-tool", default=shutil.which("payload-extract"))
    args = parser.parse_args()
    try:
        base, donor = (inventory(p, args.payload_tool) for p in (args.base, args.donor))
        issues = check(base, donor)
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        print(f"Preflight failed: {error}", file=sys.stderr)
        return 2
    print(json.dumps({"base": base, "donor": donor, "input_issues": issues,
                      "input_checks_passed": not issues, "build_enabled": False,
                      "warning": "Inventory only; no VINTF, ABI, SELinux, partition size or hardware validation yet."},
                     indent=2))
    return 1 if issues else 0

if __name__ == "__main__":
    sys.exit(main())
