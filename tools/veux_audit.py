#!/usr/bin/env python3
"""Inspect staged images read-only. Emit compatibility evidence, never modify images."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from veux_apk_inventory import package_record, candidate

ROOT = Path(__file__).resolve().parents[1]
POLICY = json.loads((ROOT / "devices/veux/debloat_policy.json").read_text())
LIMIT = 4 * 1024 * 1024

def command(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True, timeout=120)

def safe_files(root):
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink())
        for name in sorted(files):
            p = Path(directory) / name
            if not p.is_symlink() and p.is_file():
                yield p

def inspect_tree(root, role, part, aapt=None):
    out = {"vintf": [], "init_partition_references": [], "selinux_files": [],
           "fstab_entries": [], "apex_packages": [],
           "properties": {}, "apk_candidates": [], "apk_inventory": [],
           "apk_scan_failures": [], "apk_scan_errors": 0, "apk_count": 0}
    for p in safe_files(root):
        rel = p.relative_to(root).as_posix()
        if p.suffix in (".apex", ".capex"):
            out["apex_packages"].append({"path": rel, "size": p.stat().st_size})
        if "/selinux/" in "/" + rel:
            out["selinux_files"].append(rel)
        if p.stat().st_size <= LIMIT and "/vintf/" in "/" + rel and p.suffix == ".xml":
            try:
                xml = ET.parse(p).getroot()
                hals = []
                for h in xml.findall("hal"):
                    hals.append({"name": h.findtext("name"), "format": h.get("format"),
                                 "optional": h.get("optional"), "override": h.get("override"),
                                 "versions": [v.text for v in h.findall("version")],
                                 "fqnames": [v.text for v in h.findall("fqname")],
                                 "interfaces": [{"name": i.findtext("name"),
                                    "instances": [v.text for v in i.findall("instance")],
                                    "regex_instances": [v.text for v in i.findall("regex-instance")]}
                                    for i in h.findall("interface")]})
                out["vintf"].append({"path": rel, "type": xml.tag, "schema_version": xml.get("version"),
                    "level": xml.get("level"), "target_level": xml.get("target-level"), "hals": hals})
            except (ET.ParseError, OSError) as e:
                out["vintf"].append({"path": rel, "parse_error": str(e)})
        if p.stat().st_size <= LIMIT and (p.suffix == ".rc" or p.name.startswith("fstab")):
            for no, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                if p.name.startswith("fstab") and not line.lstrip().startswith("#"):
                    fields = line.split()
                    if len(fields) >= 5:
                        out["fstab_entries"].append({"path": rel, "line": no,
                            "source": fields[0], "mount_point": fields[1], "fs_type": fields[2],
                            "mount_flags": fields[3], "fs_mgr_flags": fields[4]})
                if re.search(r"(?<![\w])/(?:my_[a-z_]+|mi_ext)(?:/|\b)", line):
                    out["init_partition_references"].append({"path": rel, "line": no, "text": line.strip()[:500]})
        if p.name == "build.prop" and p.stat().st_size <= LIMIT:
            for line in p.read_text(errors="replace").splitlines():
                key, sep, value = line.partition("=")
                if sep and (key in ("ro.board.platform", "ro.vndk.version",
                       "ro.product.first_api_level", "ro.vendor.api_level",
                       "ro.product.cpu.abilist", "ro.product.cpu.abilist32",
                       "ro.product.cpu.abilist64") or
                       re.fullmatch(r"ro\.(?:vendor\.|system\.|product\.)?build\.version\.(?:sdk|release|security_patch)", key)):
                    out["properties"][f"{rel}:{key}"] = value
        if role == "donor" and part in POLICY["allowed_scan_partitions"] and p.suffix.lower() == ".apk":
            out["apk_count"] += 1
            try:
                if not aapt:
                    raise ValueError('aapt unavailable')
                badging = command(aapt, "dump", "badging", str(p)).stdout
                record = package_record(badging, rel, p.stat().st_size)
                out["apk_inventory"].append(record)
                if candidate(record, POLICY["candidate_package_ids"]):
                    out["apk_candidates"].append({k: record[k] for k in ("package", "path", "apk_bytes")})
            except (ValueError, subprocess.SubprocessError, OSError):
                out["apk_scan_errors"] += 1
                out["apk_scan_failures"].append({"path": rel, "apk_bytes": p.stat().st_size})
    return out

def inspect_image(image, role, aapt):
    fs = command("blkid", "-p", "-s", "TYPE", "-o", "value", str(image)).stdout.strip()
    if fs not in ("ext4", "erofs"):
        raise ValueError(f"unsupported filesystem {fs!r}: {image.name}")
    with tempfile.TemporaryDirectory(prefix="veux-ro-") as d:
        opts = "loop,ro,noload,nodev,nosuid,noexec" if fs == "ext4" else "loop,ro,nodev,nosuid,noexec"
        command("mount", "-t", fs, "-o", opts, str(image.resolve()), d)
        try:
            result = inspect_tree(Path(d), role, image.stem, aapt)
            result["filesystem"] = fs
            return result
        finally:
            command("umount", d)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--aapt", required=True)
    args = parser.parse_args()
    evidence = {"partitions": {}, "errors": [], "debloat_mode": "report_only", "flashable": False}
    for role in ("base", "donor"):
        for image in sorted((args.stage / role).glob("*.img")):
            if image.stem in ("boot", "vendor_boot", "dtbo"):
                continue
            label = role + "/" + image.stem
            print("Inspecting " + label, flush=True)
            try:
                evidence["partitions"][label] = inspect_image(image, role, args.aapt)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                evidence["errors"].append({"partition": label, "error": str(exc)})
    args.out.write_text(json.dumps(evidence, indent=2) + "\n")
    return 1 if evidence["errors"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
