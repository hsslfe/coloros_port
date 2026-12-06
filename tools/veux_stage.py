#!/usr/bin/env python3
"""Stage verified OTA images for Xiaomi/OPLUS compatibility engineering; never flash."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile

from veux_preflight import ROOT, PROFILE, inventory, check, digest
from veux_payload_layout import read_ota, verify_images, candidate_groups

SOURCES = json.loads((ROOT / "devices/veux/rom_sources.json").read_text())
CHUNK = 8 * 1024 * 1024
SPARSE_MAGIC = 0xED26FF3A

def md5(path):
    h = hashlib.md5()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()

def verify_source(path, role):
    expected = SOURCES[role]["reported_md5"]
    actual = md5(path)
    if actual.lower() != expected.lower():
        raise ValueError(f"{role}: archive checksum mismatch ({actual}); expected {expected}")
    return actual

def image_size(path):
    """Report expanded Android sparse image size, not compressed file size."""
    size = path.stat().st_size
    with path.open("rb") as f:
        header = f.read(28)
    if not size:
        raise ValueError(f"empty image: {path}")
    if len(header) >= 4 and struct.unpack_from("<I", header)[0] == SPARSE_MAGIC:
        if len(header) != 28:
            raise ValueError(f"truncated sparse header: {path}")
        _, major, _, file_hdr, chunk_hdr, block_size, blocks, _, _ = struct.unpack("<I4H4I", header)
        if major != 1 or file_hdr < 28 or chunk_hdr < 12 or block_size == 0 or blocks == 0:
            raise ValueError(f"invalid sparse header: {path}")
        return block_size * blocks
    return size

def select_parts(role, parts):
    if role == "base":
        allowed = set(PROFILE["base_logical_partitions"] + PROFILE["base_boot_partitions"] + ["mi_ext"])
    else:
        # Donor boot, vendor, odm, modem and firmware are never staged.
        allowed = {"system", "system_ext", "product"}
        allowed.update(p for p in parts if p.startswith("my_"))
    return sorted(set(parts) & allowed)

def extract(path, info, parts, target, tool):
    target.mkdir()
    if info["type"] == "payload":
        subprocess.run([tool, "extract", "-p", ",".join(parts), "-o",
                        str(target), str(path.resolve())], check=True)
    else:
        with zipfile.ZipFile(path) as archive:
            for part in parts:
                matches = [x for x in archive.infolist()
                           if PurePosixPath(x.filename).name == part + ".img"]
                if len(matches) != 1:
                    raise ValueError(f"ambiguous or missing image: {part}")
                entry = matches[0]
                if stat.S_ISLNK(entry.external_attr >> 16):
                    raise ValueError(f"symlink image entry: {entry.filename}")
                with archive.open(entry) as src, (target / (part + ".img")).open("xb") as dst:
                    shutil.copyfileobj(src, dst, CHUNK)
    expected = {p + ".img" for p in parts}
    actual = {p.name for p in target.iterdir()}
    if expected != actual:
        raise ValueError(f"unexpected extraction output: missing={expected-actual}, extra={actual-expected}")
    result = {}
    for p in parts:
        file = target / (p + ".img")
        if file.is_symlink() or not file.is_file():
            raise ValueError(f"invalid extracted image: {file}")
        result[p] = image_size(file)
    return result

def layout(base, donor):
    # This is deliberately a lower-bound screening estimate: filesystems
    # may need resizing/repacking, donor my_* integration is unresolved,
    # and stock super metadata must still be checked from the real device.
    core = sum(donor[p] for p in ("system", "system_ext", "product"))
    hardware = base["vendor"] + base["odm"] + base.get("mi_ext", 0)
    extra = sum(v for k, v in donor.items() if k.startswith("my_"))
    budget = PROFILE["dynamic_group_bytes"]
    return {"base_vendor_odm_bytes": base["vendor"] + base["odm"], "base_mi_ext_bytes": base.get("mi_ext", 0), "base_hardware_and_extension_bytes": hardware, "donor_core_bytes": core,
            "donor_my_partitions_bytes": extra, "core_plus_hardware_bytes": core+hardware,
            "all_candidate_bytes": core+hardware+extra,
            "tree_dynamic_group_limit_bytes": budget,
            "core_over_tree_limit": core+hardware > budget,
            "all_candidates_over_tree_limit": core+hardware+extra > budget,
            "note": "Raw image-size screening only; not an lpmake plan or confirmed stock layout."}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("donor", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--payload-tool", default=shutil.which("payload-extract"))
    args = parser.parse_args()
    out = args.out.resolve()
    work = None
    try:
        if out.exists():
            raise ValueError("output already exists; select a new directory")
        out.parent.mkdir(parents=True, exist_ok=True)
        # Check source pins before unpacking or creating any build output.
        hashes = {role: verify_source(path, role) for role, path in
                  (("base", args.base), ("donor", args.donor))}
        base, donor = (inventory(p, args.payload_tool) for p in (args.base, args.donor))
        for role, info in (("base", base), ("donor", donor)):
            if info["sha256"] != SOURCES[role]["sha256"]:
                raise ValueError(f"{role}: pinned SHA-256 mismatch")
        issues = check(base, donor)
        if issues:
            raise ValueError("; ".join(issues))
        if shutil.disk_usage(out.parent).free < 35 * 1024**3:
            raise ValueError("less than 35 GiB free for extraction")
        work = Path(tempfile.mkdtemp(prefix=".veux-stage-", dir=out.parent))
        sizes = {}
        payload_metadata = {}
        for role, path, info in (("base", args.base, base), ("donor", args.donor, donor)):
            if info['type'] != 'payload':
                raise ValueError('Pinned OTA staging requires a payload manifest')
            payload_metadata[role] = read_ota(path)
            sizes[role] = extract(path, info, select_parts(role, info["partitions"]),
                                  work / role, args.payload_tool)
            verify_images(work / role, sizes[role], payload_metadata[role])
        group_screen = candidate_groups(payload_metadata['base'], payload_metadata['donor'], sizes['base'], sizes['donor'])
        report = {"source_md5": hashes, "base": base, "donor": donor,
                  "image_sizes": sizes, "layout_screen": layout(sizes["base"], sizes["donor"]),
                  "ota_payload_metadata": payload_metadata, "ota_group_screen": group_screen,
                  "extracted_image_hashes_verified": True,
                  "build_enabled": False, "flashable": False}
        (work / "report.json").write_text(json.dumps(report, indent=2) + "\n")
        if out.exists():
            raise ValueError("output appeared during extraction")
        os.rename(work, out)
        work = None
        print(f"Staged images and report: {out}")
        return 0
    except (OSError, ValueError, RuntimeError, zipfile.BadZipFile, subprocess.SubprocessError) as error:
        print(f"Staging stopped: {error}", file=sys.stderr)
        return 1
    finally:
        if work is not None:
            shutil.rmtree(work)

if __name__ == "__main__":
    sys.exit(main())
