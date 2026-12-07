#!/usr/bin/env python3
"""Prepare exact mount-table patches for the pinned Xiaomi base, never flash."""
import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from veux_vintf import mount_image
from veux_oplus_mounts import apply_rows

CORE = {"system", "system_ext", "product"}
EROFS_PARTITIONS = CORE | {"vendor"}
REQUIRED_FLAGS = {"wait", "slotselect", "logical", "first_stage_mount"}


def rewrite(text, oplus_plan=None):
    """Generate EROFS candidate while preserving AVB, encryption and hardware rows."""
    output = []
    changed = set()
    removed_overlays = 0
    for line in text.splitlines(keepends=True):
        cols = line.split()
        if not cols or cols[0].startswith("#") or len(cols) < 5:
            output.append(line)
            continue
        src, mount, fs, flags, mgr = cols[:5]
        if src in EROFS_PARTITIONS and mount == "/" + src:
            if src in changed or fs != "ext4" or flags != "ro,barrier=1,discard":
                raise ValueError("unexpected or duplicate core fstab row: " + src)
            mgr_flags = set(mgr.split(","))
            if not REQUIRED_FLAGS <= mgr_flags or not any(x == "avb" or x.startswith("avb=") for x in mgr_flags):
                raise ValueError("unexpected first-stage AVB configuration: " + src)
            # Only change the filesystem and ext4-only mount options.
            line, count = re.subn(r"(\S+\s+\S+\s+)ext4(\s+)ro,barrier=1,discard(?=\s)",
                                  r"\g<1>erofs\g<2>ro", line, count=1)
            if count != 1:
                raise ValueError("cannot match core fstab row: " + src)
            changed.add(src)
        elif (src == "overlay" and fs == "overlay" and
              any(mount.startswith("/" + p + "/") for p in CORE) and
              any(x in flags for x in ("lowerdir=/mnt/vendor/mi_ext/", "lowerdir=/product/pangu/"))):
            if "nofail" not in mgr.split(","):
                raise ValueError("unexpected mandatory MIUI overlay: " + mount)
            # Candidate only: keep the original row as a comment, retain
            # mi_ext itself and every hardware mount. Review RROs separately.
            line = "# veux-port: " + line
            removed_overlays += 1
        output.append(line)
    if changed != EROFS_PARTITIONS:
        raise ValueError("missing expected stock core mounts: " + ",".join(sorted(EROFS_PARTITIONS - changed)))
    updated = apply_rows("".join(output), oplus_plan)
    return updated, {"oplus_mounts": sorted(r["partition"] for r in oplus_plan["rows"]) if oplus_plan and oplus_plan.get("mode") != "system_root_embed" else [],
                     "embedded_oplus_partitions": sorted(r["partition"] for r in oplus_plan["rows"]) if oplus_plan and oplus_plan.get("mode") == "system_root_embed" else [],
                     "core_filesystems": sorted(changed),
                             "disabled_stock_overlay_rows": removed_overlays}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def candidate(text, label, out, oplus_plan=None):
    updated, info = rewrite(text, oplus_plan)
    out.mkdir(parents=True, exist_ok=True)
    path = out / (label + ".candidate")
    path.write_bytes(updated.encode())
    diff = "".join(difflib.unified_diff(text.splitlines(True), updated.splitlines(True),
                    fromfile=label + ".stock", tofile=label + ".candidate"))
    (out / (label + ".diff")).write_text(diff)
    return {"source": label, "source_sha256": sha(text.encode()),
            "candidate_sha256": sha(updated.encode()), **info}


def parse_newc(data):
    """Read only regular fstab files from a bounded cpio stream; never extract paths."""
    pos = 0
    found = {}
    while pos < len(data):
        while pos < len(data) and data[pos] == 0:
            pos += 1
        if pos == len(data):
            break
        if pos + 110 > len(data) or data[pos:pos + 6] not in (b"070701", b"070702"):
            raise ValueError("unsupported ramdisk cpio format")
        fields = [int(data[pos + 6 + 8*i:pos + 14 + 8*i], 16) for i in range(13)]
        mode, size, namesize = fields[1], fields[6], fields[11]
        pos += 110
        if not 0 < namesize <= 4096 or pos + namesize > len(data) or data[pos + namesize - 1] != 0:
            raise ValueError("invalid cpio pathname")
        name = data[pos:pos + namesize - 1].decode("utf-8", errors="strict")
        pos = (pos + namesize + 3) & ~3
        if pos + size > len(data):
            raise ValueError("truncated cpio entry")
        if name != "TRAILER!!!" and mode & 0o170000 == 0o100000 and Path(name).name.startswith("fstab."):
            if size > 1024 * 1024 or name in found:
                raise ValueError("invalid or duplicate ramdisk fstab")
            found[name] = data[pos:pos + size].decode("utf-8")
        pos = (pos + size + 3) & ~3
    return found


def run(args):
    return subprocess.run([str(x) for x in args], check=True,
                          capture_output=True, timeout=180)


def boot_fstabs(image, unpacker, decompressor):
    """Read actual stock vendor_boot ramdisk using the pinned existing host tools."""
    with tempfile.TemporaryDirectory(prefix="veux-vendorboot-") as tmp:
        root = Path(tmp)
        run([unpacker, "--boot_img", image, "--out", root])
        ramdisks = sorted(p for p in root.glob("vendor_ramdisk*") if p.is_file()
                          and p.name != "vendor_ramdisk_table")
        if not ramdisks:
            raise ValueError("unpack_bootimg did not emit a vendor ramdisk")
        results = {}
        for n, p in enumerate(ramdisks):
            if p.stat().st_size > 128 * 1024**2:
                raise ValueError("oversized stock vendor ramdisk")
            with p.open("rb") as f:
                magic = f.read(6)
            if magic not in (b"070701", b"070702"):
                raw = root / ("decompressed-" + str(n))
                run([decompressor, "decompress", p, raw])
                p = raw
            if p.stat().st_size > 256 * 1024**2:
                raise ValueError("oversized decompressed vendor ramdisk")
            for name, content in parse_newc(p.read_bytes()).items():
                results[str(n) + ":" + name] = content
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--unpack-bootimg", type=Path, required=True)
    parser.add_argument("--magiskboot", type=Path, required=True)
    parser.add_argument("--oplus-plan", type=Path)
    args = parser.parse_args()
    stage, out = args.stage.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    result = {"status": "candidate_only", "flashable": False, "patches": [],
              "ramdisk_fstabs": [], "errors": [],
              "blockers": ["Verify stock kernel supports donor EROFS features",
                           "Verify DTB first-stage mount configuration",
                           "Resolve OPLUS my_* mounts and SELinux contexts",
                           "Rebuild coherent verified-boot metadata; no AVB flags removed"]}
    oplus_plan = None
    if args.oplus_plan:
        oplus_plan = json.loads(args.oplus_plan.read_text())
        if oplus_plan.get("status") not in ("verified_mount_candidate", "verified_embed_candidate"):
            raise ValueError("OPlus plan is not verified")
        result["oplus_plan"] = oplus_plan
    try:
        with mount_image(stage / "base/vendor.img") as root:
            for name in ("fstab.default", "fstab.emmc"):
                path = root / "etc" / name
                if not path.is_file() or path.is_symlink() or path.stat().st_size > 1024 * 1024:
                    raise ValueError("missing or invalid stock vendor " + name)
                result["patches"].append(candidate(path.read_bytes().decode("utf-8"), "vendor-" + name, out, oplus_plan))
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        result["errors"].append("vendor: " + str(exc))
    try:
        files = boot_fstabs(stage / "base/vendor_boot.img", args.unpack_bootimg.resolve(), args.magiskboot.resolve())
        result["ramdisk_fstabs"] = sorted(files)
        for index, (name, content) in enumerate(sorted(files.items())):
            if all(re.search(r"(?m)^\s*" + part + r"\s+/" + part + r"\s+", content) for part in CORE):
                result["patches"].append(candidate(content, "vendor_boot-" + str(index) + "-" + Path(name).name, out, oplus_plan))
        if not files:
            result["blockers"].append("No vendor_boot fstab found; inspect DTB and first-stage init")
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        result["errors"].append("vendor_boot: " + str(exc))
    if result["errors"]:
        result["status"] = "incomplete"
    (out / "mount-patches.json").write_text(json.dumps(result, indent=2) + "\n")
    print("Mount patch candidates:", len(result["patches"]), "status:", result["status"])
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
