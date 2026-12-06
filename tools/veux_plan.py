#!/usr/bin/env python3
"""Generate a compatibility worklist, not a flashable image or VINTF certification."""
import argparse
import json
from pathlib import Path

def collect(audit, labels, kind):
    result = set()
    for label in labels:
        for xml in audit["partitions"].get(label, {}).get("vintf", []):
            if xml.get("type") != kind:
                continue
            for hal in xml.get("hals", []):
                if hal.get("name"):
                    result.add(hal["name"])
    return result

def plan(stage, audit):
    partitions = audit["partitions"]
    base = [p for p in partitions if p in ("base/vendor", "base/odm")]
    donor = [p for p in partitions if p.startswith("donor/")]
    base_hals = collect(audit, base, "manifest")
    donor_matrix = collect(audit, donor, "compatibility-matrix")
    missing = sorted(donor_matrix - base_hals)
    candidates = [{"partition": label, **app} for label in donor
                  for app in partitions[label].get("apk_candidates", [])]
    references = [{"partition": label, **ref} for label in sorted(partitions)
                  for ref in partitions[label].get("init_partition_references", [])]
    layout = stage["layout_screen"]
    remaining = layout["tree_dynamic_group_limit_bytes"] - layout["all_candidate_bytes"]
    issues = ["Device-specific boot/fstab integration not implemented",
              "VINTF instance/version/FCM and linker ABI compatibility not validated",
              "SELinux and filesystem metadata integration not implemented",
              "Debloat dependency review and filesystem repacking not implemented",
              "Actual stock super slot/group metadata and recovery installer not validated"]
    if audit.get("errors"):
        issues.append("Filesystem inspection incomplete")
    if not base_hals:
        issues.append("No Xiaomi vendor/ODM HAL manifest names detected")
    if not donor_matrix:
        issues.append("No donor compatibility matrix HAL names detected")
    if remaining < 0:
        issues.append("Candidate raw image sizes exceed device tree group limit")
    return {"flashable": False, "compatibility_verified": False,
            "base_vendor_hal_names": sorted(base_hals),
            "donor_matrix_hal_names": sorted(donor_matrix),
            "matrix_names_not_seen_in_base_vendor": missing,
            "hal_note": "Name-only triage; optional, versioned, framework-provided and regex instances require checkvintf review.",
            "mount_references": references,
            "debloat_candidates": candidates,
            "candidate_apk_bytes_not_reclaimed_size": sum(x["apk_bytes"] for x in candidates),
            "raw_image_budget_remaining_bytes": remaining,
            "release_blockers": issues}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage", type=Path)
    p.add_argument("audit", type=Path)
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    result = plan(json.loads(a.stage.read_text()), json.loads(a.audit.read_text()))
    a.out.write_text(json.dumps(result, indent=2) + "\n")
    print("Compatibility worklist generated. No ROM is flashable.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
