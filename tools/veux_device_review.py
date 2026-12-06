#!/usr/bin/env python3
"""Turn actual staging/audit output into an evidence-based device integration plan."""
import argparse
import json
from pathlib import Path
import re

HW = ("base/vendor", "base/odm")
FRAMEWORK = ("donor/system", "donor/system_ext", "donor/product")


def review(stage, audit, host=None, vintf=None):
    parts = audit["partitions"]
    targets = sorted({str(x["target_level"]) for p in HW
                      for x in parts.get(p, {}).get("vintf", [])
                      if x.get("type") == "manifest" and x.get("target_level") is not None})
    matrices = [{"partition": p, "path": x["path"], "level": str(x.get("level")),
                 "schema": x.get("schema_version"), "hal_count": len(x.get("hals", []))}
                for p in FRAMEWORK for x in parts.get(p, {}).get("vintf", [])
                if x.get("type") == "compatibility-matrix"]
    matching = [x for x in matrices if x["level"] in targets]
    available = set(stage["image_sizes"]["donor"])
    present_in_ota = set(stage.get("donor", {}).get("partitions", []))
    refs = {}
    for p, item in parts.items():
        if not p.startswith("donor/"):
            continue
        for ref in item.get("init_partition_references", []):
            for mount in set(re.findall(r"(?<![\w])/(my_[a-z_]+)(?:/|\b)", ref["text"])):
                refs.setdefault(mount, []).append({"partition": p, **ref})
    fstab_mounts = set()
    for p in HW:
        for row in parts.get(p, {}).get("fstab_entries", []):
            fstab_mounts.add(row["mount_point"])
    mount_plan = []
    for mount, uses in sorted(refs.items()):
        mount_plan.append({"name": mount, "staged_donor_image": mount in available,
                           "listed_in_donor_ota": mount in present_in_ota,
                           "stock_vendor_fstab_mount_observed": "/" + mount in fstab_mounts,
                           "references": uses,
                           "action": ("review early mount integration and SELinux labeling"
                                      if mount in available else
                                      "trace whether the reference is optional; do not invent an image")})
    api = {}
    for p, item in sorted(parts.items()):
        for key, value in item.get("properties", {}).items():
            if key.endswith(":ro.product.first_api_level"):
                api[p + ":" + key] = value
    findings = []
    if len(targets) != 1:
        findings.append("Missing or ambiguous Xiaomi vendor target FCM")
    elif not matching:
        findings.append("No exact donor framework matrix found for Xiaomi target FCM")
    elif all(x["hal_count"] == 0 for x in matching):
        findings.append("Exact donor FCM matrix declares no HAL entries; review its complete XML and Android FCM semantics, not just the level number")
    absent = [x["name"] for x in mount_plan if not x["listed_in_donor_ota"]]
    if absent:
        findings.append("Donor init references partitions absent from the donor OTA: " + ", ".join(absent))
    if host is None or host.get("status") != "acquired":
        findings.append("Modern pinned Android host tools are unavailable")
    if not vintf or vintf.get("status") != "pass":
        findings.append("Full Android VINTF compatibility is not established")
    if audit.get("errors"):
        findings.append("Filesystem audit incomplete")
    return {"flashable": False, "release_ready": False, "target_fcm": targets,
            "matching_donor_matrices": matching, "first_api_properties": api,
            "mount_integration": mount_plan, "findings": findings,
            "note": "Evidence and worklist only; no schema downgrade, fabricated HAL, dummy partition, or release approval."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("reports", type=Path)
    a = p.parse_args()
    def load(name, optional=False):
        path = a.reports / name
        return json.loads(path.read_text()) if not optional or path.is_file() else None
    result = review(load("stage.json"), load("compatibility.json"),
                    load("hosttools.json", True), load("vintf.json", True))
    (a.reports / "device-integration.json").write_text(json.dumps(result, indent=2) + "\n")
    for item in result["findings"]:
        print(item)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
