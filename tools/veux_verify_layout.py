#!/usr/bin/env python3
"""Verify partition hashes and OTA dynamic groups separately from proven staging."""
import argparse
import json
from pathlib import Path
import sys
from veux_payload_layout import read_ota, verify_images, candidate_groups


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("base", type=Path)
    p.add_argument("donor", type=Path)
    p.add_argument("stage", type=Path)
    p.add_argument("--out", required=True, type=Path)
    a = p.parse_args()
    report = {"status": "error", "flashable": False, "extracted_image_hashes_verified": False, "roles": {}}
    try:
        sizes = json.loads((a.stage / "report.json").read_text())["image_sizes"]
        metadata = {}
        errors = []
        report["ota_payload_metadata"] = metadata
        for role, archive in (("base", a.base), ("donor", a.donor)):
            try:
                metadata[role] = read_ota(archive)
                verify_images(a.stage / role, sizes[role], metadata[role])
                report["roles"][role] = {"verified": True}
            except (ValueError, OSError, KeyError) as exc:
                report["roles"][role] = {"verified": False, "error": str(exc)}
                errors.append(role + ": " + str(exc))
        report["extracted_image_hashes_verified"] = not errors
        if errors:
            raise ValueError("; ".join(errors))
        report["ota_group_screen"] = candidate_groups(metadata["base"], metadata["donor"], sizes["base"], sizes["donor"])
        if not report["ota_group_screen"]["fits_declared_group_sizes"]:
            raise ValueError("candidate partitions do not fit the known Xiaomi groups")
        report["status"] = "verified"
        rc = 0
    except (ValueError, OSError, KeyError) as exc:
        report["error"] = str(exc)
        rc = 1
    a.out.write_text(json.dumps(report, indent=2) + "\n")
    print("OTA layout and image integrity: " + report["status"])
    return rc


if __name__ == "__main__":
    sys.exit(main())
