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
    try:
        sizes = json.loads((a.stage / "report.json").read_text())["image_sizes"]
        metadata = {}
        for role, archive in (("base", a.base), ("donor", a.donor)):
            metadata[role] = read_ota(archive)
            verify_images(a.stage / role, sizes[role], metadata[role])
        report = {"status": "verified", "ota_payload_metadata": metadata,
                  "ota_group_screen": candidate_groups(metadata["base"], metadata["donor"],
                                                       sizes["base"], sizes["donor"]),
                  "extracted_image_hashes_verified": True, "flashable": False}
        rc = 0
    except (ValueError, OSError, KeyError) as exc:
        report = {"status": "error", "error": str(exc), "extracted_image_hashes_verified": False,
                  "flashable": False}
        rc = 1
    a.out.write_text(json.dumps(report, indent=2) + "\n")
    print("OTA layout and image integrity: " + report["status"])
    return rc


if __name__ == "__main__":
    sys.exit(main())
