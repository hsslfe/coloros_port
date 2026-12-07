# Run 24: OPlus bind mount evidence and revised embedding

Run 24 (47759004134) verified extraction, the source checks, EROFS roundtrip preflight and the preliminary VINTF candidate. The new direct-mount approach failed because all eight available OPlus images use EROFS, and donor default/emmc vendor and vendor_boot fstab files consistently use /mnt/vendor/my_* to /my_* read-only bind mounts. The separate fstab.at.qcom direct rows do not establish the normal boot configuration. All eight system-root placeholders exist. Source diagnostics show that donor vendor's policy version is 34.0 while Xiaomi vendor's is 30.0. Copying the donor policy wholesale is unsafe.

Revised implementation: verify all four donor bind tables, reject conflicting or missing source rows, then embed the actual mounted donor my_* filesystems into the original system-root placeholders. Preserve every file, extended attribute, UID/GID, timestamp, link, and the mounted root metadata. Do not create direct OPlus first-stage rows; preserve Xiaomi core mounts. Credit the original my_* partition sizes only when every matching source partition is included, and remount/reverify the complete resulting EROFS tree. The six helper tests were executed locally. The complete rebuild and actual source trees must pass CI.

Remaining blockers include donor /mnt/vendor/my_* alias consumers, missing my_company and my_preload contents (and my_reserve reference), policy version mappings and compilation, account/property/service/library adaptation, kernel EROFS capability, real physical super geometry, AVB, fastboot scripts and runtime tests. Do not treat the build as flashable until these are resolved. No speculative performance properties or permissive policy.

References:
- https://source.android.com/docs/core/ota/dynamic_partitions/implement
- https://source.android.com/docs/security/features/selinux/build
- https://android.googlesource.com/platform/system/extras/+/HEAD/partition_tools/README.md
- https://github.com/KeremBuilds84/How-to-port-aosp-based-rom (community guide, generic reference)
- https://github.com/palazik/HyperOS_OnePlus (reverse-direction community port, reference only)
