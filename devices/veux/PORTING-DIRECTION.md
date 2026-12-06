# Porting direction after run 11

Run 11 (47700020034) verified both source ROMs, extracted the selected images, and passed read-only audits. The independent payload checker rejected metadata before checking image hashes. It now records minor version, partial-update state, and actual operations instead of assuming any nonzero minor version makes all partitions unusable. Selected images must have self-contained operations and match their declared SHA-256; incomplete Xiaomi group geometry remains a blocker.

## Cross-OEM reference

[ColorOS on Xiaomi Pad 6: PORTING-GUIDE](https://github.com/Stefan-Atanasov/pipa-cos17-port/blob/main/PORTING-GUIDE.md) documents a working non-OPPO port using an Android-version-matched LineageOS-family device base, keeping donor system and my_* together, preserving filesystem labels, applying reproducible patches and rebuilding super. Its device-specific patches are not automatically applicable to SM6375. [Android update_engine](https://android.googlesource.com/platform/system/update_engine/+/main) documents payload operations and version semantics.

The existing Xiaomi base archive identifies Android 13, but its vendor properties actually report Android 11 / SDK 30, FCM 5. ColorOS system is Android 16 / SDK 36. Run 11 also confirms Xiaomi vendor/etc/fstab.default specifies ext4 for system, system_ext and product, whereas all three donor images are EROFS. It mounts MIUI-specific overlays from mi_ext and product/pangu; these must be assessed before first boot. Preserve hardware vendor/odm, kernel/firmware pairing, encryption and secure policy. Do not copy donor hardware firmware, downgrade manifest schemas or invent my_company/my_preload/my_reserve partitions. Inspect vendor_boot/DTB first-stage mount definitions and actual EROFS kernel support before applying filesystem changes. A known-working Android 16 Veux/Peux base (prefer the user's own tested Frost build or a verified public equivalent) should be evaluated as a device-side alternative, not silently substituted for the pinned ROM. An existing December 2026 OxygenOS 16 Veux/Peux port is publicly listed at https://mi.fiime.cn/FiimePlan/655.html; its availability and claims are not independently verified. Use only authorized accessible sources for comparison. Do not flash a package for another model.

## First integration priorities

1. Get a matched device-side Android 16 vendor, odm, boot, vendor_boot and dtbo reference, with exact version/hash and matching Xiaomi firmware; compare against stock. Retain both current ROM caches.
2. Determine the real first-stage fstab locations and prepare filesystem/mount changes with exact patch assertions. Keep device HAL libraries, permissions and SELinux contexts. Resolve OPPO my_* mounts; distinguish actual images from optional exported paths.
3. Establish host tooling for EROFS extraction/rebuild (including labels), boot image inspection, SELinux and dynamic partition metadata. Reuse trusted tools rather than assume download access.
4. Apply device-specific patches as ordered, tested steps, and construct a validated candidate super and experimental installer. Keep physical device testing separate from offline packaging. Never mark an untested port stable.

This is a direction and evidence record, not a completed port.
