# Experimental Xiaomi veux / peux — ColorOS 16

This is an input-validation development branch, **not a working ROM port**.
It targets SM6375 (holi), A/B dynamic partitions, and boot header v3. The
hardware profile is based on the linked Frost BoardConfig, not a measurement
of the stock Xiaomi firmware. Do not modify or flash any partition using this
branch yet.

## Preflight
On Ubuntu, obtain full, authorized OTA ZIPs (not incremental packages):
a device-specific veux/peux base and an Android 16 ColorOS donor. For payload
OTAs, install or locate the upstream-compatible payload-extract binary.
Run from the checkout:
```sh
python3 tools/veux_preflight.py /path/to/base.zip /path/to/donor.zip --payload-tool /path/to/payload-extract > preflight.json
```
Without payload ZIPs, omit --payload-tool. Archives lacking authoritative
metadata fail closed; fastboot TGZ and sparse super-only ZIPs are not yet
supported. The report includes SHA-256 hashes, metadata and partition lists.
Passing is only an input inventory result, not a compatibility guarantee.

## Required engineering before porting
- Implement a Xiaomi-specific extraction path and remove reliance on a base
  my_product/my_manifest and the upstream op8t fallback.
- Compare donor and base VINTF, HALs, linker dependencies, ABI (including
  32-bit support), fstab, init services and SELinux mapping. Do not use
  permissive SELinux as a release workaround.
- Decide how to integrate donor my_* content without exceeding the actual
  Xiaomi super metadata, group and slot limits; preserve encryption.
- Retain matching Xiaomi vendor, odm, boot, vendor_boot, dtbo, and firmware.
  Do not copy OPPO bootloader, modem, trustzone or other firmware.
- Validate boot and vendor interface, then camera, audio, calls, VoLTE,
  Wi-Fi/hotspot, Bluetooth, fingerprint, sensors, charging, suspend,
  graphics, encryption and reboot. Publish only after real device testing.

The original port engine is deliberately blocked on this branch until the
above integration is implemented. The AOSP kernel and device tree are not
changed. Do not use upstream port.sh on Xiaomi inputs.

## Verified-source staging
Download the pinned base and donor ZIPs from rom_sources.json; the donor requires manual verification on its download page. Run on Linux with upstream payload-extract available:

```sh
python3 tools/veux_stage.py /path/to/base.zip /path/to/donor.zip --out /path/to/veux-stage --payload-tool /path/to/payload-extract
python3 -m unittest discover -s tools -p 'test_veux_stage.py'
```

The stage checks the published MD5 values (identity checks, not cryptographic authenticity), records SHA-256 via preflight, extracts only approved partitions, and estimates expanded image sizes against the device tree budget. No flashable images are built. Payload tool syntax follows the upstream engine and requires real archive testing. Do not use stage output directly for flashing.

## Stage 2: read-only compatibility evidence
Run 3 confirmed both OTA identities; see observed-layout-run3.json. Its preliminary budget excluded Xiaomi mi_ext, now staged separately and counted conservatively. The audit mounts only logical filesystem images read-only on an isolated Linux runner and inventories VINTF, init references, SELinux files, selected properties, and exact manifest APK debloat candidates. No packages are removed and no flashable image is built. Actual hardware validation, fstab integration, VINTF matching and repacking remain prerequisites.

## Integrated workflow
The default branch workflow "Veux ColorOS - port pipeline" runs the engineering pipeline on workflow edits or a manual dispatch (with an optional validation-only mode). It runs tool validation, verified archive acquisition/cache, extraction, read-only filesystem audit and compatibility worklist on the same runner. It will deliberately block at the release gate until the real device patches, filesystem reconstruction, super metadata validation and installer are implemented. No dummy flashable package is emitted. Optional secret COLOROS_DONOR_MIRROR_URL accepts a direct HTTPS mirror of the same pinned archive; XIAOMI_BASE_MIRROR_URL is an optional base fallback. Both SHA-256 and MD5 must match. Signed URL errors are not logged verbatim. Separate caches are saved immediately after verification, but the 11.16 GB combined archives exceed the default 10 GB repository cache quota; retention is not guaranteed and no paid settings are changed automatically.

## Renewable ColorOS acquisition

The runner first verifies any cached archive. On a miss, it tries the optional authorized mirror, `COLOROS_DONOR_GATE_URL` (an official OPLUS `/downloadCheck` endpoint, not a signed CDN URL), the legacy direct URL, then the public Daniel Springer OTA catalog filtered to the pinned PJT110 CN release. It never upgrades to a different donor automatically. Official gate redirects are renewed on transfer failure; resumable bytes are retained, and size, MD5 and SHA-256 must match before caching. The catalog may not contain the pinned donor and the vendor may retire an endpoint. A private durable copy of an authorized archive remains the reliable fallback; caches are evictable, not permanent storage. No third-party firmware is published by this workflow. Protocol reference: https://github.com/nirupha/oplus-ota (MIT); catalog documentation: https://roms.danielspringer.at/api/ota.php?format=html&help=1.

The pipeline also invokes the bundled Android checkvintf binary with read-only donor system/product/system_ext and Xiaomi vendor/odm roots. Its static result is saved separately; a pass does not establish runtime HAL or boot compatibility. Kernel, SKU and hardware tests still need real-device evidence.

The pinned donor also has a public exact-release archive listing (`release_archive_page`). The downloader attempts to discover official OTA gate links there automatically, without bypassing a verification page. If the archive returns no gate, the public catalog and configured sources remain available. A gate is never accepted as a substitute for the final pinned SHA-256 and MD5 checks. Availability of the exact release page and its CDN links is unverified until a live run succeeds.

## Android 16 VINTF and APEX validation

Run 9 verified and cached both ROMs and extracted all selected images. Its bundled checkvintf rejected schema 9.0 (libvintf 7.0) and could not resolve the APEX info list; this was not proof of a HAL mismatch. The workflow now attempts to obtain a newer host tool bundle directly from Android CI using Google's pinned fetch_artifact source; availability is not assumed. It invokes apexd_host on read-only candidate partitions before checkvintf and records actual output, distinguishing tool errors from incompatibility. No manifest schema downgrade, fake HAL or permissive SELinux change is applied. If Android CI does not supply the tools, the compatibility check remains blocked. The audit also records fstab entries, APEX package locations, VINTF schema and optional/regex instance fields. Actual device integration and a flashable installer remain unfinished.

The staging code now parses full OTA payload manifests using the AOSP update_metadata.proto wire fields. It compares every extracted raw image to the payload's declared size and SHA-256, records stock dynamic group membership and capacity, and models donor additions without silently dropping existing Xiaomi logical partitions. This is a group-capacity screen, not physical LP metadata validation or permission to flash.

## Build 10 recovery: reliable host-tool provenance

Build 10 restored and verified both ROM caches, extracted the images, and completed the audit. The Google Android CI artifact requests returned HTTP 403; those requests are no longer part of the automatic pipeline. The repository deliberately does not download or execute unknown third-party host binaries. A current Android 16 `otatools.zip` can be built once on an existing Android 16 source build machine:

```
./tools/veux_build_hosttools.sh /path/to/android16 "YOUR_VALID_LUNCH_TARGET" /path/to/output
```

Keep the resulting zip at an authorized HTTPS location. Set repository Actions variable `VEUX_OTATOOLS_SHA256` to the generated digest and secret `VEUX_OTATOOLS_URL` to the authorized HTTPS URL. The workflow verifies the SHA-256 before unpacking or running tools and caches the verified zip independently. If no bundle is configured, the engineering audit still runs and the release stays blocked; a missing tool is not reported as hardware incompatibility. No private cloud account, paid runner, or storage setting is changed automatically.

The new device integration report identifies the actual vendor target FCM, matching donor matrices and referenced donor mount points that are absent from the OTA, rather than treating every newer optional HAL as a missing requirement. The previously proven extraction path is preserved; the new full payload hash/group verification runs independently, so its diagnostics remain available even if the newer parser encounters an unsupported layout. This is not a flashable build.
