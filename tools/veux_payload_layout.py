#!/usr/bin/env python3
"""Read bounded Android full OTA payload metadata, not the operation data.

Wire fields are from AOSP system/update_engine/update_metadata.proto.
"""
import hashlib
import re
import struct
import zipfile

MAX_MANIFEST = 64 * 1024**2
MAX_SIGNATURE = 1024**2


def varint(data, pos):
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(data):
            raise ValueError("truncated protobuf varint")
        byte = data[pos]
        pos += 1
        if shift == 63 and byte > 1:
            raise ValueError("protobuf varint overflow")
        value |= (byte & 127) << shift
        if not byte & 128:
            return value, pos
    raise ValueError("protobuf varint overflow")


def fields(data):
    data = memoryview(data)
    pos = 0
    while pos < len(data):
        tag, pos = varint(data, pos)
        number, wire = tag >> 3, tag & 7
        if not number:
            raise ValueError("invalid protobuf field")
        if wire == 0:
            value, pos = varint(data, pos)
        elif wire in (1, 2, 5):
            if wire == 2:
                length, pos = varint(data, pos)
            else:
                length = 8 if wire == 1 else 4
            if length > len(data) - pos:
                raise ValueError("truncated protobuf field")
            value = data[pos:pos + length]
            pos += length
        else:
            raise ValueError("unsupported protobuf wire type")
        yield number, wire, value


def one(data, number, wire, default=None):
    values = [value for key, kind, value in fields(data)
              if key == number and kind == wire]
    if len(values) > 1:
        raise ValueError("ambiguous singular protobuf field " + str(number))
    return values[0] if values else default


def name(value):
    if value is None:
        raise ValueError("missing partition or group name")
    text = bytes(value).decode("utf-8")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", text) or text in (".", ".."):
        raise ValueError("invalid partition or group name")
    return text


def parse_manifest(manifest):
    partitions = {}
    if one(manifest, 12, 0, 0) != 0 or one(manifest, 16, 0, 0):
        raise ValueError("incremental or partial OTA payload not supported")
    block = one(manifest, 3, 0, 4096)
    if block < 512 or block > 65536 or block & (block - 1):
        raise ValueError("invalid OTA block size")
    for field, wire, value in fields(manifest):
        if field != 13 or wire != 2:
            continue
        part = name(one(value, 1, 2))
        info = one(value, 7, 2)
        if part in partitions or info is None:
            raise ValueError("duplicate or incomplete partition update: " + part)
        size = one(info, 1, 0)
        digest = one(info, 2, 2)
        if size is None or size <= 0 or size % block or digest is None or len(digest) != 32:
            raise ValueError("invalid partition size/hash: " + part)
        partitions[part] = {"bytes": size, "sha256": bytes(digest).hex(),
                            "postinstall": bool(one(value, 2, 0, 0))}
    dynamic = one(manifest, 15, 2)
    if dynamic is None or not partitions:
        raise ValueError("missing partition or dynamic group metadata")
    groups = []
    seen = set()
    group_names = set()
    for field, wire, value in fields(dynamic):
        if field != 1 or wire != 2:
            continue
        group = name(one(value, 1, 2))
        limit = one(value, 2, 0)
        parts = [name(p) for f, w, p in fields(value) if f == 3 and w == 2]
        if group in group_names or not limit or not parts:
            raise ValueError("duplicate or invalid dynamic group")
        if len(set(parts)) != len(parts) or seen.intersection(parts):
            raise ValueError("partition belongs to multiple dynamic groups")
        if any(p not in partitions for p in parts):
            raise ValueError("dynamic group references unknown partition")
        seen.update(parts)
        group_names.add(group)
        used = sum(partitions[p]["bytes"] for p in parts)
        if used > limit:
            raise ValueError("OTA dynamic group size exceeds declared limit")
        groups.append({"name": group, "limit_bytes": limit, "partitions": parts,
                       "declared_image_bytes": used})
    if not groups:
        raise ValueError("no dynamic groups in payload metadata")
    return {"block_size": block, "partitions": partitions, "groups": groups,
            "snapshot_enabled": bool(one(dynamic, 2, 0, 0)),
            "vabc_enabled": bool(one(dynamic, 3, 0, 0)),
            "cow_version": one(dynamic, 5, 0),
            "physical_super_geometry_verified": False}


def read_ota(path):
    with zipfile.ZipFile(path) as archive:
        with archive.open("payload.bin") as stream:
            header = stream.read(24)
            if len(header) != 24:
                raise ValueError("truncated OTA payload header")
            magic, major, length, sig_size = struct.unpack(">4sQQI", header)
            if (magic != b"CrAU" or major != 2 or not 0 < length <= MAX_MANIFEST
                    or sig_size > MAX_SIGNATURE):
                raise ValueError("unsupported or oversized OTA payload metadata")
            manifest = stream.read(length)
            if len(manifest) != length:
                raise ValueError("truncated OTA payload manifest")
            return parse_manifest(manifest)


def verify_images(target, sizes, metadata):
    for part, size in sizes.items():
        pin = metadata["partitions"].get(part)
        image = target / (part + ".img")
        if not pin or size != pin["bytes"] or image.stat().st_size != size:
            raise ValueError("extracted raw image size differs from OTA: " + part)
        with image.open("rb") as f:
            actual = hashlib.file_digest(f, "sha256").hexdigest()
        if actual != pin["sha256"]:
            raise ValueError("extracted raw image SHA-256 differs from OTA: " + part)


def candidate_groups(base, donor, base_sizes, donor_sizes):
    """Model possible group membership; never assert physical slot geometry."""
    replacement = {p: donor_sizes[p] for p in ("system", "system_ext", "product")}
    new_parts = {p: n for p, n in donor_sizes.items() if p.startswith("my_")}
    membership = {p: g["name"] for g in base["groups"] for p in g["partitions"]}
    if any(p not in membership for p in replacement):
        raise ValueError("replacement partition not present in Xiaomi dynamic group")
    groups = []
    core_groups = {membership[p] for p in replacement}
    target = next(iter(core_groups)) if len(core_groups) == 1 else None
    for group in base["groups"]:
        # Preserve all unknown stock logical partitions in the estimate.
        sizes = {p: replacement.get(p, base_sizes.get(p, base["partitions"][p]["bytes"]))
                 for p in group["partitions"]}
        if group["name"] == target:
            if set(new_parts).intersection(membership):
                raise ValueError("donor addition collides with stock partition")
            sizes.update(new_parts)
        used = sum(sizes.values())
        groups.append({"name": group["name"], "limit_bytes": group["limit_bytes"],
                       "candidate_bytes": used, "headroom_bytes": group["limit_bytes"] - used,
                       "partition_bytes": sizes})
    return {"groups": groups, "new_donor_partitions": sorted(new_parts),
            "proposed_donor_group": target,
            "fits_declared_group_sizes": target is not None and all(g["headroom_bytes"] >= 0 for g in groups),
            "physical_super_geometry_verified": False,
            "note": "OTA logical group limits only; physical slots, LP alignment, AVB and mount integration still require validation."}
