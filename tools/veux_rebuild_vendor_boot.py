#!/usr/bin/env python3
"""Reconstruct a source-verified vendor_boot candidate; never flash or sign it."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import stat
import struct
import subprocess

NAMES = ('first_stage_ramdisk/fstab.default', 'first_stage_ramdisk/fstab.emmc')
MAX_RAW = 256 * 1024**2


def sha(data):
    return hashlib.sha256(data).hexdigest()


def align(n, page):
    return (n + page - 1) // page * page


def padded(data, page):
    return data + bytes(align(len(data), page) - len(data))


def patch_cpio(raw, edits):
    if len(raw) > MAX_RAW:
        raise ValueError('ramdisk exceeds size limit')
    pos, out, found, trailers = 0, bytearray(), set(), 0
    while pos < len(raw):
        if raw[pos] == 0:
            end = pos
            while end < len(raw) and raw[end] == 0:
                end += 1
            out.extend(raw[pos:end])
            pos = end
            continue
        start = pos
        header = bytearray(raw[pos:pos + 110])
        if len(header) != 110 or header[:6] not in (b'070701', b'070702'):
            raise ValueError('unsupported newc archive')
        fields = [int(header[6 + i * 8:14 + i * 8], 16) for i in range(13)]
        mode, nlink, size, namesize, crc = fields[1], fields[4], fields[6], fields[11], fields[12]
        pos += 110
        if not 0 < namesize <= 4096 or pos + namesize > len(raw) or raw[pos + namesize - 1] != 0:
            raise ValueError('invalid cpio name')
        name = raw[pos:pos + namesize - 1].decode('utf-8', 'strict')
        pos = align(pos + namesize, 4)
        body = raw[pos:pos + size]
        end = align(pos + size, 4)
        if len(body) != size or end > len(raw):
            raise ValueError('truncated cpio data')
        if header[:6] == b'070702' and sum(body) & 0xffffffff != crc:
            raise ValueError('cpio CRC mismatch')
        if name == 'TRAILER!!!':
            if size:
                raise ValueError('invalid cpio trailer')
            trailers += 1
        key = name.removeprefix('./')
        if key in edits:
            old, new = edits[key]
            if key in found or not stat.S_ISREG(mode) or nlink != 1 or body != old:
                raise ValueError('unexpected stock fstab entry: ' + name)
            found.add(key)
            header[54:62] = f'{len(new):08x}'.encode()
            if header[:6] == b'070702':
                header[102:110] = f'{sum(new) & 0xffffffff:08x}'.encode()
            out.extend(header)
            out.extend(raw[start + 110:pos])
            out.extend(padded(new, 4))
        else:
            out.extend(raw[start:end])
        pos = end
    if not trailers:
        raise ValueError('missing cpio trailer')
    return bytes(out), found


def codec(data):
    if data[:6] in (b'070701', b'070702'):
        return 'raw'
    if data.startswith(b'\x1f\x8b'):
        return 'gzip'
    if data.startswith(b'\x02\x21\x4c\x18'):
        return 'lz4_legacy'
    if data.startswith(b'\x04\x22\x4d\x18'):
        return 'lz4_frame'
    raise ValueError('unsupported vendor ramdisk compression')


def lz4(data, args):
    p = subprocess.run(['lz4', '-q', *args, '-', '-'], input=data,
                       capture_output=True, check=True, timeout=180)
    return p.stdout


def decompress(data, kind):
    if kind == 'raw':
        return data
    raw = gzip.decompress(data) if kind == 'gzip' else lz4(data, ['-d'])
    if len(raw) > MAX_RAW:
        raise ValueError('decompressed ramdisk exceeds limit')
    return raw


def compress(raw, kind):
    if kind == 'raw':
        return raw
    if kind == 'gzip':
        return gzip.compress(raw, compresslevel=9, mtime=0)
    return lz4(raw, ['-9', '-l'] if kind == 'lz4_legacy' else ['-9'])


def parse(data):
    if len(data) < 2128 or data[:8] != b'VNDRBOOT':
        raise ValueError('not a vendor boot image')
    version, page = struct.unpack_from('<II', data, 8)
    size = struct.unpack_from('<I', data, 24)[0]
    header_size, dtb_size = struct.unpack_from('<II', data, 2096)
    if version not in (3, 4) or page not in (2048, 4096, 8192, 16384) or header_size != (2112 if version == 3 else 2128):
        raise ValueError('unsupported vendor boot header')
    table_size, count, entry_size, config_size = struct.unpack_from('<IIII', data, 2112) if version == 4 else (0, 0, 0, 0)
    if version == 4 and (not count or count > 128 or entry_size != 108 or table_size != count * entry_size):
        raise ValueError('unsupported vendor ramdisk table')
    pos = align(header_size, page)
    if any(data[header_size:pos]):
        raise ValueError('nonzero header padding')
    def section(n):
        nonlocal pos
        end = pos + align(n, page)
        if end > len(data) or any(data[pos + n:end]):
            raise ValueError('invalid vendor boot section or padding')
        result = data[pos:pos + n]
        pos = end
        return result
    ramdisk, dtb, table, config = (section(n) for n in (size, dtb_size, table_size, config_size))
    fragments = []
    if version == 4:
        offset = 0
        for i in range(count):
            entry = table[i * entry_size:(i + 1) * entry_size]
            n, start = struct.unpack_from('<II', entry)
            if start != offset or not n or start + n > size:
                raise ValueError('noncontiguous vendor ramdisk fragments')
            fragments.append((entry, ramdisk[start:start + n]))
            offset += n
        if offset != size:
            raise ValueError('unaccounted vendor ramdisk bytes')
    else:
        fragments = [(b'', ramdisk)]
    footer = False
    if data[-64:-60] == b'AVBf':
        _, major, _, original, vbmeta_offset, vbmeta_size, _ = struct.unpack('>4sIIQQQ28s', data[-64:])
        if major != 1 or not pos <= original <= vbmeta_offset or vbmeta_offset + vbmeta_size > len(data) - 64 or data[vbmeta_offset:vbmeta_offset + 4] != b'AVB0':
            raise ValueError('invalid stock AVB footer')
        if any(data[pos:vbmeta_offset]) or any(data[vbmeta_offset + vbmeta_size:-64]):
            raise ValueError('unaccounted stock AVB padding')
        footer = True
    elif any(data[pos:]):
        raise ValueError('unexpected vendor boot trailing data')
    return {'version': version, 'page': page, 'header': data[:align(header_size, page)],
            'fragments': fragments, 'dtb': dtb, 'bootconfig': config, 'stock_avb_footer': footer}


def rebuild(data, edits, dtb=None):
    src = parse(data)
    if dtb is not None:
        if len(dtb) != len(src["dtb"]):
            raise ValueError("DTB length changed")
        src["dtb"] = dtb
    fragments, found, records, offset = [], set(), [], 0
    table = bytearray()
    for entry, compressed in src['fragments']:
        kind = codec(compressed)
        raw = decompress(compressed, kind)
        patched, names = patch_cpio(raw, edits)
        if names & found:
            raise ValueError('fstab occurs in multiple ramdisk fragments')
        found |= names
        new = compress(patched, kind) if names else compressed
        if codec(new) != kind or decompress(new, kind) != patched:
            raise ValueError('ramdisk compression roundtrip mismatch')
        if entry:
            table.extend(struct.pack('<II', len(new), offset) + entry[8:])
        offset += len(new)
        fragments.append(new)
        records.append({'codec': kind, 'original_sha256': sha(compressed), 'candidate_sha256': sha(new),
                        'patched_fstabs': sorted(names), 'raw_sha256': sha(patched)})
    if found != set(edits):
        raise ValueError('missing stock fstabs: ' + str(sorted(set(edits) - found)))
    header = bytearray(src['header'])
    struct.pack_into('<I', header, 24, offset)
    image = bytes(header) + b''.join(padded(x, src['page']) for x in (b''.join(fragments), src['dtb'], bytes(table), src['bootconfig']))
    if len(image) > len(data):
        raise ValueError('unsigned candidate exceeds original partition image size')
    actual = parse(image)
    if actual['header'] != header or actual['dtb'] != src['dtb'] or actual['bootconfig'] != src['bootconfig'] or actual['stock_avb_footer']:
        raise ValueError('candidate header/DTB/bootconfig mismatch')
    if [e[8:] for e, _ in actual['fragments']] != [e[8:] for e, _ in src['fragments']] or [x for _, x in actual['fragments']] != fragments:
        raise ValueError('candidate ramdisk table mismatch')
    return image, {'status': 'verified_vendor_boot_candidate', 'flashable': False, 'avb_verified': False,
                   'stock_avb_footer_present': src['stock_avb_footer'], 'header_version': src['version'],
                   'page_size': src['page'], 'dtb_sha256': sha(src['dtb']), 'bootconfig_sha256': sha(src['bootconfig']),
                   'fragments': records, 'bytes': len(image), 'sha256': sha(image), 'original_bytes': len(data),
                   'original_sha256': sha(data), 'note': 'Unsigned intermediate; original AVB hash/signature is invalid after editing.'}


def main():
    from veux_rebuild_framework import verified_image, read_json
    from veux_mount_patch import rewrite
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stage', type=Path)
    p.add_argument('reports', type=Path)
    p.add_argument('candidates', type=Path)
    a = p.parse_args()
    output = a.candidates / 'vendor_boot.img'
    report = a.reports / 'vendor-boot-rebuild.json'
    try:
        if output.exists() or output.is_symlink():
            raise ValueError('candidate already exists')
        layout = read_json(a.reports / 'ota-layout.json')
        if layout['status'] != 'verified' or not layout['extracted_image_hashes_verified']:
            raise ValueError('source image verification required')
        patches = a.reports / 'mount-patches'
        plan = read_json(patches / 'mount-patches.json')
        if plan['status'] != 'candidate_only' or plan['errors']:
            raise ValueError('validated mount patch plan required')
        records = {x['source']: x for x in plan['patches']}
        if len(records) != len(plan['patches']):
            raise ValueError('duplicate mount patch records')
        source = a.stage / 'base/vendor_boot.img'
        verified_image(source, layout['ota_payload_metadata']['base']['partitions']['vendor_boot'])
        data = source.read_bytes()
        from veux_dtb_mounts import check_images, patch_vendor_trees
        from veux_mount_patch import EROFS_PARTITIONS
        dtbo = a.stage / 'base/dtbo.img'
        verified_image(dtbo, layout['ota_payload_metadata']['base']['partitions']['dtbo'])
        original_dtb = parse(data)['dtb']
        dtb = patch_vendor_trees(original_dtb, EROFS_PARTITIONS)
        dt_report = check_images({'vendor_boot': dtb, 'dtbo': dtbo.read_bytes()}, EROFS_PARTITIONS)
        # Locate exact stock files, then reproduce the previously validated patch.
        from veux_mount_patch import parse_newc
        originals = {}
        for _, fragment in parse(data)['fragments']:
            for name, text in parse_newc(decompress(fragment, codec(fragment))).items():
                name = name.removeprefix('./')
                if name in originals:
                    raise ValueError('duplicate stock fstab: ' + name)
                originals[name] = text
        edits = {}
        for i, name in enumerate(NAMES):
            old = originals[name]
            new, _ = rewrite(old, plan.get('oplus_plan'))
            label = f'vendor_boot-{i}-{Path(name).name}'
            rec = records[label]
            if sha(old.encode()) != rec['source_sha256'] or sha(new.encode()) != rec['candidate_sha256'] or (patches / (label + '.candidate')).read_bytes() != new.encode():
                raise ValueError('mount patch provenance mismatch: ' + name)
            edits[name] = (old.encode(), new.encode())
        image, result = rebuild(data, edits, dtb)
        result['original_dtb_sha256'] = sha(original_dtb)
        result['dt_mounts'] = dt_report
        verified_image(source, layout['ota_payload_metadata']['base']['partitions']['vendor_boot'])
        with output.open('xb') as f:
            f.write(image)
        verified_image(output, result)
        rc = 0
    except (OSError, ValueError, KeyError, RuntimeError, struct.error, subprocess.SubprocessError) as exc:
        result = {'status': 'error', 'flashable': False, 'error': str(exc)}
        rc = 1
    report.write_text(json.dumps(result, indent=2) + '\n')
    print('Vendor boot reconstruction:', result['status'], result.get('error', ''))
    return rc


if __name__ == '__main__':
    raise SystemExit(main())
