#!/usr/bin/env python3
"""Rebuild Xiaomi vendor for the stock kernel while preserving its hardware files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from veux_vendor_space import vendor_limit


NAMES = ('fstab.default', 'fstab.emmc')


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def command(args, allowed=(0,)):
    p = subprocess.run([str(x) for x in args], text=True, capture_output=True, timeout=900,
                       env={**os.environ, 'LC_ALL': 'C'})
    if p.returncode not in allowed:
        raise RuntimeError(f'{args[0]} failed ({p.returncode}): {(p.stdout + p.stderr)[-4000:]}')
    return p.stdout


def file_metadata(path):
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
        raise ValueError('not an independent regular file: ' + str(path))
    return (s.st_ino, s.st_mode, s.st_uid, s.st_gid,
            {x: os.getxattr(path, x, follow_symlinks=False)
             for x in os.listxattr(path, follow_symlinks=False)})


def apply(root, patches, records):
    result = {}
    for name in NAMES:
        path = root / 'etc' / name
        patch = patches / ('vendor-' + name + '.candidate')
        rec = records['vendor-' + name]
        if digest(path) != rec['source_sha256'] or digest(patch) != rec['candidate_sha256']:
            raise ValueError('mount patch hash mismatch: ' + name)
        before = file_metadata(path)
        with path.open('r+b') as f:
            f.write(patch.read_bytes())
            f.truncate()
            f.flush()
            os.fsync(f.fileno())
        if file_metadata(path) != before or digest(path) != rec['candidate_sha256']:
            raise ValueError('file metadata or content changed unexpectedly: ' + name)
        result[name] = before
    return result


def rebuild(stage, reports, output):
    layout = json.loads((reports / 'ota-layout.json').read_text())
    patches = reports / 'mount-patches'
    patch_report = json.loads((patches / 'mount-patches.json').read_text())
    if layout['status'] != 'verified' or not layout['extracted_image_hashes_verified']:
        raise ValueError('OTA verification required')
    if patch_report['status'] != 'candidate_only' or patch_report['errors']:
        raise ValueError('verified mount patch candidates required')
    records = {r['source']: r for r in patch_report['patches']}
    for n, name in enumerate(NAMES):
        for field in ('source_sha256', 'candidate_sha256'):
            if records['vendor-' + name][field] != records[f'vendor_boot-{n}-{name}'][field]:
                raise ValueError('vendor and first-stage ramdisk fstab mismatch: ' + name)
    pin = layout['ota_payload_metadata']['base']['partitions']['vendor']
    source = stage / 'base/vendor.img'
    if source.stat().st_size != pin['bytes'] or digest(source) != pin['sha256']:
        raise ValueError('stock vendor image hash or size mismatch')
    if output.exists():
        raise ValueError('candidate output already exists')
    output.parent.mkdir(parents=True, exist_ok=True)
    limit, initial_headroom = vendor_limit(layout, pin['bytes'])
    if shutil.disk_usage(output.parent).free < limit + 2 * 1024**3:
        raise ValueError('insufficient space for independent candidate')
    from veux_framework_tar import write_tar, expected_tree
    from veux_rebuild_framework import compare, inventory
    from veux_vintf import mount_image
    try:
        with mount_image(source) as root, tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            original = inventory(root)
            edits = {}
            for name in NAMES:
                rel = 'etc/' + name
                data = (patches / ('vendor-' + name + '.candidate')).read_bytes()
                rec = records['vendor-' + name]
                if original[rel]['sha256'] != rec['source_sha256'] or hashlib.sha256(data).hexdigest() != rec['candidate_sha256']:
                    raise ValueError('fstab patch does not match verified input: ' + name)
                edits[rel] = (data, rel)
            expected = expected_tree(original, edits)
            archive = Path(tmp) / 'vendor.tar'
            write_tar(archive, root, expected, edits)
            command(['mkfs.erofs', '-zlz4hc,12', '-C', '4096', '-E', 'legacy-compress,^xattr-name-filter',
                     '--preserve-mtime', '--tar=f', output, archive])
        candidate_bytes = output.stat().st_size
        if candidate_bytes % 4096 or candidate_bytes > limit:
            raise ValueError('Reconstructed vendor exceeds its logical partition budget')
        command(['fsck.erofs', output])
        with mount_image(output) as root:
            compare(expected, inventory(root))
        if digest(source) != pin['sha256']:
            raise ValueError('Original Xiaomi vendor changed')
        return {'status': 'verified_filesystem_candidate', 'flashable': False,
                'filesystem': 'erofs', 'verified_paths': len(expected),
                'bytes': candidate_bytes, 'sha256': digest(output), 'verified_files': list(NAMES),
                'original_sha256': pin['sha256'], 'original_bytes': pin['bytes'],
                'logical_vendor_limit_bytes': limit,
                'logical_group_remaining_bytes': initial_headroom - (candidate_bytes - pin['bytes']),
                'avb_verified': False, 'note': 'Stock vendor contents checked by read-only remount; mount-table edits verified.'}
    except Exception:
        output.unlink(missing_ok=True)
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stage', type=Path)
    p.add_argument('reports', type=Path)
    p.add_argument('output', type=Path)
    a = p.parse_args()
    try:
        result = rebuild(a.stage, a.reports, a.output)
        rc = 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as e:
        result = {'status': 'error', 'flashable': False, 'error': str(e)}
        rc = 1
    (a.reports / 'vendor-rebuild.json').write_text(json.dumps(result, indent=2) + '\n')
    print('Vendor reconstruction:', result['status'], result.get('error', ''))
    return rc


if __name__ == '__main__':
    raise SystemExit(main())
