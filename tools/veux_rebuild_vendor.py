#!/usr/bin/env python3
"""Rebuild an offline EXT4 vendor candidate; never flash or sign it."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from veux_vendor_space import ext4_info, prepare_writable, vendor_limit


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


@contextmanager
def mount_ext4(image, writable):
    with tempfile.TemporaryDirectory(prefix='veux-rebuild-') as tmp:
        opts = 'loop,nodev,nosuid,noexec,noatime,' + ('rw' if writable else 'ro,noload')
        command(['mount', '-t', 'ext4', '-o', opts, image, tmp])
        try:
            yield Path(tmp)
        finally:
            command(['umount', tmp])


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
    shutil.copyfile(source, output)
    try:
        candidate_bytes = prepare_writable(output, pin['bytes'], limit, command)
        with mount_ext4(output, True) as root:
            metadata = apply(root, patches, records)
        command(['e2fsck', '-f', '-n', output])
        # Editing stock shared blocks requires temporary free space. Reclaim that
        # space in the private copy before allocating its AVB hashtree and FEC.
        command(['resize2fs', '-M', output])
        block, count, _ = ext4_info(command(['dumpe2fs', '-h', output]))
        candidate_bytes = block * count
        if candidate_bytes > limit or output.stat().st_size < candidate_bytes or candidate_bytes % 4096:
            raise ValueError('invalid minimized vendor geometry')
        with output.open('r+b') as f:
            f.truncate(candidate_bytes)
        command(['e2fsck', '-f', '-n', output])
        with mount_ext4(output, False) as root:
            for name in NAMES:
                p = root / 'etc' / name
                if file_metadata(p) != metadata[name] or digest(p) != records['vendor-' + name]['candidate_sha256']:
                    raise ValueError('remount verification failed: ' + name)
        if (output.stat().st_size != candidate_bytes or candidate_bytes > limit
                or digest(source) != pin['sha256']):
            raise ValueError('candidate size or original stock integrity changed')
        return {'status': 'verified_filesystem_candidate', 'flashable': False,
                'bytes': output.stat().st_size, 'sha256': digest(output),
                'original_sha256': pin['sha256'], 'verified_files': list(NAMES),
                'original_bytes': pin['bytes'], 'logical_vendor_limit_bytes': limit,
                'logical_group_remaining_bytes': initial_headroom - (candidate_bytes - pin['bytes']),
                'physical_super_geometry_verified': False,
                'avb_verified': False, 'vendor_boot_rebuilt': False,
                'note': 'EXT4 checked and patched files verified after remount; original AVB metadata is no longer valid. Not for flashing.'}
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
