#!/usr/bin/env python3
"""Rebuild verified ColorOS EROFS candidates; never sign or flash them."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

PARTS = ('system', 'product')
OEM = 'compatibility_matrix.veux_oem.xml'
LEGACY = ('compatibility_matrix.5.xml', 'compatibility_matrix.7.xml')
STOCK = {'system': 'compatibility_matrix.device.xml', 'product': 'compatibility_matrix.xml'}
PEERS = {'system': 'compatibility_matrix.device.xml', 'product': 'manifest/vendor.qti.qvirt-service.xml'}
RESERVE = 8 * 1024**2


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def checked_file(root, relative):
    path = root
    for component in relative.split('/'):
        if component in ('', '.', '..'):
            raise ValueError('unsafe file path: ' + relative)
        path = path / component
        if path.is_symlink():
            raise ValueError('symlink in matrix path: ' + relative)
    if not path.is_file() or path.stat().st_nlink != 1:
        raise ValueError('expected independent regular file: ' + relative)
    return path


def attrs(path):
    return {x: os.getxattr(path, x, follow_symlinks=False)
            for x in sorted(os.listxattr(path, follow_symlinks=False))}


def inventory(root):
    result, links = {}, {}
    def visit(path, name):
        s = path.lstat()
        item = {'mode': s.st_mode, 'uid': s.st_uid, 'gid': s.st_gid,
                'mtime_ns': s.st_mtime_ns, 'xattrs': attrs(path)}
        if stat.S_ISREG(s.st_mode):
            item.update(sha256=digest(path), bytes=s.st_size, links=s.st_nlink,
                        link_group=links.setdefault((s.st_dev, s.st_ino), name))
        elif stat.S_ISLNK(s.st_mode):
            item['target'] = os.readlink(path)
        elif stat.S_ISCHR(s.st_mode) or stat.S_ISBLK(s.st_mode):
            item['rdev'] = s.st_rdev
        elif not (stat.S_ISDIR(s.st_mode) or stat.S_ISFIFO(s.st_mode)):
            raise ValueError('unsupported filesystem entry: ' + name)
        result[name] = item
        if stat.S_ISDIR(s.st_mode):
            for child in sorted(path.iterdir(), key=lambda p: p.name):
                visit(child, child.name if name == '.' else name + '/' + child.name)
    visit(root, '.')
    return result


def compare(expected, actual):
    if set(expected) != set(actual):
        raise ValueError('filesystem path mismatch: ' + str(sorted(set(expected) ^ set(actual))[:10]))
    for name, entry in expected.items():
        if entry != actual[name]:
            fields = sorted(k for k in set(entry) | set(actual[name]) if entry.get(k) != actual[name].get(k))
            raise ValueError('filesystem content/metadata mismatch: ' + name + ' (' + ', '.join(fields) + ')')


def read_json(path):
    return json.loads(path.read_text())


def checked_bytes(path, sha):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha:
        raise ValueError('matrix hash mismatch: ' + path.name)
    return data


def verified_image(path, pin):
    if path.is_symlink() or path.stat().st_size != pin['bytes'] or digest(path) != pin['sha256']:
        raise ValueError('image integrity mismatch: ' + path.name)


def group_budget(layout, vendor):
    screen = layout['ota_group_screen']
    if layout['status'] != 'verified' or not layout['extracted_image_hashes_verified'] or not screen['fits_declared_group_sizes']:
        raise ValueError('verified OTA layout required')
    if vendor['status'] != 'verified_filesystem_candidate':
        raise ValueError('verified reconstructed vendor required')
    groups = [g for g in screen['groups'] if all(p in g['partition_bytes'] for p in (*PARTS, 'vendor'))]
    if len(groups) != 1:
        raise ValueError('candidate partitions must share a verified logical group')
    g = groups[0]
    sizes = g['partition_bytes']
    used = sum(sizes.values())
    if used != g['candidate_bytes'] or g['limit_bytes'] - used != g['headroom_bytes'] or sizes['vendor'] != vendor['original_bytes']:
        raise ValueError('inconsistent logical group accounting')
    other = used - sum(sizes[p] for p in (*PARTS, 'vendor')) + vendor['bytes']
    budget = g['limit_bytes'] - other - RESERVE
    if budget <= 0:
        raise ValueError('no logical group room for framework images')
    return budget, other, g['limit_bytes']


def apply_matrices(root, stock, part, record, patches):
    if record['partition'] != part or record['file'] != part + '-' + OEM or record['source'] != 'base/' + part + '/etc/vintf/' + STOCK[part]:
        raise ValueError('unexpected OEM patch plan')
    directory = root / 'etc/vintf'
    if (root / 'etc').is_symlink() or directory.is_symlink() or not directory.is_dir():
        raise ValueError('unsafe VINTF directory')
    original = checked_file(stock, 'etc/vintf/' + STOCK[part])
    checked_bytes(original, record['source_sha256'])
    peer = checked_file(root, 'etc/vintf/' + PEERS[part])
    metadata = attrs(peer)
    label = metadata.get('security.selinux')
    if not label or label != attrs(original).get('security.selinux') or set(metadata) != {'security.selinux'}:
        raise ValueError('new matrix requires matching stock and donor SELinux labels')
    pstat = peer.stat()
    sstat = original.stat()
    if (pstat.st_uid, pstat.st_gid) != (sstat.st_uid, sstat.st_gid) or stat.S_IMODE(pstat.st_mode) != 0o644 or stat.S_IMODE(sstat.st_mode) != 0o644:
        raise ValueError('stock and donor matrix ownership/permissions differ')
    legacy = record['legacy_platform_candidates']
    if sorted(r['file'] for r in legacy) != (list(LEGACY) if part == 'system' else []):
        raise ValueError('unexpected platform matrix edits')
    edits = {}
    for rec in legacy:
        name = rec['file']
        target = checked_file(root, 'etc/vintf/' + name)
        checked_bytes(checked_file(stock, 'etc/vintf/' + name), rec['stock_sha256'])
        checked_bytes(target, rec['donor_sha256'])
        edits[name] = (target, checked_bytes(checked_file(patches, part + '-' + name), rec['candidate_sha256']))
    fragment = checked_bytes(checked_file(patches, record['file']), record['fragment_sha256'])
    target = directory / OEM
    if target.exists() or target.is_symlink():
        raise ValueError('OEM matrix already exists')
    parent_stat = directory.stat()
    # Restore metadata after writes, and compare the full expected tree later.
    for name, (path, data) in edits.items():
        before = path.stat()
        with path.open('r+b') as f:
            f.write(data)
            f.truncate()
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    with target.open('xb') as f:
        f.write(fragment)
    os.chown(target, pstat.st_uid, pstat.st_gid)
    os.chmod(target, stat.S_IMODE(pstat.st_mode))
    for key, value in metadata.items():
        os.setxattr(target, key, value, follow_symlinks=False)
    os.utime(target, ns=(pstat.st_atime_ns, pstat.st_mtime_ns))
    os.utime(directory, ns=(parent_stat.st_atime_ns, parent_stat.st_mtime_ns))
    created = target.stat()
    if (created.st_uid, created.st_gid, created.st_mode, created.st_mtime_ns, created.st_nlink) != (pstat.st_uid, pstat.st_gid, pstat.st_mode, pstat.st_mtime_ns, 1) or attrs(target) != metadata:
        raise ValueError('new matrix metadata verification failed')
    return {**{name: hashlib.sha256(data).hexdigest() for name, (_, data) in edits.items()},
            OEM: hashlib.sha256(fragment).hexdigest()}


def command(args):
    p = subprocess.run([str(x) for x in args], text=True, capture_output=True, timeout=2400,
                       env={**os.environ, 'LC_ALL': 'C'})
    if p.returncode:
        raise RuntimeError(f'{args[0]} failed ({p.returncode}): {(p.stdout + p.stderr)[-4000:]}')
    return p.stdout


def rebuild(stage, reports, candidates):
    from veux_vintf import mount_image, root_for
    layout = read_json(reports / 'ota-layout.json')
    vendor = read_json(reports / 'vendor-rebuild.json')
    check = read_json(reports / 'vintf-oem-candidate.json')
    if check['status'] != 'pass' or check['compatible'] is not True or check['returncode'] != 0:
        raise ValueError('real VINTF patch validation required before rebuilding')
    records = {r['partition']: r for r in check['oem_matrix_candidate']}
    if len(check['oem_matrix_candidate']) != len(PARTS) or set(records) != set(PARTS):
        raise ValueError('unexpected validated matrix partition set')
    budget, other, limit = group_budget(layout, vendor)
    verified_image(candidates / 'vendor.img', vendor)
    outputs = [candidates / (part + '.img') for part in PARTS]
    if any(p.exists() or p.is_symlink() for p in outputs):
        raise ValueError('framework output already exists')
    result = {}
    try:
        for part, output in zip(PARTS, outputs):
            source = stage / 'donor' / (part + '.img')
            base = stage / 'base' / (part + '.img')
            pins = layout['ota_payload_metadata']
            verified_image(source, pins['donor']['partitions'][part])
            verified_image(base, pins['base']['partitions'][part])
            with ExitStack() as stack:
                original = stack.enter_context(mount_image(source))
                stock = root_for(stack.enter_context(mount_image(base)), part)
                before = inventory(original)
                logical = sum(x.get('bytes', 0) for x in before.values())
                if shutil.disk_usage(candidates).free < logical + budget + 1024**3:
                    raise ValueError('insufficient scratch space for ' + part)
                tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=part + '-tree-', dir=candidates)))
                command(['rsync', '-aHAX', '--numeric-ids', '--one-file-system', str(original) + '/', str(tmp) + '/'])
                compare(before, inventory(tmp))
                root = root_for(tmp, part)
                prefix = root.relative_to(tmp)
                edits = apply_matrices(root, stock, part, records[part], reports / 'oem-matrix-patches')
                expected = dict(before)
                patched = inventory(tmp)
                for name, sha in edits.items():
                    rel = (prefix / 'etc/vintf' / name).as_posix()
                    if patched[rel]['sha256'] != sha:
                        raise ValueError('patched XML hash mismatch: ' + rel)
                    if name != OEM:
                        old = dict(expected[rel])
                        old.update(sha256=sha, bytes=patched[rel]['bytes'])
                        expected[rel] = old
                    else:
                        expected[rel] = patched[rel]
                compare(expected, patched)
                # Conservative LZ4-family candidate. Kernel feature support is a separate gate.
                command(['mkfs.erofs', '-zlz4hc,12', '-C', '65536', '--preserve-mtime', output, tmp])
                size = output.stat().st_size
                if size % 4096 or size + sum(x['bytes'] for x in result.values()) > budget:
                    raise ValueError('rebuilt framework exceeds verified logical group budget')
                command(['fsck.erofs', output])
                with mount_image(output) as mounted:
                    compare(expected, inventory(mounted))
                result[part] = {'bytes': size, 'sha256': digest(output), 'verified_paths': len(expected),
                                'original_sha256': pins['donor']['partitions'][part]['sha256'],
                                'edited_matrix_hashes': edits, 'metadata_verified': True,
                                'filesystem': command(['dump.erofs', '-s', output])[-4000:]}
            verified_image(source, pins['donor']['partitions'][part])
            verified_image(base, pins['base']['partitions'][part])
        verified_image(candidates / 'vendor.img', vendor)
        remaining = limit - other - sum(x['bytes'] for x in result.values())
        if remaining < RESERVE:
            raise ValueError('insufficient logical group reserve')
        return {'status': 'verified_framework_filesystems', 'flashable': False,
                'partitions': result, 'logical_group_remaining_bytes': remaining,
                'physical_super_geometry_verified': False, 'kernel_erofs_verified': False,
                'avb_verified': False, 'note': 'Rebuilt EROFS images verified by remount; run VINTF on these actual images next.'}
    except Exception:
        for output in outputs:
            output.unlink(missing_ok=True)
        raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stage', type=Path)
    p.add_argument('reports', type=Path)
    p.add_argument('candidates', type=Path)
    a = p.parse_args()
    try:
        result = rebuild(a.stage, a.reports, a.candidates)
        rc = 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as e:
        result = {'status': 'error', 'flashable': False, 'error': str(e)}
        rc = 1
    (a.reports / 'framework-rebuild.json').write_text(json.dumps(result, indent=2) + '\n')
    print('Framework reconstruction:', result['status'], result.get('error', ''))
    return rc


if __name__ == '__main__':
    raise SystemExit(main())
