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
from veux_framework_tar import expected_tree, write_tar
from veux_matrix_labels import matrix_label
from veux_embed_oplus import embedded_names, embed_tree, embedding_credit

MATRIX_PARTS = ('system', 'product')
PARTS = (*MATRIX_PARTS, 'system_ext')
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
        try:
            inspect_entry(path, name)
        except OSError as exc:
            if exc.filename is None:
                exc.filename = str(path)
            raise

    def inspect_entry(path, name):
        s = path.lstat()
        item = {'mode': s.st_mode, 'uid': s.st_uid, 'gid': s.st_gid,
                'mtime_ns': s.st_mtime_ns, 'xattrs': attrs(path)}
        if stat.S_ISREG(s.st_mode):
            item.update(sha256=digest(path), bytes=s.st_size, links=s.st_nlink,
                        link_group=links.setdefault((s.st_dev, s.st_ino), name))
        elif stat.S_ISLNK(s.st_mode):
            if s.st_nlink != 1:
                raise ValueError('unsupported multiply-linked symlink: ' + name)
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
            details = []
            for key in ('mode', 'uid', 'gid', 'mtime_ns', 'bytes', 'links'):
                if key in fields:
                    x, y = entry.get(key), actual[name].get(key)
                    if key == 'mode' and isinstance(x, int) and isinstance(y, int):
                        x, y = oct(x), oct(y)
                    details.append(f'{key}: expected={x} actual={y}')
            if 'xattrs' in fields:
                details.append('xattr names: expected=' + str(sorted(entry['xattrs'])) + ' actual=' + str(sorted(actual[name]['xattrs'])))
            raise ValueError('filesystem content/metadata mismatch: ' + name + ' (' + ', '.join(fields) + ')' + ('; ' + '; '.join(details) if details else ''))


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


def group_budget(layout, vendor, embedded=()):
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
    if embedded:
        other -= embedding_credit(sizes, embedded, layout['ota_payload_metadata']['donor']['partitions'])
    budget = g['limit_bytes'] - other - RESERVE
    if budget <= 0:
        raise ValueError('no logical group room for framework images')
    return budget, other, g['limit_bytes']


def plan_matrices(root, stock, part, record, patches, contexts):
    if record['partition'] != part or record['file'] != part + '-' + OEM or record['source'] != 'base/' + part + '/etc/vintf/' + STOCK[part]:
        raise ValueError('unexpected OEM patch plan')
    directory = root / 'etc/vintf'
    if (root / 'etc').is_symlink() or directory.is_symlink() or not directory.is_dir():
        raise ValueError('unsafe VINTF directory')
    original = checked_file(stock, 'etc/vintf/' + STOCK[part])
    checked_bytes(original, record['source_sha256'])
    peer = checked_file(root, 'etc/vintf/' + PEERS[part])
    prefix = '/' + part + '/etc/vintf/'
    metadata, label_report = matrix_label(contexts, prefix + PEERS[part], prefix + OEM,
                                          attrs(peer), attrs(original))
    pstat = peer.stat()
    if stat.S_IMODE(pstat.st_mode) != 0o644 or pstat.st_uid != original.stat().st_uid:
        raise ValueError('unexpected donor VINTF XML owner/mode: ' + str((pstat.st_uid, pstat.st_gid, oct(pstat.st_mode))))
    label_report.update(partition=part, uid=pstat.st_uid, gid=pstat.st_gid, mode='0644')
    print('New matrix label: ' + json.dumps(label_report, sort_keys=True), flush=True)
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
    return edits, fragment, target, peer, metadata, label_report


def apply_matrices(root, stock, part, record, patches, contexts):
    # Retained for unit-testing the verified matrix plan and old writable-tree path.
    edits, fragment, target, peer, metadata, _ = plan_matrices(root, stock, part, record, patches, contexts)
    directory = target.parent
    pstat = peer.stat()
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


def collect_contexts(stage, layout):
    from veux_vintf import mount_image, root_for
    # Static file contexts from the same five source partitions as checkvintf.
    # Runtime APEX-generated contexts and compiled policy still require validation.
    definitions = (
        ('donor', 'system', 'plat', True),
        ('donor', 'system_ext', 'system_ext', False),
        ('donor', 'product', 'product', False),
        ('base', 'vendor', 'vendor', True),
        ('base', 'odm', 'odm', False),
    )
    contexts, sources = [], []
    for role, part, prefix, required in definitions:
        image = stage / role / (part + '.img')
        verified_image(image, layout['ota_payload_metadata'][role]['partitions'][part])
        with mount_image(image) as mounted:
            root = root_for(mounted, part)
            relative = 'etc/selinux/' + prefix + '_file_contexts'
            path = root / relative
            if not path.exists() and not path.is_symlink() and not required:
                continue
            path = checked_file(root, relative)
            data = path.read_bytes()
            if not data or len(data) > 16 * 1024**2 or b'\x00' in data:
                raise ValueError('invalid text file contexts: ' + part)
            contexts.append(data)
            sources.append({'partition': role + '/' + part, 'path': relative,
                            'sha256': hashlib.sha256(data).hexdigest()})
    return contexts, sources


def rebuild(stage, reports, candidates):
    from veux_vintf import mount_image, root_for
    layout = read_json(reports / 'ota-layout.json')
    vendor = read_json(reports / 'vendor-rebuild.json')
    check = read_json(reports / 'vintf-oem-candidate.json')
    if check['status'] != 'pass' or check['compatible'] is not True or check['returncode'] != 0:
        raise ValueError('real VINTF patch validation required before rebuilding')
    records = {r['partition']: r for r in check['oem_matrix_candidate']}
    if len(check['oem_matrix_candidate']) != len(MATRIX_PARTS) or set(records) != set(MATRIX_PARTS):
        raise ValueError('unexpected validated matrix partition set')
    embed_plan = read_json(reports / 'oplus-mount-plan.json')
    my_parts = embedded_names(embed_plan)
    budget, other, limit = group_budget(layout, vendor, my_parts)
    verified_image(candidates / 'vendor.img', vendor)
    outputs = [candidates / (part + '.img') for part in PARTS]
    if any(p.exists() or p.is_symlink() for p in outputs):
        raise ValueError('framework output already exists')
    # Record the original system_ext features before converting it to the stock kernel format.
    system_ext = stage / 'donor/system_ext.img'
    verified_image(system_ext, layout['ota_payload_metadata']['donor']['partitions']['system_ext'])
    profile = {'system_ext': command(['dump.erofs', '-s', system_ext]),
               'compression': 'compact LZ4, 4096-byte physical clusters',
               'stock_boot_sha256': '27686a2a9b701eebd45497a038977c6cc77e855a3c43820421b6d7e7f0d573a4',
               'kernel_config_run': 47769717761}
    (reports / 'erofs-target.json').write_text(json.dumps(profile, indent=2) + '\n')
    contexts, context_sources = collect_contexts(stage, layout)
    label_evidence = {'context_sources': context_sources, 'matrices': []}
    label_report_path = reports / 'framework-labels.json'
    label_report_path.write_text(json.dumps(label_evidence, indent=2) + '\n')
    result, merged = {}, {}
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
                embedded = {}
                if part == 'system':
                    for my in sorted(my_parts):
                        image = stage / 'donor' / (my + '.img')
                        verified_image(image, pins['donor']['partitions'][my])
                        root_image = stack.enter_context(mount_image(image))
                        tree = inventory(root_image)
                        before = embed_tree(before, my, tree)
                        embedded[my] = root_image
                        merged[my] = {'source_sha256': pins['donor']['partitions'][my]['sha256'], 'paths': len(tree), 'target': '/' + my}
                        print('Embedding verified ' + my + ': ' + str(len(tree)) + ' paths', flush=True)
                # Direct tar import preserves source inode metadata that an ext4
                # staging tree cannot represent (e.g. non-0777 symlink modes).
                logical = sum(x.get('bytes', 0) for name, x in before.items()
                              if x.get('link_group') == name)
                overhead = sum(8192 + sum(len(v) for v in x['xattrs'].values())
                               for x in before.values())
                if shutil.disk_usage(candidates).free < logical + overhead + budget + 1024**3:
                    raise ValueError('insufficient scratch space for ' + part)
                tmp = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=part + '-tar-', dir=candidates)))
                root = root_for(original, part)
                if 'adb_keys' in before:
                    print(part + ' adb_keys source mode: ' + oct(before['adb_keys']['mode']), flush=True)
                data_edits = {}
                expected = before
                if part in MATRIX_PARTS:
                    planned, fragment, target, peer, metadata, label_report = plan_matrices(
                        root, stock, part, records[part], reports / 'oem-matrix-patches', contexts)
                    label_evidence['matrices'].append(label_report)
                    label_report_path.write_text(json.dumps(label_evidence, indent=2) + '\n')
                    for path, data in planned.values():
                        rel = path.relative_to(original).as_posix()
                        data_edits[rel] = (data, rel)
                    data_edits[target.relative_to(original).as_posix()] = (
                        fragment, peer.relative_to(original).as_posix())
                    expected = expected_tree(before, data_edits)
                    expected[target.relative_to(original).as_posix()]['xattrs'] = metadata
                if part == 'system_ext':
                    from veux_vndk import requirement, find_module
                    vendor_root = root_for(stack.enter_context(mount_image(candidates / 'vendor.img')), 'vendor')
                    required = requirement(vendor_root)
                    profile['vendor_vndk_module'] = required
                    if required:
                        donor_sys = root_for(stack.enter_context(mount_image(stage / 'donor/system.img')), 'system')
                        if not (find_module(root, required) or find_module(donor_sys, required)):
                            stock_sys = root_for(stack.enter_context(mount_image(stage / 'base/system.img')), 'system')
                            package = find_module(stock, required) or find_module(stock_sys, required)
                            if package is None:
                                raise ValueError('Stock VNDK APEX missing: ' + required)
                            peer = find_module(root, 'com.android.vndk.v34')
                            if peer is None:
                                raise ValueError('Missing donor VNDK package metadata template')
                            rel = (peer.parent / (required + '.apex')).relative_to(original).as_posix()
                            data_edits[rel] = (package.read_bytes(), peer.relative_to(original).as_posix())
                            expected = expected_tree(before, data_edits)
                            profile['restored_stock_vndk'] = {'module': required, 'sha256': digest(package)}
                    (reports / 'erofs-target.json').write_text(json.dumps(profile, indent=2) + '\n')
                edits = {Path(name).name: expected[name]['sha256'] for name in data_edits}
                archive = tmp / 'source.tar'
                write_tar(archive, original, expected, data_edits, embedded)
                print(part + ' tar archive prepared; building EROFS', flush=True)
                command(['mkfs.erofs', '-zlz4hc,12', '-C', '4096',
                         '-E', '^xattr-name-filter',
                         '--preserve-mtime', '--tar=f', output, archive])
                size = output.stat().st_size
                if size % 4096 or size + sum(x['bytes'] for x in result.values()) > budget:
                    raise ValueError(f'{part} is {size} bytes; cumulative framework size '
                                     f'{size + sum(x["bytes"] for x in result.values())}; '
                                     f'available framework budget {budget} bytes')
                command(['fsck.erofs', output])
                with mount_image(output) as mounted:
                    compare(expected, inventory(mounted))
                if part == 'system':
                    for my in embedded:
                        verified_image(stage / 'donor' / (my + '.img'), pins['donor']['partitions'][my])
                result[part] = {'bytes': size, 'sha256': digest(output), 'verified_paths': len(expected),
                                'original_sha256': pins['donor']['partitions'][part]['sha256'],
                                'edited_matrix_hashes': edits, 'metadata_verified': True, 'rebuild_method': 'direct_pax_tar',
                                'filesystem': command(['dump.erofs', '-s', output])[-4000:]}
            verified_image(source, pins['donor']['partitions'][part])
            verified_image(base, pins['base']['partitions'][part])
        verified_image(candidates / 'vendor.img', vendor)
        remaining = limit - other - sum(x['bytes'] for x in result.values())
        if remaining < RESERVE:
            raise ValueError('insufficient logical group reserve')
        return {'status': 'verified_framework_filesystems', 'flashable': False,
                'partitions': result, 'embedded_oplus_partitions': merged,
                'standalone_oplus_partitions': [], 'logical_group_remaining_bytes': remaining,
                'physical_super_geometry_verified': False, 'kernel_erofs_verified': False,
                'avb_verified': False, 'note': 'Rebuilt EROFS images including all source-verified my_* trees verified by remount; internal bind alias, policy and property compatibility still require integration.'}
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
