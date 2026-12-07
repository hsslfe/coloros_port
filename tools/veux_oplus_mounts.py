#!/usr/bin/env python3
"""Use verified donor hardware images as references; integrate only audited mounts."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

from veux_embed_oplus import bind_plan, embedded_names

CORE_FLAGS = {'wait', 'slotselect', 'logical', 'first_stage_mount'}
AVB_CHAIN = 'avb=vbmeta_system'
MY_NAME = re.compile(r'my_[a-z0-9_]+\Z')
REQUESTED = {'my_bigball', 'my_carrier', 'my_company', 'my_engineering', 'my_heytap',
             'my_manifest', 'my_preload', 'my_product', 'my_region', 'my_stock'}
REFS = ('vendor', 'odm', 'vendor_boot')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fstab_rows(text):
    for line in text.splitlines():
        cols = line.split('#', 1)[0].split()
        if len(cols) == 5 and MY_NAME.fullmatch(cols[1].removeprefix('/')) and cols[1].startswith('/'):
            yield tuple(cols)


def choose_rows(sources, filesystems, mountpoints):
    """Translate only the donor's direct, read-only logical first-stage mounts."""
    rows, problems = [], []
    for part, fs in sorted(filesystems.items()):
        variants = {}
        for label, text in sources:
            for row in fstab_rows(text):
                if row[1] == '/' + part:
                    variants.setdefault(row, []).append(label)
        candidates = []
        for row, labels in variants.items():
            src, mount, kind, options, flags = row
            opts = set(options.split(','))
            mgr = set(flags.split(','))
            avb = {f for f in mgr if f == 'avb' or f.startswith('avb=')}
            # Do not copy donor key paths, block-device paths or unsupported
            # mount flags. Require an exact first-stage logical mount.
            if (src == part and kind == fs and fs in ('erofs', 'ext4')
                    and 'ro' in opts and opts <= {'ro', 'nosuid', 'nodev', 'noexec', 'noatime', 'barrier=1', 'discard'}
                    and CORE_FLAGS <= mgr and len(avb) == 1
                    and mgr <= CORE_FLAGS | avb | {'nofail'}):
                # The new image set must be authenticated by the Xiaomi system
                # AVB chain, NOT the donor's keys. Signing is a separate gate.
                candidate = (part, mount, fs, options, ','.join(
                    ['wait', 'slotselect', AVB_CHAIN, 'logical', 'first_stage_mount'] +
                    (['nofail'] if 'nofail' in mgr else [])))
                candidates.append((candidate, row, labels))
        if part not in mountpoints or not candidates or len({x[0] for x in candidates}) != 1:
            problems.append({'partition': part, 'reason': 'missing mountpoint, unsupported source row or ambiguous semantics',
                             'mountpoint_exists': part in mountpoints,
                             'source_rows': [{'row': list(r), 'sources': l} for r, l in variants.items()]})
            continue
        candidate, _, _ = candidates[0]
        rows.append({'partition': part, 'candidate': list(candidate),
                     'sources': [{'row': list(r), 'files': labels} for _, r, labels in candidates]})
    return rows, problems


def apply_rows(text, plan):
    if plan is None:
        return text
    if plan.get('mode') == 'system_root_embed':
        names = embedded_names(plan)
        if any(len(c) >= 2 and (c[0] in names or c[1].removeprefix('/') in names) for c in (l.split('#', 1)[0].split() for l in text.splitlines())):
            raise ValueError('stock mount conflicts with embedded OPlus directory')
        return text
    if plan['status'] != 'verified_mount_candidate' or plan['problems']:
        raise ValueError('verified OPlus mount plan required')
    rows = plan['rows']
    names = {r['partition'] for r in rows}
    if not names or len(names) != len(rows) or names != set(plan['present_partitions']):
        raise ValueError('incomplete OPlus mount plan')
    current = [l.split('#', 1)[0].split() for l in text.splitlines()]
    if any(len(c) >= 2 and (c[0] in names or c[1].removeprefix('/') in names) for c in current):
        raise ValueError('existing OPlus mount conflicts with candidate')
    product = [c for c in current if len(c) >= 5 and c[:2] == ['product', '/product']]
    if len(product) != 1 or AVB_CHAIN not in product[0][4].split(','):
        raise ValueError('Xiaomi system AVB chain not established')
    additions = []
    for rec in rows:
        part = rec['partition']
        c = rec['candidate']
        if (not MY_NAME.fullmatch(part) or len(c) != 5 or c[:2] != [part, '/' + part]
                or c[2] not in ('erofs', 'ext4')
                or 'ro' not in c[3].split(',')
                or not set(c[3].split(',')) <= {'ro', 'nosuid', 'nodev', 'noexec', 'noatime', 'barrier=1', 'discard'}
                or set(c[4].split(',')) not in (CORE_FLAGS | {AVB_CHAIN}, CORE_FLAGS | {AVB_CHAIN, 'nofail'})):
            raise ValueError('unsafe OPlus candidate mount row: ' + part)
        additions.append(' '.join(c) + '\n')
    out = []
    for line in text.splitlines(keepends=True):
        out.append(line)
        if line.split('#', 1)[0].split()[:2] == ['product', '/product']:
            if not line.endswith('\n'):
                out.append('\n')
            out.append('# veux-port: source-verified OPlus logical mounts; AVB signing pending\n')
            out.extend(additions)
    return ''.join(out)


def read_small(root, rel):
    path = root
    for piece in rel.split('/'):
        path = path / piece
        if path.is_symlink():
            return None
    if not path.is_file() or path.stat().st_size > 16 * 1024**2:
        return None
    return path.read_bytes()


def reference_inventory(root):
    files = {}
    for rel in ('etc/passwd', 'etc/group', 'build.prop', 'etc/build.prop', 'odm/etc/fingerprint/build.default.prop', 'etc/fingerprint/build.default.prop'):
        data = read_small(root, rel)
        if data is not None:
            files[rel] = {'sha256': sha(data), 'bytes': len(data)}
    policy = root / 'etc/selinux'
    if policy.is_dir() and not policy.is_symlink() and not (root / 'etc').is_symlink():
        for file in sorted(policy.iterdir()):
            if file.is_file() and not file.is_symlink():
                rel = file.relative_to(root).as_posix()
                data = read_small(root, rel)
                if data is not None:
                    files[rel] = {'sha256': sha(data), 'bytes': len(data)}
                    if file.name == 'plat_sepolicy_vers.txt':
                        files[rel]['policy_version'] = data.decode('ascii').strip()
    return files


def inspect(stage, archive, layout, tool, unpacker, magiskboot):
    from veux_stage import extract, SOURCES
    from veux_payload_layout import verify_images
    from veux_vintf import mount_image, root_for
    from veux_rebuild_framework import verified_image
    from veux_mount_patch import boot_fstabs
    report = json.loads((stage / 'report.json').read_text())
    if layout['status'] != 'verified' or not layout['extracted_image_hashes_verified']:
        raise ValueError('verified source layout required')
    with archive.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != SOURCES['donor']['sha256']:
            raise ValueError('donor archive hash mismatch')
    metadata = layout['ota_payload_metadata']['donor']
    if not set(REFS) <= set(metadata['partitions']):
        raise ValueError('donor reference partitions missing')
    refs = stage / 'oplus-reference'
    if shutil.disk_usage(stage).free < sum(metadata['partitions'][p]['bytes'] for p in REFS) + 4 * 1024**3:
        raise ValueError('insufficient scratch space for reference extraction')
    sizes = extract(archive, report['donor'], list(REFS), refs, tool)
    verify_images(refs, sizes, metadata)
    sources, inventory = [], {}
    filesystems, mountpoints, imports = {}, set(), {}
    source_pins = {p: metadata['partitions'][p]['sha256'] for p in REFS}
    with ExitStack() as stack:
        for role, directory in (('donor', refs), ('base', stage / 'base')):
            for part in ('vendor', 'odm'):
                image = directory / (part + '.img')
                verified_image(image, layout['ota_payload_metadata'][role]['partitions'][part])
                root = root_for(stack.enter_context(mount_image(image)), part)
                inventory[role + '/' + part] = reference_inventory(root)
                if role == 'donor':
                    for parent, dirs, files in os.walk(root, followlinks=False):
                        dirs[:] = sorted(d for d in dirs if not (Path(parent) / d).is_symlink())
                        for name in sorted(files):
                            if name.startswith('fstab'):
                                rel = (Path(parent) / name).relative_to(root).as_posix()
                                data = read_small(root, rel)
                                if data is not None:
                                    sources.append((part + '/' + rel, data.decode('utf-8', 'strict')))
        for name, value in boot_fstabs(refs / 'vendor_boot.img', unpacker, magiskboot).items():
            sources.append(('vendor_boot/' + name, value))
        system = stage / 'donor/system.img'
        verified_image(system, metadata['partitions']['system'])
        system_root = stack.enter_context(mount_image(system))
        for part in sorted(report['image_sizes']['donor']):
            if not MY_NAME.fullmatch(part):
                continue
            image = stage / 'donor' / (part + '.img')
            verified_image(image, metadata['partitions'][part])
            fs = subprocess.run(['blkid', '-p', '-s', 'TYPE', '-o', 'value', str(image)], check=True, capture_output=True, text=True, timeout=60).stdout.strip()
            filesystems[part] = fs
            path = system_root / part
            if path.is_dir() and not path.is_symlink():
                mountpoints.add(part)
            with mount_image(image) as root:
                data = read_small(root, 'build.prop')
                if data is not None:
                    keys = sorted({l.split('=', 1)[0].strip() for l in data.decode('utf-8', 'strict').splitlines() if '=' in l and not l.lstrip().startswith('#')})
                    imports[part] = {'sha256': sha(data), 'property_keys': keys}
        rows, problems = bind_plan(sources, filesystems, mountpoints)
    # Only metadata, names and hashes are persisted: no account or property values.
    result = {'status': 'verified_embed_candidate' if not problems and rows else 'blocked',
              'mode': 'system_root_embed',
              'flashable': False, 'present_partitions': sorted(filesystems), 'rows': rows,
              'problems': problems, 'missing_requested_partitions': sorted(REQUESTED - set(filesystems)),
              'reference_image_hashes': source_pins, 'reference_files': inventory,
              'source_fstab_hashes': {k: sha(v.encode()) for k, v in sources},
              'property_import_sources': imports, 'avb_signed': False,
              'note': 'Donor vendor/odm/vendor_boot are references only. Donor default/emmc use bind aliases, not first-stage direct mounts. Embed verified my_* trees at their original system-root paths. Internal /mnt/vendor/my_* alias consumers, AVB, compiled SELinux, accounts and property conflicts require separate validation.'}
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('stage', type=Path)
    p.add_argument('archive', type=Path)
    p.add_argument('reports', type=Path)
    p.add_argument('--payload-tool', type=Path, required=True)
    p.add_argument('--unpack-bootimg', type=Path, required=True)
    p.add_argument('--magiskboot', type=Path, required=True)
    a = p.parse_args()
    try:
        result = inspect(a.stage, a.archive, json.loads((a.reports / 'ota-layout.json').read_text()), a.payload_tool.resolve(), a.unpack_bootimg.resolve(), a.magiskboot.resolve())
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as e:
        result = {'status': 'error', 'flashable': False, 'error': str(e)}
    (a.reports / 'oplus-mount-plan.json').write_text(json.dumps(result, indent=2) + '\n')
    print('OPlus mount integration:', result['status'], result.get('error', ''), flush=True)
    for problem in result.get('problems', []):
        print(json.dumps(problem), flush=True)
    return 0 if result['status'] == 'verified_embed_candidate' else 1


if __name__ == '__main__':
    raise SystemExit(main())
