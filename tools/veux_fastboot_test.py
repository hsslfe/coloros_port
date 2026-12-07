"""Package the verified engineering image set for an unlocked Indian veux."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

from veux_rebuild_framework import read_json, verified_image

# Taken from both slots of the matching stock fastboot archive, Actions run 47768840534.
GROUP = 8965324800
SUPER = 9126805504
LOGICAL = ('odm', 'product', 'system', 'system_ext', 'vendor', 'mi_ext')
CORE = ('system', 'system_ext', 'product')
PHYSICAL = ('boot', 'dtbo', 'vendor_boot', 'vbmeta_system', 'vbmeta')
BASE_SHA = '99329fc950287a9ed90555afc42f56a45278ff9feeed50138027f5e5a2032f6f'


def run(*args):
    subprocess.run([str(a) for a in args], check=True)


def checked_sources(stage, candidates, reports):
    if read_json(reports / 'stage.json')['base']['sha256'] != BASE_SHA:
        raise ValueError('This layout is for the OS1.0.9.0.TKCINXM base only')
    layout = read_json(reports / 'ota-layout.json')
    if not layout['extracted_image_hashes_verified'] or layout['status'] != 'verified':
        raise ValueError('Source OTA layout has not been verified')
    framework = read_json(reports / 'framework-rebuild.json')
    vendor = read_json(reports / 'vendor-rebuild.json')
    boot = read_json(reports / 'vendor-boot-rebuild.json')
    vintf = read_json(reports / 'vintf.json')
    if (set(framework['partitions']) != set(CORE) or not vintf['compatible']
            or vintf['status'] != 'pass' or vintf['returncode'] != 0
            or read_json(reports / 'split-policy.json')['status'] != 'compiled'):
        raise ValueError('All three target framework filesystems, VINTF and split policy must pass')
    rebuilt = {**framework['partitions'], 'vendor': vendor}
    if vintf['rebuilt_image_sha256'] != {p: rec['sha256'] for p, rec in rebuilt.items()}:
        raise ValueError('VINTF checked a different image set')
    rebuilt['vendor_boot'] = boot
    sources = {}
    for name in (*LOGICAL, 'vendor_boot', 'boot', 'dtbo'):
        if name in rebuilt:
            path, pin = candidates / (name + '.img'), rebuilt[name]
        else:
            path = stage / 'base' / (name + '.img')
            pin = layout['ota_payload_metadata']['base']['partitions'][name]
        verified_image(path, pin)
        sources[name] = path
    if boot['original_bytes'] != 100663296 or not boot['stock_avb_footer_present']:
        raise ValueError('Unexpected stock vendor_boot partition')
    return sources


def make_layout(sizes, output):
    args = ['lpmake', '--device-size', SUPER, '--alignment', 1048576, '--block-size', 4096,
            '--metadata-size', 65536, '--metadata-slots', 3, '--virtual-ab', '--output', output]
    for slot in ('a', 'b'):
        group = 'qti_dynamic_partitions_' + slot
        args += ['--group', f'{group}:{GROUP}']
        for name in LOGICAL:
            size = sizes[name] if slot == 'a' else 0
            args += ['--partition', f'{name}_{slot}:readonly:{size}:{group}']
    run(*args)


def descriptors(parts):
    args = []
    for name in parts:
        args.extend(['--include_descriptors_from_image', name + '.img'])
    return args


def build_properties(image, part):
    from veux_vintf import mount_image, root_for
    values = {}
    with mount_image(image) as mount:
        root = root_for(mount, part)
        for rel in ('build.prop', 'etc/build.prop'):
            path = root / rel
            if not path.is_file():
                continue
            if not path.resolve().is_relative_to(mount.resolve()) or path.stat().st_size > 1024**2:
                raise ValueError('Invalid partition build properties')
            for line in path.read_text(errors='replace').splitlines():
                key, sep, value = line.strip().partition('=')
                if sep:
                    values[key] = value
    result = []
    for field, suffix in [('os_version', 'version.release'), ('fingerprint', 'fingerprint'),
                          ('security_patch', 'version.security_patch')]:
        keys = [f'ro.{part}.build.{suffix}']
        if part == 'system':
            keys.append('ro.build.' + suffix)
        if part == 'vendor' and field == 'security_patch':
            keys.append('ro.vendor.build.security_patch')
        for key in keys:
            if values.get(key):
                result += ['--prop', f'com.android.build.{part}.{field}:{values[key]}']
                break
    return result


def sign(sources, key):
    # Immutable Xiaomi inputs are only read by avbtool. Sign independent copies of changed images.
    for name, path in sources.items():
        dest = Path(name + '.img')
        if name in (*CORE, 'vendor', 'vendor_boot'):
            shutil.copyfile(path, dest)
        else:
            dest.symlink_to(path)
    signed = ['--algorithm', 'SHA256_RSA2048', '--key', key]
    run('avbtool', 'extract_public_key', '--key', key, '--output', 'engineering.avbpubkey')
    for name in (*CORE, 'vendor'):
        run('avbtool', 'add_hashtree_footer', '--image', name + '.img', '--partition_name', name,
            '--hash_algorithm', 'sha256', '--fec_num_roots', 2, *signed,
            *build_properties(sources[name], name))
    run('avbtool', 'add_hash_footer', '--image', 'vendor_boot.img', '--partition_name', 'vendor_boot',
        '--partition_size', 100663296, '--hash_algorithm', 'sha256', *signed)
    run('avbtool', 'make_vbmeta_image', '--output', 'vbmeta_system.img', *signed,
        '--rollback_index', 1733011200, *descriptors(CORE))
    run('avbtool', 'make_vbmeta_image', '--output', 'vbmeta.img', *signed,
        '--chain_partition', 'vbmeta_system:2:engineering.avbpubkey',
        *descriptors(('boot', 'dtbo', 'vendor_boot', 'vendor', 'odm', 'mi_ext')))
    for name, cap in [('vbmeta', 8192), ('vbmeta_system', 4096)]:
        if Path(name + '.img').stat().st_size > cap:
            raise ValueError(name + ' exceeds the verified Xiaomi OTA image size')
    run('avbtool', 'verify_image', '--image', 'vbmeta_system.img', '--key', key)
    run('avbtool', 'verify_image', '--image', 'vbmeta.img', '--key', key,
        '--expected_chain_partition', 'vbmeta_system:2:engineering.avbpubkey')
    # verify_image can pass even when a descriptor is missing. Require coverage of every image.
    for image, expected in [('vbmeta_system', CORE),
                            ('vbmeta', ('vbmeta_system', 'boot', 'dtbo', 'vendor_boot', 'vendor', 'odm', 'mi_ext'))]:
        info = subprocess.check_output(['avbtool', 'info_image', '--image', image + '.img'], text=True)
        names = [line.split(':', 1)[1].strip() for line in info.splitlines()
                 if line.strip().startswith('Partition Name:')]
        if sorted(names) != sorted(expected):
            raise ValueError(f'{image} descriptors do not cover the intended partition set: {names}')


def archive(output):
    sizes = {name: Path(name + '.img').stat().st_size for name in LOGICAL}
    if sum(sizes.values()) > GROUP:
        raise ValueError(f'Signed logical images exceed the stock group by {sum(sizes.values()) - GROUP} bytes')
    make_layout(sizes, 'allocation-check.img')
    make_layout(dict.fromkeys(LOGICAL, 0), 'super_empty.img')
    Path('android-info.txt').write_text('require board=veux\n')
    tasks = ['version 1'] + ['flash ' + name for name in PHYSICAL]
    tasks += ['reboot fastboot', 'update-super'] + [f'flash {name} {name}.img' for name in LOGICAL]
    tasks += ['if-wipe erase userdata', 'if-wipe erase metadata']
    Path('fastboot-info.txt').write_text('\n'.join(tasks) + '\n')
    manifest = {'target': 'veux', 'base': 'OS1.0.9.0.TKCINXM', 'bootloader': 'unlocked',
                'hardware_tested': False, 'build_type': 'engineering', 'logical_group_headroom': GROUP - sum(sizes.values()),
                'files': {}}
    files = [name + '.img' for name in (*PHYSICAL, *LOGICAL)] + [
        'super_empty.img', 'android-info.txt', 'fastboot-info.txt', 'engineering.avbpubkey']
    with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_STORED, allowZip64=True) as z:
        for name in files:
            with open(name, 'rb') as f:
                manifest['files'][name] = hashlib.file_digest(f, 'sha256').hexdigest()
            z.write(name, name)
        z.writestr('build-info.json', json.dumps(manifest, indent=2) + '\n')
    with zipfile.ZipFile(output) as z:
        if set(z.namelist()) != set(files) | {'build-info.json'}:
            raise ValueError('Unexpected ZIP entries')
        for name in files:
            with z.open(name) as f:
                if hashlib.file_digest(f, 'sha256').hexdigest() != manifest['files'][name]:
                    raise ValueError('Packaged data mismatch for ' + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('stage', 'candidates', 'reports', 'output'):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        raise FileExistsError(output)
    sources = checked_sources(args.stage.resolve(), args.candidates.resolve(), args.reports.resolve())
    cwd = Path.cwd()
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        try:
            os.chdir(tmp)
            key = Path(tmp) / 'engineering.pem'
            # TemporaryDirectory is mode 0700. Only the public key is archived.
            run('openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048', '-out', key)
            sign(sources, key)
            key.unlink()
            archive('candidate.zip')
            os.link('candidate.zip', output)
        finally:
            os.chdir(cwd)


if __name__ == '__main__':
    main()
