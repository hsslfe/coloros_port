"""Compile the split policy selected by Android init for the mixed veux image set."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from veux_vintf import mount_image, root_for


def policy_file(root, relative, required=False):
    path = root / relative
    if not path.resolve().is_relative_to(root.resolve()):
        raise ValueError(f"Policy path escapes image: {relative}")
    if not path.is_file():
        if required or path.is_symlink():
            raise ValueError(f"Missing policy input: {relative}")
        return None
    return path


def compile_policy(stage, candidates, compiler, evidence):
    images = {
        'system': candidates / 'system.img',
        'system_ext': stage / 'donor/system_ext.img',
        'product': candidates / 'product.img',
        'vendor': candidates / 'vendor.img',
        'odm': stage / 'base/odm.img',
    }
    with ExitStack() as mounts:
        roots = {part: root_for(mounts.enter_context(mount_image(path)), part)
                 for part, path in images.items()}
        policy = {part: root / 'etc/selinux' for part, root in roots.items()}
        for part, path in policy.items():
            if not path.resolve().is_relative_to(roots[part].resolve()):
                raise ValueError(f"SELinux directory escapes {part}")
        version = policy_file(policy['vendor'], 'plat_sepolicy_vers.txt', True).read_text().strip()
        if not re.fullmatch(r'(?:[0-9]{2}\.[0-9]+|[0-9]{6})', version):
            raise ValueError('Unexpected vendor policy mapping version')
        genfs_file = policy_file(policy['vendor'], 'genfs_labels_version.txt')
        genfs = genfs_file.read_text().strip() if genfs_file else '202404'
        if not re.fullmatch(r'[0-9]{6}', genfs):
            raise ValueError('Invalid genfs label version')
        mapping = 'mapping/' + version
        inputs = [
            ('system', 'plat_sepolicy.cil', True), ('system', mapping + '.cil', True),
            ('system', mapping + '.compat.cil', False),
            ('system_ext', 'system_ext_sepolicy.cil', False),
            ('system_ext', mapping + '.cil', False), ('system_ext', mapping + '.compat.cil', False),
            ('product', 'product_sepolicy.cil', False), ('product', mapping + '.cil', False),
            ('vendor', 'plat_pub_versioned.cil', True), ('vendor', 'vendor_sepolicy.cil', True),
            ('odm', 'odm_sepolicy.cil', False), ('system', f'plat_sepolicy_genfs_{genfs}.cil', False),
        ]
        paths = []
        evidence.update(mapping_version=version, genfs_version=genfs, inputs={})
        for part, name, required in inputs:
            path = policy_file(policy[part], name, required)
            if path:
                evidence['inputs'][part + '/' + name] = hashlib.sha256(path.read_bytes()).hexdigest()
                paths.append(str(path))
        with tempfile.TemporaryDirectory() as scratch:
            result = subprocess.run([compiler, '-m', '-M', 'true', '-G', '-N', '-c', '30',
                                     '-o', scratch + '/policy', '-f', '/dev/null', *paths],
                                    capture_output=True, text=True, timeout=300)
            evidence['diagnostic'] = result.stderr[-16000:]
            result.check_returncode()
            if not (Path(scratch) / 'policy').stat().st_size:
                raise ValueError('Compiler produced empty policy')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', type=Path)
    parser.add_argument('candidates', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--compiler', default='secilc')
    args = parser.parse_args()
    evidence = {'status': 'failed', 'scope': 'Host compilation of split policy, binary version 30'}
    try:
        compile_policy(args.stage, args.candidates, args.compiler, evidence)
        evidence['status'] = 'compiled'
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        evidence['error'] = str(error)
    args.report.write_text(json.dumps(evidence, indent=2) + '\n')
    print(evidence.get('diagnostic', ''), evidence.get('error', ''))
    raise SystemExit(evidence['status'] != 'compiled')
