"""Resolve the legacy vendor VNDK against verified stock and donor APEX packages."""
from pathlib import Path
import re
import zipfile

from veux_payload_layout import one


def requirement(vendor):
    values = set()
    for filename in ('build.prop', 'default.prop', 'etc/build.prop', 'etc/prop.default'):
        path = vendor / filename
        if not path.is_file():
            continue
        if not path.resolve().is_relative_to(vendor.resolve()):
            raise ValueError('Vendor property source escapes partition')
        for line in path.read_text(errors='replace').splitlines():
            key, sep, value = line.strip().partition('=')
            if sep and key in ('ro.vndk.version', 'ro.vendor.vndk.version'):
                if not re.fullmatch(r'[0-9]+', value.strip()):
                    raise ValueError('Unresolved VNDK property in ' + filename)
                values.add(value.strip())
    if len(values) > 1:
        raise ValueError('Conflicting vendor VNDK properties')
    return 'com.android.vndk.v' + values.pop() if values else None


def find_module(root, name):
    matches = []
    apex = root / 'apex'
    for path in sorted(apex.glob('com.android.vndk*.apex')):
        if not path.resolve().is_relative_to(root.resolve()) or path.is_symlink():
            raise ValueError('Unexpected VNDK package path')
        with zipfile.ZipFile(path) as package:
            entry = package.getinfo('apex_manifest.pb')
            if not 0 < entry.file_size <= 1024 * 1024:
                raise ValueError('Invalid APEX manifest size')
            module = bytes(one(package.read(entry), 1, 2, b'')).decode()
        if module == name:
            matches.append(path)
    if len(matches) > 1:
        raise ValueError('Duplicate VNDK APEX module ' + name)
    return matches[0] if matches else None
