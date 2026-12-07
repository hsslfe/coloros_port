"""Restore only the two stock, level-scoped HAL declarations identified by run 17."""
import hashlib
import xml.etree.ElementTree as ET

# Preserve the stock FCM levels, formats, version ranges and instances. Never
# replace an entire donor platform matrix or alter a vendor manifest.
SPECS = (
    ('5', 'android.hardware.memtrack', 'hidl', 'IMemtrack', 'default', ('1.0',)),
    ('7', 'android.hardware.vibrator', 'aidl', 'IVibrator', 'vibratorfeature', ('1-2',)),
)


def matrix(path, level):
    if not path.is_file() or path.is_symlink():
        raise ValueError('Missing or invalid matrix: ' + str(path))
    root = ET.parse(path).getroot()
    if (root.tag != 'compatibility-matrix' or root.get('type') != 'framework'
            or root.get('level') != level):
        raise ValueError('Unexpected platform matrix: ' + str(path))
    return root


def has_instance(hal, name, fmt, interface, instance):
    return (hal.findtext('name') == name and hal.get('format') == fmt
            and any(i.findtext('name') == interface and instance in
                    [n.text for n in i.findall('instance')]
                    for i in hal.findall('interface')))


def legacy_matrices(stock, donor, vendor):
    manifest = ET.parse(vendor / 'etc/vintf/manifest.xml').getroot()
    if manifest.tag != 'manifest' or manifest.get('type') != 'device' or manifest.get('target-level') != '5':
        raise ValueError('Legacy declarations apply only to the verified Xiaomi FCM 5 device')
    replacements = {}
    reports = []
    for level, name, fmt, interface, instance, versions in SPECS:
        filename = 'compatibility_matrix.' + level + '.xml'
        source = stock / 'etc/vintf' / filename
        target = donor / 'etc/vintf' / filename
        original = matrix(source, level)
        candidate = matrix(target, level)
        matching = [h for h in original.findall('hal')
                    if has_instance(h, name, fmt, interface, instance)]
        if len(matching) != 1:
            raise ValueError('Missing or ambiguous stock declaration: ' + name + '/' + instance)
        hal = matching[0]
        if (hal.get('optional') != 'true' or tuple(v.text for v in hal.findall('version')) != versions
                or len(hal.findall('interface')) != 1
                or [i.text for i in hal.findall('interface/instance')] != [instance]
                or hal.findall('interface/regex-instance') or hal.findall('fqname')):
            raise ValueError('Stock declaration differs from audited run 17: ' + name + '/' + instance)
        if any(has_instance(h, name, fmt, interface, instance) for h in candidate.findall('hal')):
            raise ValueError('Donor already declares instance: ' + name + '/' + instance)
        candidate.append(hal)
        ET.indent(candidate)
        data = ET.tostring(candidate, encoding='utf-8', xml_declaration=True) + b'\n'
        replacements[filename] = data
        reports.append({'file': filename, 'level': level, 'name': name, 'format': fmt,
                        'interface': interface, 'instance': instance, 'versions': list(versions),
                        'stock_sha256': hashlib.sha256(source.read_bytes()).hexdigest(),
                        'donor_sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                        'candidate_sha256': hashlib.sha256(data).hexdigest(),
                        'runtime_verified': False})
    return replacements, reports
