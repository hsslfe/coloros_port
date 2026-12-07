"""Collect donor package identities without authorizing any removal."""
import re


def package_record(badging, relative, size):
    line = next((s for s in badging.splitlines() if s.startswith('package: ')), '')
    match = re.search(r"\bname='([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*)'", line)
    if not match:
        raise ValueError('aapt did not identify a package')
    split = re.search(r"\bsplit='([^']+)'", line)
    shared = re.search(r"\bsharedUserId='([^']+)'", line)
    return {'package': match.group(1), 'path': relative, 'apk_bytes': size,
            'privileged_path': 'priv-app' in relative.split('/'),
            'split': split.group(1) if split else None,
            'reported_shared_uid': shared.group(1) if shared else None,
            'uses_libraries': sorted(set(re.findall(
                r"^uses-library(?:-not-required)?:'([^']+)'", badging, re.M))),
            'requires_dependency_review': True}


def candidate(record, allowlist):
    # This is a report-only candidate, not a deletion authorization.
    return (record['package'] in allowlist and not record['privileged_path']
            and not record['split'] and not record['reported_shared_uid'])
