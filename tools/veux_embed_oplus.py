"""Verified system-root embedding for donor my_* partitions with bind mount layouts."""
import re
import stat

MY_NAME = re.compile(r'my_[a-z0-9_]+\Z')
REQUIRED_BIND_SOURCES = {
    'vendor/etc/fstab.default', 'vendor/etc/fstab.emmc',
    'vendor_boot/0:first_stage_ramdisk/fstab.default',
    'vendor_boot/0:first_stage_ramdisk/fstab.emmc',
}


def bind_plan(sources, filesystems, mountpoints):
    rows, problems = [], []
    for part, fs in sorted(filesystems.items()):
        expected = [f'/mnt/vendor/{part}', f'/{part}', 'none', 'ro,bind', 'wait,nofail']
        seen, conflicts = set(), []
        for label, text in sources:
            if label not in REQUIRED_BIND_SOURCES:
                continue
            for line in text.splitlines():
                cols = line.split('#', 1)[0].split()
                if len(cols) >= 2 and cols[1] == '/' + part:
                    if cols != expected or label in seen:
                        conflicts.append({'file': label, 'row': cols})
                    else:
                        seen.add(label)
        if not MY_NAME.fullmatch(part) or fs not in ('erofs', 'ext4') or part not in mountpoints or seen != REQUIRED_BIND_SOURCES or conflicts:
            problems.append({'partition': part, 'filesystem': fs,
                             'mountpoint_exists': part in mountpoints,
                             'missing_bind_sources': sorted(REQUIRED_BIND_SOURCES - seen),
                             'conflicts': conflicts})
            continue
        rows.append({'partition': part, 'filesystem': fs, 'donor_bind_row': expected,
                     'sources': sorted(seen), 'target': '/' + part})
    return rows, problems


def embedded_names(plan):
    if plan.get('status') != 'verified_embed_candidate' or plan.get('mode') != 'system_root_embed' or plan.get('problems'):
        raise ValueError('verified OPlus embedding plan required')
    names = [r['partition'] for r in plan['rows']]
    if not names or len(names) != len(set(names)) or set(names) != set(plan['present_partitions']):
        raise ValueError('incomplete OPlus embedding plan')
    for row in plan['rows']:
        part = row['partition']
        if (not MY_NAME.fullmatch(part) or row['filesystem'] not in ('erofs', 'ext4')
                or row['target'] != '/' + part or set(row['sources']) != REQUIRED_BIND_SOURCES
                or row['donor_bind_row'] != [f'/mnt/vendor/{part}', f'/{part}', 'none', 'ro,bind', 'wait,nofail']):
            raise ValueError('invalid OPlus embedding record: ' + part)
    return set(names)


def embed_tree(original, part, mounted):
    if not MY_NAME.fullmatch(part) or part not in original:
        raise ValueError('missing expected root mountpoint: ' + part)
    if not stat.S_ISDIR(original[part]['mode']) or any(p.startswith(part + '/') for p in original):
        raise ValueError('refusing to overwrite nonempty or non-directory mountpoint: ' + part)
    if '.' not in mounted or not stat.S_ISDIR(mounted['.']['mode']):
        raise ValueError('invalid mounted partition root: ' + part)
    # A mounted partition's root inode hides the placeholder root inode. Use
    # the mounted root's labels, mode and ownership, not the empty placeholder.
    result = dict(original)
    for name, metadata in mounted.items():
        if name != '.' and (name.startswith('/') or any(x in ('', '.', '..') for x in name.split('/'))):
            raise ValueError('unsafe mounted partition path: ' + name)
        target = part if name == '.' else part + '/' + name
        if name != '.' and target in result:
            raise ValueError('partition path collision: ' + target)
        entry = dict(metadata)
        if 'link_group' in entry:
            group = entry['link_group']
            if group not in mounted or not stat.S_ISREG(mounted[group]['mode']):
                raise ValueError('invalid mounted hardlink group: ' + name)
            entry['link_group'] = part + '/' + group
        result[target] = entry
    return result


def source_file(root, name, embedded):
    prefix, sep, rest = name.partition('/')
    if prefix in embedded:
        if not sep or not rest:
            raise ValueError('unexpected regular file at embedded root: ' + name)
        return embedded[prefix] / rest
    return root / name


def embedding_credit(group_sizes, names, donor_pins):
    expected = {p for p in group_sizes if MY_NAME.fullmatch(p)}
    if set(names) != expected:
        raise ValueError('embedded partitions do not match verified group membership')
    for p in names:
        if group_sizes[p] != donor_pins[p]['bytes']:
            raise ValueError('embedded source image size mismatch: ' + p)
    return sum(group_sizes[p] for p in names)
