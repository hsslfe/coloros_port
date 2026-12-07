"""Encode original inode metadata directly; never extract donor links to a host tree."""
import hashlib
import io
import stat
import tarfile
from veux_embed_oplus import source_file


def pax_time(ns):
    sign = '-' if ns < 0 else ''
    sec, frac = divmod(abs(ns), 10**9)
    return f'{sign}{sec}.{frac:09d}'


def tar_info(name, entry):
    if name != '.' and (name.startswith('/') or any(p in ('', '.', '..') for p in name.split('/'))):
        raise ValueError('unsafe tar path: ' + name)
    ti = tarfile.TarInfo(name)
    ti.mode = stat.S_IMODE(entry['mode'])
    ti.uid, ti.gid = entry['uid'], entry['gid']
    ti.mtime = entry['mtime_ns'] // 10**9
    ti.pax_headers = {'mtime': pax_time(entry['mtime_ns'])}
    # GNU tar PAX xattrs retain raw values (including SELinux NUL and capabilities).
    for key, value in entry['xattrs'].items():
        if not key or any(c in key for c in ('=', '\n', '\x00')):
            raise ValueError('invalid xattr name')
        ti.pax_headers['SCHILY.xattr.' + key] = value.decode('utf-8', 'surrogateescape')
    mode = entry['mode']
    if stat.S_ISDIR(mode):
        ti.type = tarfile.DIRTYPE
    elif stat.S_ISLNK(mode):
        ti.type, ti.linkname = tarfile.SYMTYPE, entry['target']
    elif stat.S_ISREG(mode):
        if entry['link_group'] != name:
            ti.type, ti.linkname = tarfile.LNKTYPE, entry['link_group']
        else:
            ti.type, ti.size = tarfile.REGTYPE, entry['bytes']
    elif stat.S_ISFIFO(mode):
        ti.type = tarfile.FIFOTYPE
    elif stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
        import os
        ti.type = tarfile.CHRTYPE if stat.S_ISCHR(mode) else tarfile.BLKTYPE
        ti.devmajor, ti.devminor = os.major(entry['rdev']), os.minor(entry['rdev'])
    else:
        raise ValueError('unsupported tar entry: ' + name)
    return ti


def expected_tree(original, edits):
    result = dict(original)
    for name, (data, template) in edits.items():
        if template not in original:
            raise ValueError('missing matrix metadata template: ' + template)
        old = original[template]
        if not stat.S_ISREG(old['mode']) or old['links'] != 1:
            raise ValueError('matrix metadata template must be an independent regular file')
        if name in original and name != template:
            raise ValueError('unexpected replacement: ' + name)
        entry = dict(old, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), link_group=name)
        result[name] = entry
    return result


def write_tar(path, root, expected, edits, embedded=None):
    embedded = embedded or {}
    # Insertion order is the original pre-order walk; append new independent XMLs.
    written = set()
    with tarfile.open(path, 'x', format=tarfile.PAX_FORMAT, encoding='utf-8', errors='surrogateescape') as archive:
        for name, entry in expected.items():
            ti = tar_info(name, entry)
            if ti.islnk() and ti.linkname not in written:
                raise ValueError('hardlink target not emitted before link: ' + name)
            if name in edits:
                if not ti.isreg():
                    raise ValueError('matrix edit is not a regular file: ' + name)
                archive.addfile(ti, io.BytesIO(edits[name][0]))
            elif ti.isreg():
                with source_file(root, name, embedded).open('rb') as source:
                    archive.addfile(ti, source)
            else:
                archive.addfile(ti)
            written.add(name)
