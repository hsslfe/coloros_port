#!/usr/bin/env python3
"""Fail early if the runner's EROFS tool loses Android inode metadata."""
import hashlib
import stat
from pathlib import Path
import tempfile
from veux_framework_tar import write_tar
from veux_rebuild_framework import command, compare, inventory
from veux_vintf import mount_image


def main():
    with tempfile.TemporaryDirectory(prefix='veux-erofs-preflight-') as tmp:
        root = Path(tmp)
        src = root / 'source'
        src.mkdir()
        data = b'EROFS metadata preflight\n' * 4096
        (src / 'a').write_bytes(data)
        label = {'security.selinux': b'u:object_r:system_file:s0\x00'}
        def meta(mode, **kw):
            return dict(mode=mode, uid=1000, gid=2000,
                        mtime_ns=1700000000123456789, xattrs=dict(label), **kw)
        a = meta(stat.S_IFREG | 0o640, bytes=len(data), links=2,
                 link_group='a', sha256=hashlib.sha256(data).hexdigest())
        a['xattrs']['user.binary'] = b'\x00\xff\x80\x01'
        expected = {'.': meta(stat.S_IFDIR | 0o755), 'a': a, 'b': dict(a),
                    'link': meta(stat.S_IFLNK | 0o644, target='a')}
        archive, output = root / 'source.tar', root / 'test.img'
        write_tar(archive, src, expected, {})
        command(['mkfs.erofs', '-zlz4hc,12', '-C', '4096', '-E', 'legacy-compress,^xattr-name-filter', '--preserve-mtime', '--tar=f', output, archive])
        command(['fsck.erofs', output])
        with mount_image(output) as mounted:
            compare(expected, inventory(mounted))
        print('EROFS tar preflight: exact modes, binary xattrs, SELinux labels, mtimes and hardlinks verified')


if __name__ == '__main__':
    main()
