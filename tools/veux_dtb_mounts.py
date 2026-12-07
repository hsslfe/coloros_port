"""Inspect Android fstab nodes in the stock vendor_boot DTBs and DTBO overlays."""
import struct

MAGIC = bytes.fromhex('d00dfeed')


def nodes(blob, offsets=None):
    _, size, struct_off, strings_off, _, version, _, _, strings_len, struct_len = struct.unpack_from('>10I', blob)
    if version < 17 or size > len(blob) or max(struct_off + struct_len, strings_off + strings_len) > size:
        raise ValueError('Invalid device tree bounds')
    tree = blob[struct_off:struct_off + struct_len]
    names = blob[strings_off:strings_off + strings_len]
    stack, items, pos = [], {}, 0
    while pos < len(tree):
        token, = struct.unpack_from('>I', tree, pos)
        pos += 4
        if token == 1:
            end = tree.index(b'\0', pos)
            stack.append(tree[pos:end].decode('ascii'))
            path = '/'.join(stack) or '/'
            items[path] = {}
            pos = (end + 4) & ~3
        elif token == 2:
            stack.pop()
        elif token == 3:
            count, key = struct.unpack_from('>II', tree, pos)
            pos += 8
            if key >= len(names) or pos + count > len(tree) or not stack:
                raise ValueError('Invalid device tree property')
            attr = names[key:names.index(b'\0', key)].decode('ascii')
            path = '/'.join(stack) or '/'
            if attr in items[path]:
                raise ValueError('Duplicate property in ' + path)
            if offsets is not None:
                offsets[path, attr] = struct_off + pos
            items[path][attr] = tree[pos:pos + count]
            pos = (pos + count + 3) & ~3
        elif token == 9 and not stack:
            return items
        elif token != 4:
            raise ValueError('Invalid device tree token')
    raise ValueError('Truncated device tree')


def check_images(images, erofs_parts):
    report = {}
    for label, data in images.items():
        pos, count, mounts = 0, 0, []
        while (start := data.find(MAGIC, pos)) >= 0:
            size, = struct.unpack_from('>I', data, start + 4)
            if size < 40 or start + size > len(data):
                raise ValueError('Malformed FDT in ' + label)
            records = nodes(data[start:start + size])
            count += 1
            pos = start + size
            for path, props in records.items():
                # Overlay fragments can target fstab entries using a phandle;
                # include mount_point/type pairs even when the path is indirect.
                if 'type' not in props:
                    continue
                part = props.get('mnt_point', props.get('mount_point', b'')).rstrip(b'\0').decode('ascii', 'replace').strip('/')
                if not part and '/fstab/' in path:
                    part = path.rsplit('/', 1)[-1].split('@')[0]
                if part in erofs_parts and props.get('status', b'okay\0') not in (b'disabled\0', b'fail\0'):
                    fs = props['type'].rstrip(b'\0').decode('ascii')
                    mounts.append({'path': path, 'partition': part, 'filesystem': fs})
                    if fs != 'erofs':
                        raise ValueError(f'{label} {path} still requires {fs} for /{part}')
        if not count:
            raise ValueError('No device trees found in ' + label)
        report[label] = {'trees': count, 'mounts': mounts}
    return report


def patch_vendor_trees(data, parts):
    """Keep all FDT offsets stable, including Qualcomm concatenated tree boundaries."""
    out = bytearray(data)
    pos = 0
    while (start := data.find(MAGIC, pos)) >= 0:
        size, = struct.unpack_from('>I', data, start + 4)
        if size < 40 or start + size > len(data):
            raise ValueError('Invalid vendor FDT size')
        pos = start + size
        offsets = {}
        expected = nodes(data[start:pos], offsets)
        for path, props in expected.items():
            if not path.startswith('/firmware/android/fstab/') or props.get('type') != b'ext4\0':
                continue
            part = path.rsplit('/', 1)[-1].split('@')[0]
            if part not in parts or props.get('status', b'okay\0') in (b'disabled\0', b'fail\0'):
                continue
            for key in ('mnt_point', 'mount_point'):
                if key in props and props[key] != ('/' + part).encode() + b'\0':
                    raise ValueError('Ambiguous FDT mount: ' + path)
            changes = {'type': b'erofs\0'}
            if 'mnt_flags' in props:
                flags = props['mnt_flags'].rstrip(b'\0').split(b',')
                if b'ro' not in flags or b'rw' in flags:
                    raise ValueError('Unexpected mount flags: ' + repr(flags))
                changes['mnt_flags'] = b','.join(f for f in flags if f not in
                                                (b'barrier=1', b'discard')) + b'\0'
            for key, value in changes.items():
                off = start + offsets[path, key]
                capacity = (len(props[key]) + 3) & ~3
                used = (len(value) + 3) & ~3
                if used > capacity:
                    raise ValueError('FDT property cannot grow')
                struct.pack_into('>I', out, off - 8, len(value))
                # FDT_NOP consumes one word per freed slot after a shortened property.
                out[off:off + capacity] = value.ljust(used, b'\0') + struct.pack('>I', 4) * ((capacity - used) // 4)
                props[key] = value
        if nodes(bytes(out[start:pos])) != expected:
            raise ValueError('Unexpected FDT modification')
    return bytes(out)
