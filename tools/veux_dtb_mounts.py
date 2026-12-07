"""Inspect Android fstab nodes in the stock vendor_boot DTBs and DTBO overlays."""
import struct

MAGIC = bytes.fromhex('d00dfeed')


def nodes(blob):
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
            items['/'.join(stack) or '/'][attr] = tree[pos:pos + count]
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
