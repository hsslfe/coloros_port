"""Bound offline vendor reconstruction to the verified OTA group budget."""
import math

RESERVE_BYTES = 16 * 1024**2


def vendor_limit(layout, stock_bytes):
    screen = layout['ota_group_screen']
    if not screen['fits_declared_group_sizes']:
        raise ValueError('verified candidate group sizing required')
    matches = [g for g in screen['groups'] if 'vendor' in g['partition_bytes']]
    if len(matches) != 1:
        raise ValueError('vendor must belong to exactly one group')
    group = matches[0]
    used = sum(group['partition_bytes'].values())
    headroom = group['limit_bytes'] - used
    if (group['partition_bytes']['vendor'] != stock_bytes or used != group['candidate_bytes']
            or headroom != group['headroom_bytes'] or headroom < 0):
        raise ValueError('inconsistent vendor group size accounting')
    alignment = max(4096, layout['ota_payload_metadata']['base']['block_size'])
    if alignment & (alignment - 1) or stock_bytes % alignment:
        raise ValueError('invalid OTA vendor alignment')
    growth = max(0, headroom - RESERVE_BYTES) // alignment * alignment
    return stock_bytes + growth, headroom


def ext4_info(text):
    values = dict(line.split(':', 1) for line in text.splitlines() if ':' in line)
    block = int(values['Block size'].strip())
    count = int(values['Block count'].strip())
    if block not in (1024, 2048, 4096, 8192, 16384, 32768, 65536) or count <= 0:
        raise ValueError('invalid EXT4 block geometry')
    return block, count, set(values['Filesystem features'].split())


def prepare_writable(image, stock_bytes, limit, run):
    """Resize a private copy only; do not force, drop files, or clear shared flags manually."""
    run(['e2fsck', '-f', '-n', image])
    block, count, features = ext4_info(run(['dumpe2fs', '-h', image]))
    if count * block > stock_bytes or image.stat().st_size != stock_bytes or limit < stock_bytes:
        raise ValueError('inconsistent original filesystem geometry')
    if 'shared_blocks' in features:
        # Stock is read-only and deduplicated. Run 14 exhausted free blocks
        # during clone_file_block. Expand within the verified logical budget.
        target = limit // math.lcm(block, 4096) * math.lcm(block, 4096)
        if target < stock_bytes:
            raise ValueError('no aligned vendor expansion budget')
        if target > stock_bytes:
            # Discard stale AVB tail on the private copy before expanding.
            with image.open('r+b') as f:
                f.truncate(count * block)
                f.truncate(target)
            run(['resize2fs', image, str(target // block)])
            run(['e2fsck', '-f', '-n', image])
            new_block, new_count, _ = ext4_info(run(['dumpe2fs', '-h', image]))
            if new_block != block or new_count * block != target:
                raise ValueError('resize did not produce requested geometry')
        # Android uses this read-only check before attempting unsharing.
        run(['e2fsck', '-f', '-n', '-E', 'unshare_blocks', image])
        run(['e2fsck', '-f', '-y', '-E', 'unshare_blocks', image], allowed=(0, 1))
        run(['e2fsck', '-f', '-n', image])
        _, _, final_features = ext4_info(run(['dumpe2fs', '-h', image]))
        if 'shared_blocks' in final_features:
            raise ValueError('shared blocks remain; refusing writable mount')
    if image.stat().st_size > limit:
        raise ValueError('vendor exceeds reserved logical group budget')
    return image.stat().st_size
