"""Build a populated sparse super image and verify readback before publication.

Uses the stock geometry from run 47768840534. A successful host readback is
not a boot test. Require trusted lpmake, simg2img and lpdump on PATH.
"""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

SUPER = 9126805504
GROUP = 8965324800
PARTS = ('odm', 'product', 'system', 'system_ext', 'vendor', 'mi_ext')
SECTOR = 512


def layout_args(images, output, super_size=SUPER, group_size=GROUP):
    if set(images) != set(PARTS):
        raise ValueError('Unexpected logical partition set')
    sizes = {name: path.stat().st_size for name, path in images.items()}
    if any(size <= 0 or size % 4096 for size in sizes.values()):
        raise ValueError('Invalid signed image alignment')
    if sum(sizes.values()) > group_size or group_size >= super_size:
        raise ValueError('Signed logical images exceed stock capacity')
    args = ['lpmake', '--device-size', str(super_size), '--alignment', '1048576',
            '--block-size', '4096', '--metadata-size', '65536', '--metadata-slots', '3',
            '--virtual-ab', '--sparse', '--output', str(output)]
    for slot in ('a', 'b'):
        group = 'qti_dynamic_partitions_' + slot
        args += ['--group', f'{group}:{group_size}']
        for name in PARTS:
            size = sizes[name] if slot == 'a' else 0
            args += ['--partition', f'{name}_{slot}:readonly:{size}:{group}']
            if slot == 'a':
                args += ['--image', f'{name}_{slot}={images[name].resolve()}']
    return args


def parse_dump(text, super_size=SUPER, group_size=GROUP):
    def require_line(line):
        if line not in [s.strip() for s in text.splitlines()]:
            raise ValueError('Missing expected LP metadata: ' + line)
    require_line('Metadata max size: 65536 bytes')
    require_line('Metadata slot count: 3')
    require_line('Header flags: virtual_ab_device')
    partition_text = text.split('Partition table:\n', 1)[1].split('Super partition layout:', 1)[0]
    device_text = text.split('Block device table:\n', 1)[1].split('Group table:', 1)[0]
    group_text = text.split('Group table:\n', 1)[1]
    devices = re.findall(r'(?m)^\s*Partition name: (\S+)\s*$', device_text)
    first = re.findall(r'(?m)^\s*First sector: (\d+)\s*$', device_text)
    if devices != ['super'] or len(first) != 1 or f'Size: {super_size} bytes' not in device_text:
        raise ValueError('Unexpected physical super device')
    groups = dict(re.findall(r'(?m)^\s*Name: (\S+)\s*\n\s*Maximum size: (\d+) bytes', group_text))
    if groups != {'default': '0', 'qti_dynamic_partitions_a': str(group_size),
                  'qti_dynamic_partitions_b': str(group_size)}:
        raise ValueError('Unexpected logical group geometry')
    first = int(first[0])
    if not 0 < first < super_size // SECTOR:
        raise ValueError('Invalid first logical sector')
    parts, occupied = {}, []
    for section in partition_text.split('------------------------'):
        match = re.search(r'(?m)^\s*Name: (\S+)\s*$', section)
        if not match:
            continue
        name = match.group(1)
        if name in parts or name not in {p + '_' + s for p in PARTS for s in ('a', 'b')}:
            raise ValueError('Unexpected or duplicate partition: ' + name)
        lines = [s.strip() for s in section.splitlines()]
        if ('Group: qti_dynamic_partitions_' + name[-1] not in lines or
                'Attributes: readonly' not in lines or 'Extents:' not in lines):
            raise ValueError('Unexpected partition metadata: ' + name)
        extents = []
        logical = 0
        for line in lines[lines.index('Extents:') + 1:]:
            if not line:
                continue
            m = re.fullmatch(r'(\d+)\s*\.\.\s*(\d+) linear super (\d+)', line)
            if not m:
                raise ValueError('Unsupported extent: ' + line)
            start, end, physical = map(int, m.groups())
            count = end - start + 1
            if start != logical or count <= 0 or physical < first or physical + count > super_size // SECTOR:
                raise ValueError('Invalid logical/physical extent')
            extents.append((physical, count))
            occupied.append((physical, physical + count))
            logical += count
        parts[name] = extents
    expected = {p + '_' + s for p in PARTS for s in ('a', 'b')}
    if set(parts) != expected or any(parts[p + '_b'] for p in PARTS):
        raise ValueError('Expected populated A and empty B layout')
    ordered = sorted(occupied)
    if any(a[1] > b[0] for a, b in zip(ordered, ordered[1:])):
        raise ValueError('Overlapping physical extents')
    return parts


def verify_contents(raw, images, extents):
    result = {}
    with raw.open('rb') as source:
        for name, image in images.items():
            ranges = extents[name + '_a']
            if sum(n for _, n in ranges) * SECTOR != image.stat().st_size:
                raise ValueError('Partition size mismatch: ' + name)
            digest = hashlib.sha256()
            for sector, count in ranges:
                source.seek(sector * SECTOR)
                remaining = count * SECTOR
                while remaining:
                    data = source.read(min(remaining, 4 * 1024**2))
                    if not data:
                        raise ValueError('Truncated super extent')
                    digest.update(data)
                    remaining -= len(data)
            with image.open('rb') as f:
                if digest.hexdigest() != hashlib.file_digest(f, 'sha256').hexdigest():
                    raise ValueError('Super content mismatch: ' + name)
            result[name] = digest.hexdigest()
    return result


def build_super(images, output, report_dir):
    output = output.resolve()
    if output.exists():
        raise FileExistsError(output)
    for tool in ('lpmake', 'simg2img', 'lpdump'):
        if not shutil.which(tool):
            raise ValueError('Trusted host tool required: ' + tool)
    # Sparse output plus raw readback; fail before writing if disk is too small.
    if shutil.disk_usage(output.parent).free < 2 * SUPER + 1024**3:
        raise ValueError('Insufficient space for full super image readback')
    report_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as d:
        sparse, raw = Path(d) / 'super.img', Path(d) / 'super.raw'
        subprocess.run(layout_args(images, sparse), check=True)
        subprocess.run(['simg2img', str(sparse), str(raw)], check=True)
        if raw.stat().st_size != SUPER:
            raise ValueError('Super expanded size differs from stock')
        layouts = []
        for slot in (0, 1):
            dump = subprocess.check_output(['lpdump', f'--slot={slot}', str(raw)], text=True)
            (report_dir / f'candidate-super-slot{slot}.txt').write_text(dump)
            layouts.append(parse_dump(dump))
        if layouts[0] != layouts[1]:
            raise ValueError('Super metadata slots disagree')
        verified = verify_contents(raw, images, layouts[0])
        # Publish only after verification; hard-link also prevents replacement.
        output.hardlink_to(sparse)
    return verified
