import unittest
from veux_mount_patch import rewrite, parse_newc

CORE_ROWS = "".join(p + " /" + p + " ext4 ro,barrier=1,discard wait,slotselect,avb=vbmeta_system,logical,first_stage_mount\n" for p in ("system", "system_ext", "product"))
CORE_ROWS += "vendor /vendor ext4 ro,barrier=1,discard wait,slotselect,avb,logical,first_stage_mount\n"
DATA = "/dev/block/by-name/userdata /data f2fs noatime,inlinecrypt wait,fileencryption=aes-256-xts,metadata_encryption=aes-256-xts\n"
OVERLAY = "overlay /system/framework overlay ro,lowerdir=/product/pangu/system/framework/:/system/framework check,nofail\n"


def cpio(name, contents, mode=0o100644):
    n = name.encode() + b"\0"
    h = b"070701" + b"".join(("%08x" % x).encode() for x in
                            (0, mode, 0, 0, 1, 0, len(contents), 0, 0, 0, 0, len(n), 0))
    b = h + n
    b += b"\0" * (-len(b) % 4)
    b += contents
    return b + b"\0" * (-len(b) % 4)


class MountPatchTests(unittest.TestCase):
    def test_preserves_avb_and_encryption(self):
        output, info = rewrite(CORE_ROWS + DATA + OVERLAY)
        self.assertEqual(output.count("erofs ro "), 4)
        self.assertEqual(output.count("avb=vbmeta_system"), 3)
        self.assertIn(DATA, output)
        self.assertIn("# veux-port: " + OVERLAY, output)
        self.assertEqual(info["disabled_stock_overlay_rows"], 1)

    def test_refuses_unexpected_inputs(self):
        for text in (CORE_ROWS.replace("ext4", "erofs"), CORE_ROWS + CORE_ROWS,
                     CORE_ROWS.replace("avb=vbmeta_system,", "")):
            with self.assertRaises(ValueError):
                rewrite(text)

    def test_ramdisk_does_not_extract_paths(self):
        blob = cpio("first_stage_ramdisk/fstab.default", CORE_ROWS.encode()) + cpio("TRAILER!!!", b"", 0)
        self.assertEqual(parse_newc(blob)["first_stage_ramdisk/fstab.default"], CORE_ROWS)
        with self.assertRaises(ValueError):
            parse_newc(blob[:120])
