#!/usr/bin/env python3
"""Run the real Android VINTF checker against a read-only candidate partition set."""
import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

PARTITIONS = {"system": "donor", "system_ext": "donor", "product": "donor",
              "vendor": "base", "odm": "base"}


def root_for(mount, part):
    # System-as-root images may store the actual /system tree one level down.
    nested = mount / part
    if nested.is_dir() and not nested.is_symlink() and (nested / "etc").is_dir():
        if not (mount / "etc").is_dir():
            return nested
    return mount


def run(args, **kwargs):
    return subprocess.run(args, text=True, capture_output=True, timeout=180, **kwargs)


@contextmanager
def mount_image(image):
    if not image.is_file() or image.is_symlink():
        raise ValueError("Missing or invalid image: " + image.name)
    probe = run(["blkid", "-p", "-s", "TYPE", "-o", "value", str(image)])
    fs = probe.stdout.strip()
    if probe.returncode or fs not in ("ext4", "erofs"):
        raise ValueError("Unsupported filesystem for " + image.name)
    with tempfile.TemporaryDirectory(prefix="veux-vintf-") as tmp:
        path = Path(tmp)
        opts = "loop,ro,nodev,nosuid,noexec"
        if fs == "ext4":
            opts += ",noload"
        result = run(["mount", "-t", fs, "-o", opts, str(image.resolve()), tmp])
        if result.returncode:
            raise RuntimeError("Read-only mount failed: " + image.name + ": " + result.stderr.strip())
        try:
            yield path
        finally:
            result = run(["umount", tmp])
            if result.returncode:
                raise RuntimeError("Unmount failed: " + image.name)


def check_args(tool, roots, first_api=None):
    args = [str(tool), "--check-compat"]
    for part in PARTITIONS:
        args.extend(["--dirmap", "/" + part + ":" + str(roots[part])])
    if first_api is not None:
        args.extend(["--property", "ro.product.first_api_level=" + str(first_api)])
    return args


def first_api_level(vendor):
    for name in ("build.prop", "etc/build.prop", "default.prop"):
        path = vendor / name
        if not path.is_file() or path.is_symlink() or path.stat().st_size > 1024 * 1024:
            continue
        for line in path.read_text(errors="replace").splitlines():
            key, sep, value = line.strip().partition("=")
            if sep and key == "ro.product.first_api_level" and value.isdecimal():
                return int(value)
    return None


def check(stage, tool):
    result = {"compatible": False, "status": "error",
              "scope": "Static VINTF check only; SKU, kernel, ABI and actual device boot are not validated."}
    try:
        with ExitStack() as stack:
            roots = {}
            for part, role in PARTITIONS.items():
                mount = stack.enter_context(mount_image(stage / role / (part + ".img")))
                roots[part] = root_for(mount, part)
            env = os.environ.copy()
            libraries = (tool.parent / "lib", tool.parent.parent / "lib64",
                         tool.parent.parent / "lib")
            env["LD_LIBRARY_PATH"] = ":".join(str(p) for p in libraries if p.is_dir())
            api = first_api_level(roots["vendor"])
            result["base_first_api_level"] = api
            process = run(check_args(tool, roots, api), env=env)
            result.update(returncode=process.returncode, stdout=process.stdout[-60000:],
                          stderr=process.stderr[-60000:],
                          status="pass" if process.returncode == 0 else "failed",
                          compatible=process.returncode == 0)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        result.update(status="error", compatible=False, error=str(exc))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", type=Path)
    parser.add_argument("--tool", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    result = check(args.stage.resolve(), args.tool.resolve())
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print("Static VINTF check: " + result["status"])
    return 0 if result["compatible"] else 1


if __name__ == "__main__":
    sys.exit(main())
