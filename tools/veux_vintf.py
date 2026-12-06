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
import xml.etree.ElementTree as ET

PARTITIONS = {"system": "donor", "system_ext": "donor", "product": "donor",
              "vendor": "base", "odm": "base"}


def root_for(mount, part):
    # System-as-root images may store the actual /system tree one level down.
    nested = mount / part
    if nested.is_dir() and not nested.is_symlink() and (nested / "etc").is_dir():
        if not (mount / "etc").is_dir():
            return nested
    return mount


def run(args, timeout=180, **kwargs):
    return subprocess.run(args, text=True, capture_output=True, timeout=timeout, **kwargs)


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


def check_args(tool, roots, first_api=None, apex=None):
    args = [str(tool), "--check-compat"]
    for part in PARTITIONS:
        args.extend(["--dirmap", "/" + part + ":" + str(roots[part])])
    if apex is not None:
        args.extend(["--dirmap", "/apex:" + str(apex)])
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


def apex_args(tool, roots, apex, help_text):
    args = [str(tool), "--apex_path", str(apex)]
    if "--tool_path" in help_text:
        args += ["--tool_path", str(tool.parent.parent)]
    for part in PARTITIONS:
        flag = "--" + part + "_path"
        if flag in help_text:
            args += [flag, str(roots[part])]
        elif (roots[part] / "apex").is_dir() and any(
                p.suffix in (".apex", ".capex") for p in (roots[part] / "apex").iterdir()):
            raise ValueError("apexd_host cannot scan " + part)
    return args


def activate_apex(tool, roots, apex, env):
    host = tool.parent / "apexd_host"
    if not host.is_file():
        raise ValueError("Modern otatools bundle must contain apexd_host")
    help_result = run([str(host), "--help"], env=env)
    help_text = help_result.stdout + help_result.stderr
    if help_result.returncode or "--apex_path" not in help_text:
        raise ValueError("apexd_host help probe failed")
    proc = run(apex_args(host, roots, apex, help_text), env=env, timeout=1200)
    if proc.returncode:
        raise RuntimeError("APEX activation failed: " + proc.stderr[-12000:])
    info = apex / "apex-info-list.xml"
    if not info.is_file():
        raise ValueError("apexd_host did not generate apex-info-list.xml")
    xml = ET.parse(info).getroot()
    if xml.tag != "apex-info-list":
        raise ValueError("Unexpected apex-info-list root")
    return {"active_modules": sum(x.get("isActive") == "true" for x in xml),
            "entries": len(xml)}


def classify(process):
    all_output = process.stdout + "\n" + process.stderr
    if ("Unrecognized manifest.version" in all_output or
            "Cannot resolve path /apex/apex-info-list.xml" in all_output):
        return "tool_error"
    if process.returncode == 0 and "COMPATIBLE" in {
            line.strip() for line in all_output.splitlines()}:
        return "pass"
    if "INCOMPATIBLE" in {line.strip() for line in all_output.splitlines()}:
        return "incompatible"
    return "check_error"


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
            env["PATH"] = str(tool.parent) + ":" + env.get("PATH", "")
            api = first_api_level(roots["vendor"])
            result["base_first_api_level"] = api
            apex = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="veux-apex-")))
            result["apex"] = activate_apex(tool, roots, apex, env)
            process = run(check_args(tool, roots, api, apex), env=env, timeout=300)
            status = classify(process)
            result.update(returncode=process.returncode, stdout=process.stdout[-60000:],
                          stderr=process.stderr[-60000:], status=status,
                          compatible=status == "pass",
                          diagnostic_lines=[line for line in process.stderr.splitlines()
                              if any(word in line.lower() for word in ("error", "incompat", "unrecognized", "missing", "failed", "cannot"))][:250])
    except (OSError, RuntimeError, ValueError, ET.ParseError, subprocess.SubprocessError) as exc:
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
