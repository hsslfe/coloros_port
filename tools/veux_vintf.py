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
from veux_legacy_matrix import legacy_matrices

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
    return {"active_module_names": sorted(x.get("moduleName", "") for x in xml if x.get("isActive") == "true"),
            "active_modules": sum(x.get("isActive") == "true" for x in xml),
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



# Run 16: missing OEM declarations are present in these checksum-pinned
# Xiaomi framework matrices. Do not derive declarations from an error string
# or copy the old platform FCM wholesale.
OEM_MATRIX_SOURCES = {
    "system": ("compatibility_matrix.device.xml", frozenset({
        "com.fingerprints.extension", "vendor.goodix.hardware.biometrics.fingerprint",
        "vendor.xiaomi.hardware.displayfeature", "vendor.xiaomi.hardware.fingerprintextension",
        "vendor.xiaomi.hardware.mfidoca", "vendor.xiaomi.hardware.micharge",
        "vendor.xiaomi.hardware.misys", "vendor.xiaomi.hardware.mlipay",
        "vendor.xiaomi.hardware.mrm", "vendor.xiaomi.hardware.mtdservice",
        "vendor.xiaomi.hardware.tidaservice", "vendor.xiaomi.hardware.vsimapp",
        "vendor.xiaomi.hw.touchfeature",
    })),
    "product": ("compatibility_matrix.xml", frozenset({
        "interfaces.factoryAta", "interfaces.factoryInterface",
        "vendor.qti.hardware.radio.qcriNvOpt", "vendor.silead.hardware.fingerprintext",
    })),
}


def stock_oem_matrix(source, names):
    if source.is_symlink() or not source.is_file():
        raise ValueError("Missing Xiaomi matrix: " + str(source))
    root = ET.parse(source).getroot()
    if (root.tag != "compatibility-matrix" or root.get("type") != "framework"
            or root.get("level") is not None):
        raise ValueError("Expected device-specific framework matrix: " + str(source))
    fragment = ET.Element(root.tag, root.attrib)
    seen = set()
    found = set()
    for hal in root.findall("hal"):
        name = hal.findtext("name")
        if name not in names or name.startswith("android."):
            continue
        found.add(name)
        # Preserve the original interface, instance, version and optionality.
        key = ET.canonicalize(ET.tostring(hal, encoding="unicode"), strip_text=True)
        if key not in seen:
            seen.add(key)
            fragment.append(hal)
    if found != names:
        raise ValueError("Missing source OEM declarations: " + str(sorted(names - found)))
    ET.indent(fragment)
    return ET.tostring(fragment, encoding="utf-8", xml_declaration=True) + b"\n"


@contextmanager
def matrix_overlay(root, fragment, replacements=None):
    # A temporary bind mount changes only the VINTF directory view; neither
    # verified donor image nor stock image is modified.
    directory = root / "etc/vintf"
    if not directory.is_dir() or directory.is_symlink():
        raise ValueError("Missing donor VINTF directory")
    with tempfile.TemporaryDirectory(prefix="veux-matrix-") as tmp:
        import shutil
        view = Path(tmp) / "vintf"
        shutil.copytree(directory, view, symlinks=True)
        dest = view / "compatibility_matrix.veux_oem.xml"
        if dest.exists() or dest.is_symlink():
            raise ValueError("OEM matrix filename already exists")
        dest.write_bytes(fragment)
        for name, data in (replacements or {}).items():
            if name not in ("compatibility_matrix.5.xml", "compatibility_matrix.7.xml"):
                raise ValueError("Unexpected platform matrix replacement")
            target = view / name
            if target.is_symlink() or not target.is_file():
                raise ValueError("Invalid platform matrix in candidate view: " + name)
            target.write_bytes(data)
        proc = run(["mount", "--bind", str(view), str(directory)])
        if proc.returncode:
            raise RuntimeError("Matrix bind mount failed: " + proc.stderr.strip())
        try:
            yield
        finally:
            proc = run(["umount", str(directory)])
            if proc.returncode:
                raise RuntimeError("Matrix unmount failed: " + proc.stderr.strip())


def prepare_oem_matrices(stage, roots, stack, out):
    import hashlib
    out.mkdir(parents=True, exist_ok=True)
    reports = []
    for part, (filename, names) in OEM_MATRIX_SOURCES.items():
        stock = root_for(stack.enter_context(mount_image(
            stage / "base" / (part + ".img"))), part)
        source = stock / "etc/vintf" / filename
        fragment = stock_oem_matrix(source, names)
        target = out / (part + "-compatibility_matrix.veux_oem.xml")
        target.write_bytes(fragment)
        replacements = {}
        legacy_reports = []
        if part == "system":
            replacements, legacy_reports = legacy_matrices(stock, roots[part], roots["vendor"])
            for name, data in replacements.items():
                (out / ("system-" + name)).write_bytes(data)
        stack.enter_context(matrix_overlay(roots[part], fragment, replacements))
        reports.append({"partition": part, "source": "base/" + part + "/etc/vintf/" + filename,
                        "source_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
                        "fragment_sha256": hashlib.sha256(fragment).hexdigest(),
                        "names": sorted(names), "file": target.name,
                        "legacy_platform_candidates": legacy_reports})
    return reports


def check(stage, tool, matrix_out=None, candidates=None, reports=None):
    result = {"compatible": False, "status": "error",
              "scope": "Static VINTF check only; SKU, kernel, ABI and actual device boot are not validated."}
    try:
        with ExitStack() as stack:
            roots = {}
            selected = {}
            if candidates is not None:
                from veux_rebuild_framework import verified_image, read_json
                framework = read_json(reports / "framework-rebuild.json")
                vendor = read_json(reports / "vendor-rebuild.json")
                if framework["status"] != "verified_framework_filesystems" or vendor["status"] != "verified_filesystem_candidate":
                    raise ValueError("Verified reconstructed images required")
                if set(framework["partitions"]) != {"system", "product", "system_ext"}:
                    raise ValueError("Unexpected rebuilt partition set")
                for part, pin in {**framework["partitions"], "vendor": vendor}.items():
                    image = candidates / (part + ".img")
                    verified_image(image, pin)
                    selected[part] = image
                result["scope"] = "Static VINTF on actual rebuilt system, system_ext, product and vendor; no kernel, ABI or boot validation."
                result["rebuilt_image_sha256"] = {p: pin["sha256"] for p, pin in {**framework["partitions"], "vendor": vendor}.items()}
            for part, role in PARTITIONS.items():
                mount = stack.enter_context(mount_image(selected.get(part, stage / role / (part + ".img"))))
                roots[part] = root_for(mount, part)
            if matrix_out is not None:
                result["scope"] = "Source-backed OEM and legacy platform matrix overlay candidate only; not rebuilt images; no kernel, ABI or boot validation."
                result["oem_matrix_candidate"] = prepare_oem_matrices(stage, roots, stack, matrix_out)
            env = os.environ.copy()
            libraries = (tool.parent / "lib", tool.parent.parent / "lib64",
                         tool.parent.parent / "lib")
            env["LD_LIBRARY_PATH"] = ":".join(str(p) for p in libraries if p.is_dir())
            env["PATH"] = str(tool.parent) + ":" + env.get("PATH", "")
            api = first_api_level(roots["vendor"])
            result["base_first_api_level"] = api
            apex = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="veux-apex-")))
            result["apex"] = activate_apex(tool, roots, apex, env)
            if candidates is not None:
                from veux_vndk import requirement
                required = requirement(roots["vendor"])
                if required and required not in result["apex"]["active_module_names"]:
                    raise ValueError("Vendor-required VNDK module did not activate: " + required)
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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--matrix-out", type=Path, help="Test source-backed OEM matrix overlay and save candidate fragments")
    mode.add_argument("--candidate-dir", type=Path, help="Check actual reconstructed images using their verified reports")
    args = parser.parse_args()
    result = check(args.stage.resolve(), args.tool.resolve(), args.matrix_out,
                   args.candidate_dir, args.out.parent)
    args.out.write_text(json.dumps(result, indent=2) + "\n")
    print("Static VINTF check: " + result["status"])
    return 0 if result["compatible"] else 1


if __name__ == "__main__":
    sys.exit(main())
