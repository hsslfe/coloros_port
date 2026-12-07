#!/usr/bin/env python3
"""Acquire a trusted, SHA-256-pinned Android host bundle without Google CI API access."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
import zipfile

MAX_ARCHIVE = 3 * 1024**3
MAX_EXPANDED = 10 * 1024**3
REQUIRED = {"bin/checkvintf", "bin/apexd_host", "bin/deapexer",
            "bin/debugfs_static", "bin/fsck.erofs"}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def valid_pin(value):
    return bool(re.fullmatch(r"[0-9a-fA-F]{64}", value or ""))


def valid_url(value):
    try:
        p = urlsplit(value)
        return (p.scheme == "https" and bool(p.hostname) and
                p.username is None and p.password is None and not p.fragment and
                not any(c in value for c in '\r\n"\\'))
    except ValueError:
        return False


def unpack(archive, output, expected):
    if not valid_pin(expected) or digest(archive) != expected.lower():
        raise ValueError("Host tool bundle SHA-256 mismatch")
    if output.exists():
        raise ValueError("Tool output already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".hosttools-", dir=output.parent) as tmp:
        dest = Path(tmp) / "bundle"
        dest.mkdir()
        with zipfile.ZipFile(archive) as z:
            names = set()
            total = 0
            for item in z.infolist():
                raw = item.filename
                path = PurePosixPath(raw)
                if (not path.parts or path.is_absolute() or ".." in path.parts or
                        "\\" in raw or raw.startswith("/") or
                        any(c in raw for c in "\r\n\x00") or
                        str(path) in names):
                    raise ValueError("Unsafe or duplicate host archive entry")
                names.add(str(path))
                mode = item.external_attr >> 16
                if stat.S_IFMT(mode) not in (0, stat.S_IFDIR, stat.S_IFREG):
                    raise ValueError("Unsupported host archive entry type")
                total += item.file_size
                if total > MAX_EXPANDED:
                    raise ValueError("Host archive exceeds expanded size limit")
                target = dest.joinpath(*path.parts)
                if item.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with z.open(item) as src, target.open("xb") as dst:
                        shutil.copyfileobj(src, dst, 1024 * 1024)
                    target.chmod((mode & 0o755) or 0o644)
            if not REQUIRED <= names:
                raise ValueError("Bundle lacks required host tools: " + ", ".join(sorted(REQUIRED - names)))
        for name in REQUIRED:
            p = dest / name
            if not p.is_file():
                raise ValueError("Missing required executable")
            p.chmod(0o755)
        os.replace(dest, output)


def acquire(archive, output, pin, url):
    if not valid_pin(pin):
        raise ValueError("Configure a valid VEUX_OTATOOLS_SHA256 before using host tools")
    if archive.is_file() and archive.stat().st_size <= MAX_ARCHIVE and digest(archive) == pin.lower():
        source = "verified_cached_archive"
    else:
        if not valid_url(url):
            raise ValueError("No verified host tools archive or authorized HTTPS bundle URL")
        archive.parent.mkdir(parents=True, exist_ok=True)
        partial = archive.with_suffix(".partial")
        partial.unlink(missing_ok=True)
        try:
            rc = subprocess.run([
                "curl", "--config", "-", "--fail", "--location", "--silent",
                "--proto", "=https", "--proto-redir", "=https", "--connect-timeout", "20",
                "--max-time", "600", "--max-filesize", str(MAX_ARCHIVE),
                "--retry", "2", "--output", str(partial)],
                input='url = "' + url + '"\n', text=True, timeout=660).returncode
            if rc or not partial.is_file():
                raise ValueError("Host tool download failed (curl " + str(rc) + ")")
            if partial.stat().st_size > MAX_ARCHIVE or digest(partial) != pin.lower():
                raise ValueError("Downloaded host tool bundle does not match its SHA-256 pin")
            os.replace(partial, archive)
        finally:
            partial.unlink(missing_ok=True)
        source = "verified_download"
    unpack(archive, output, pin)
    return {"status": "acquired", "source": source, "sha256": pin.lower(),
            "size_bytes": archive.stat().st_size, "compatibility_verified": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("report", type=Path)
    a = p.parse_args()
    a.report.parent.mkdir(parents=True, exist_ok=True)
    pin = os.environ.get("VEUX_OTATOOLS_SHA256", "").strip()
    url = os.environ.get("VEUX_OTATOOLS_URL", "").strip()
    result = {"status": "not_configured", "compatibility_verified": False,
              "reason": "A modern Android OTA tool bundle must be supplied; public Android CI rejected artifact access with HTTP 403."}
    # Missing tools are a real dependency failure, not a passed validation.
    rc = 1
    if pin or url:
        try:
            result = acquire(a.archive, a.output, pin, url)
            rc = 0
        except (OSError, ValueError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
            result = {"status": "error", "reason": str(exc), "compatibility_verified": False}
            rc = 1
    a.report.write_text(json.dumps(result, indent=2) + "\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as f:
            f.write("available=" + ("true" if result["status"] == "acquired" else "false") + "\n")
    print("Host tools: " + result["status"])
    return rc


if __name__ == "__main__":
    sys.exit(main())
