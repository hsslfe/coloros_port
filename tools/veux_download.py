#!/usr/bin/env python3
"""Acquire pinned OTA archives. Do not print signed URLs or retain bad archives."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SOURCES = json.loads((ROOT / "devices/veux/rom_sources.json").read_text())
BASE_HOSTS = ("cdnorg.d.miui.com", "hugeota.d.miui.com", "bn.d.miui.com",
              "bigota.d.miui.com", "bkt-sgp-miui-ota-update-alisgp.oss-ap-southeast-1.aliyuncs.com")

def valid(path, role):
    if not path.is_file() or path.is_symlink():
        return False
    sha = hashlib.sha256()
    md5 = hashlib.md5()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8 * 1024 * 1024), b""):
            sha.update(chunk)
            md5.update(chunk)
    return sha.hexdigest() == SOURCES[role]["sha256"] and md5.hexdigest() == SOURCES[role]["reported_md5"]

def urls(role, env):
    candidates = []
    if role == "donor":
        candidates.extend(env.get(k, "") for k in ("COLOROS_DONOR_URL", "COLOROS_DONOR_MIRROR_URL"))
    else:
        src = urlsplit(SOURCES["base"]["download_url"])
        candidates.extend("https://" + host + src.path for host in BASE_HOSTS)
        candidates.append(env.get("XIAOMI_BASE_MIRROR_URL", ""))
    result = []
    for candidate in candidates:
        if not candidate:
            continue
        p = urlsplit(candidate)
        if p.scheme != "https" or not p.hostname or p.username or p.password or any(c in candidate for c in '\r\n"\\'):
            raise ValueError("ROM source must be an HTTPS download URL without embedded credentials")
        if candidate not in result:
            result.append(candidate)
    return result

def transfer(url, partial, parallel):
    # Xiaomi public URLs can use segmented downloads. Signed donor URLs use
    # curl config on stdin, so neither command arguments nor logs expose them.
    if parallel and shutil.which("aria2c"):
        rc = subprocess.run(["aria2c", "--dir=" + str(partial.parent), "--out=" + partial.name,
            "--continue=true", "--max-connection-per-server=8", "--split=8",
            "--min-split-size=16M", "--max-tries=3", "--retry-wait=5",
            "--connect-timeout=30", "--timeout=60", "--file-allocation=none",
            "--auto-file-renaming=false", "--allow-overwrite=true",
            "--summary-interval=15", "--console-log-level=warn",
            "--check-certificate=true", "--follow-torrent=false", "--follow-metalink=false",
            url], timeout=5400).returncode
        if rc == 0:
            return True
        # aria2 may preallocate ranges; never resume these with curl.
        partial.unlink(missing_ok=True)
        partial.with_name(partial.name + ".aria2").unlink(missing_ok=True)
    cmd = ["curl", "--config", "-", "--fail", "--location", "--proto", "=https",
           "--proto-redir", "=https", "--silent", "--connect-timeout", "30",
           "--speed-limit", "10240", "--speed-time", "90", "--max-time", "5400",
           "--output", str(partial)]
    config = 'url = "' + url + '"\n'
    # Retry transport errors with range resumption only on the same URL.
    for attempt in range(3):
        args = cmd + (["--continue-at", "-"] if partial.exists() else [])
        try:
            rc = subprocess.run(args, input=config, text=True, timeout=5500).returncode
        except subprocess.TimeoutExpired:
            rc = 28
        if rc == 0:
            return True
        if rc in (22, 33, 36):
            break
        print(f"Transfer interrupted (curl {rc}); retry {attempt+1}/3", flush=True)
    return False

def acquire(role, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    if valid(dest, role):
        print(f"{role}: verified cached archive", flush=True)
        return
    dest.unlink(missing_ok=True)
    partial = dest.with_suffix(".partial")
    candidates = urls(role, os.environ)
    if not candidates:
        raise ValueError(f"{role}: no configured download source")
    for index, url in enumerate(candidates, 1):
        partial.unlink(missing_ok=True)
        partial.with_name(partial.name + ".aria2").unlink(missing_ok=True)
        print(f"{role}: trying source {index}/{len(candidates)}", flush=True)
        public_base = role == "base" and urlsplit(url).hostname in BASE_HOSTS and not urlsplit(url).query
        try:
            ok = transfer(url, partial, public_base)
        except subprocess.TimeoutExpired:
            ok = False
        if ok and valid(partial, role):
            os.replace(partial, dest)
            print(f"{role}: verified SHA-256 and MD5 ({dest.stat().st_size} bytes)", flush=True)
            return
        print(f"{role}: source {index} failed transfer or checksum verification", flush=True)
    partial.unlink(missing_ok=True)
    partial.with_name(partial.name + ".aria2").unlink(missing_ok=True)
    raise ValueError(f"{role}: no source supplied the pinned OTA; refresh the direct URL or mirror")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("role", choices=("base", "donor"))
    p.add_argument("destination", type=Path)
    a = p.parse_args()
    try:
        acquire(a.role, a.destination)
        return 0
    except (OSError, ValueError) as e:
        print(str(e), file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
