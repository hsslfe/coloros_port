#!/usr/bin/env python3
"""Renew public OPLUS OTA CDN links without storing expiring signed URLs."""
from html import unescape
import json
import re
import subprocess
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

CATALOG = "https://roms.danielspringer.at/api/ota.php"
OFFICIAL_SUFFIXES = (".allawntech.com", ".allawnfs.com", ".allawnos.com", ".allawnofs.com")
MAX_CATALOG_BYTES = 4 * 1024 * 1024


def official_https(url):
    try:
        p = urlsplit(url)
        return (p.scheme == "https" and bool(p.hostname) and
                p.hostname.endswith(OFFICIAL_SUFFIXES) and
                p.username is None and p.password is None and
                p.port in (None, 443) and not p.fragment and
                not any(c in url for c in '\r\n"\\'))
    except (TypeError, ValueError):
        return False


def is_gate(url):
    return official_https(url) and urlsplit(url).path.rstrip("/").endswith("/downloadCheck")


def entries(value):
    if isinstance(value, dict):
        if "source_url" in value:
            yield value
        for child in value.values():
            if isinstance(child, (dict, list)):
                yield from entries(child)
    elif isinstance(value, list):
        for child in value:
            yield from entries(child)


def select_catalog_gates(data, pin):
    """Select only the exact model/region and archive identity, never latest blindly."""
    result = []
    for item in entries(data):
        if str(item.get("model", "")).upper() != pin["model"].upper():
            continue
        if str(item.get("region", "")).upper() not in ("CN", "CHINA", "CN01"):
            continue
        md5 = str(item.get("md5") or "").lower()
        size = item.get("size")
        if size is not None:
            try:
                if int(size) != pin["size_bytes"]:
                    continue
            except (ValueError, TypeError):
                continue
        if md5:
            if md5 != pin["reported_md5"]:
                continue
        elif (str(item.get("version", "")) != pin["version"] or
              size is None):
            continue
        gate = item.get("source_url")
        if isinstance(gate, str) and is_gate(gate) and gate not in result:
            result.append(gate)
    return result


def catalog_gates(pin):
    url = CATALOG + "?" + urlencode({"model": pin["model"], "region": "CN"})
    req = Request(url, headers={"Accept": "application/json",
                                "User-Agent": "veux-ota-ci/1.0"})
    try:
        with urlopen(req, timeout=30) as response:
            if urlsplit(response.geturl()).hostname != urlsplit(CATALOG).hostname:
                return []
            body = response.read(MAX_CATALOG_BYTES + 1)
        if len(body) > MAX_CATALOG_BYTES:
            return []
        return select_catalog_gates(json.loads(body), pin)
    except (OSError, ValueError, HTTPError, URLError):
        print("donor: public OTA catalog unavailable; use an authorized gate or mirror", flush=True)
        return []



def page_gates(body, pin):
    """Find official public OTA gates on a release-specific HTML/Markdown page.

    A link is a candidate, never evidence of identity. The full archive still
    has to match both pinned digests and the pinned size before use.
    """
    body = unescape(body).replace("\\/", "/").replace("\\u0026", "&")
    if pin["version"] not in body:
        return []
    gates = []
    for match in re.finditer(r'https://[^\s<>"\x27\x60\\)]+', body):
        gate = match.group(0).rstrip(".,;")
        if is_gate(gate) and gate not in gates:
            gates.append(gate)
        if len(gates) >= 3:
            break
    return gates


def archive_gates(pin):
    """Read only the public, exact-release archive page; never bypass verification."""
    page = pin.get("release_archive_page")
    if not page or urlsplit(page).scheme != "https" or urlsplit(page).hostname != "yun.daxiaamu.com":
        return []
    req = Request(page, headers={"Accept": "text/html, text/plain, application/json",
                                "User-Agent": "veux-ota-ci/1.0"})
    try:
        with urlopen(req, timeout=25) as response:
            final = urlsplit(response.geturl())
            if final.scheme != "https" or final.hostname != "yun.daxiaamu.com":
                return []
            body = response.read(MAX_CATALOG_BYTES + 1)
        if len(body) <= MAX_CATALOG_BYTES:
            gates = page_gates(body.decode("utf-8", errors="replace"), pin)
            print(f"donor: release archive returned {len(gates)} public OTA candidate(s)", flush=True)
            return gates
    except (OSError, ValueError, HTTPError, URLError):
        print("donor: exact release archive unavailable", flush=True)
    return []


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def resolve_gate(gate):
    if not is_gate(gate):
        raise ValueError("Invalid official OPLUS downloadCheck endpoint")
    # Public OTA-client protocol, not an account credential. Do not send this
    # header to a third-party mirror or follow redirects with it.
    req = Request(gate, method="HEAD", headers={
        "User-Agent": "Dalvik/2.1.0 (Linux; Android 16)",
        "userId": "oplus-ota|16002018",
        "Accept": "*/*", "Accept-Encoding": "identity"})
    try:
        with build_opener(NoRedirect).open(req, timeout=40) as response:
            status, location = response.status, response.headers.get("Location")
    except HTTPError as exc:
        status, location = exc.code, exc.headers.get("Location")
        exc.close()
    except (OSError, URLError, ValueError):
        raise ValueError("OPLUS gate unavailable") from None
    if status not in (301, 302, 303, 307, 308) or not location:
        raise ValueError("OPLUS gate did not issue a CDN redirect")
    direct = urljoin(gate, location)
    if not official_https(direct) or is_gate(direct):
        raise ValueError("OPLUS gate returned an unexpected redirect")
    return direct


def transfer_gate(gate, partial, expected_size, budget=5400):
    """Resolve again on transport/expiry errors and retain valid range progress."""
    deadline = time.monotonic() + budget
    reset = False
    for attempt in range(8):
        remaining = int(deadline - time.monotonic())
        if remaining <= 0:
            return False
        if partial.exists():
            size = partial.stat().st_size
            if size == expected_size:
                return True  # caller verifies both pinned hashes
            if size > expected_size:
                partial.unlink()
        try:
            direct = resolve_gate(gate)
        except ValueError:
            print("donor: gate resolution failed", flush=True)
            if attempt < 7:
                time.sleep(min(15, max(0, deadline - time.monotonic())))
            continue
        args = ["curl", "--config", "-", "--http1.1", "--fail", "--location",
                "--proto", "=https", "--proto-redir", "=https", "--silent",
                "--connect-timeout", "30", "--speed-limit", "10240",
                "--speed-time", "90", "--max-time", str(max(1, remaining)),
                "--output", str(partial)]
        if partial.exists() and partial.stat().st_size:
            args += ["--continue-at", "-"]
        try:
            rc = subprocess.run(args, input='url = "' + direct + '"\n',
                                text=True, timeout=remaining + 10).returncode
        except subprocess.TimeoutExpired:
            rc = 28
        if rc == 0 and partial.exists() and partial.stat().st_size == expected_size:
            return True
        if rc in (33, 36) and not reset:
            # Server cannot resume this transfer. Restart once, never append a
            # full HTTP 200 body to a partial file.
            partial.unlink(missing_ok=True)
            reset = True
        print(f"donor: refreshing CDN link (attempt {attempt+1}/8, curl {rc})", flush=True)
        if attempt < 7:
            time.sleep(min(10, max(0, deadline - time.monotonic())))
    return False
