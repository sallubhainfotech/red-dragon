"""NVD API 2.0 client with on-disk cache and rate limiting.

API key is optional but strongly recommended (free):
    https://nvd.nist.gov/developers/request-an-api-key
Without key: 5 requests / 30 s.  With key: 50 requests / 30 s.
"""
import hashlib
import json
import os
import sys
import time
from pathlib import Path

BASE = "https://services.nvd.nist.gov/rest/json"
DEFAULT_CACHE = Path(os.environ.get("CVECORR_CACHE", Path.home() / ".cache" / "cvecorr"))


class NVDError(RuntimeError):
    pass


class NVDClient:
    def __init__(self, api_key=None, cache_dir=DEFAULT_CACHE, ttl_hours=24, offline=False, log=None):
        self.api_key = None
        self.set_api_key(api_key or os.environ.get("NVD_API_KEY"))
        self.cache_dir = Path(cache_dir) / "nvd"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.ttl = ttl_hours * 3600
        self.offline = offline
        self._last = 0.0
        self._mem = {}
        self.log = log or (lambda m: print(m, file=sys.stderr))

    def set_api_key(self, key):
        """Change the key at runtime (used by the web settings page)."""
        self.api_key = key or None
        self.delay = 0.7 if self.api_key else 6.5

    # ---------------------------------------------------------------- cache
    def _cache_path(self, endpoint, params):
        key = endpoint + "?" + "&".join(f"{k}={params[k]}" for k in sorted(params))
        return self.cache_dir / (hashlib.sha1(key.encode()).hexdigest() + ".json")

    def cache_put(self, endpoint, params, data):
        self._cache_path(endpoint, params).write_text(json.dumps(data))

    def _get(self, endpoint, params):
        path = self._cache_path(endpoint, params)
        if path.exists() and (self.offline or time.time() - path.stat().st_mtime < self.ttl):
            return json.loads(path.read_text())
        if self.offline:
            self.log(f"  [nvd] offline: no cached answer for {params.get('virtualMatchString') or params}")
            return {"totalResults": 0, "vulnerabilities": [], "products": []}

        import requests
        headers = {"User-Agent": "cvecorr/1.0"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        for attempt in range(6):
            wait = self.delay - (time.time() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.time()
            try:
                r = requests.get(f"{BASE}/{endpoint}", params=params, headers=headers, timeout=60)
            except requests.RequestException as e:
                self.log(f"  [nvd] network error: {e} (retry {attempt + 1})")
                time.sleep(5 * (attempt + 1))
                continue
            if r.status_code == 200:
                data = r.json()
                path.write_text(json.dumps(data))
                return data
            if r.status_code == 404:
                return {"totalResults": 0, "vulnerabilities": [], "products": []}
            if r.status_code in (403, 429, 500, 502, 503, 504):
                backoff = 10 * (attempt + 1)
                self.log(f"  [nvd] HTTP {r.status_code}, backing off {backoff}s")
                time.sleep(backoff)
                continue
            raise NVDError(f"NVD HTTP {r.status_code}: {r.text[:200]}")
        raise NVDError("NVD unreachable after retries")

    # ------------------------------------------------------------------ API
    def cves_for_product(self, part, vendor, product):
        """All CVEs whose configurations reference vendor:product (any version).

        Version filtering is done locally (see matcher.py) so every match is explainable.
        """
        from .cpe import to_match_string
        key = (part, vendor, product)
        if key in self._mem:
            return self._mem[key]
        match = to_match_string(part, vendor, product)
        out, start = [], 0
        while True:
            params = {"virtualMatchString": match, "resultsPerPage": 2000, "startIndex": start}
            data = self._get("cves/2.0", params)
            vulns = data.get("vulnerabilities", [])
            out += [v["cve"] for v in vulns if "cve" in v]
            total = data.get("totalResults", 0)
            start += len(vulns)
            if not vulns or start >= total:
                break
        self._mem[key] = out
        return out

    def search_products(self, keyword, limit=500):
        """CPE dictionary keyword search -> set of (part, vendor, product)."""
        from .cpe import parse_cpe
        data = self._get("cpes/2.0", {"keywordSearch": keyword, "resultsPerPage": limit, "startIndex": 0})
        found = []
        for p in data.get("products", []):
            pc = parse_cpe(p.get("cpe", {}).get("cpeName", ""))
            if pc:
                t = (pc["part"], pc["vendor"], pc["product"])
                if t not in found:
                    found.append(t)
        return found

    def ping(self, key=None):
        """HTTP status of a tiny NVD request (200 = OK). Tests `key` if given, else the current key."""
        import requests
        key = key if key is not None else self.api_key
        headers = {"apiKey": key} if key else {}
        r = requests.get(f"{BASE}/cves/2.0", params={"cveId": "CVE-2011-2523"}, headers=headers, timeout=30)
        return r.status_code
