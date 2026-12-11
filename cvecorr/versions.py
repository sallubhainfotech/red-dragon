"""Version cleaning and comparison.

Scanner version strings are messy ("7.2p2 Ubuntu 4ubuntu2.10", "5.0.51a-3ubuntu5",
"3.X - 4.X"). We extract one concrete version and compare it token by token so that
range checks like "< 7.3" or ">= 2.4.0, <= 2.4.49" are exact, not name-based.
"""
import re

# Tokens that mean "before the release" (2.0rc1 < 2.0). Anything else that is
# alphabetic (p1, a, f, sp1 ...) is treated as "after" (7.2p2 > 7.2, 1.0.1f > 1.0.1).
PRE_RELEASE = {"alpha", "beta", "rc", "pre", "preview", "dev", "snapshot", "cr", "ea", "m"}

_TOKEN = re.compile(r"\d+|[a-zA-Z]+")
_VERSION_IN_TEXT = re.compile(
    r"(?<![\w.])v?(\d+(?:\.\d+)+(?:[a-z]{1,8}\d*)?)(?:[-_.~]?((?:rc|beta|alpha|pre)\d*))?",
    re.IGNORECASE,
)
_BACKPORT = re.compile(r"ubuntu|debian|deb\d|\+deb|\.el\d|el\d_|centos|rhel|red ?hat|fedora|suse|amzn",
                       re.IGNORECASE)


def tokenize(v: str):
    return [int(t) if t.isdigit() else t.lower() for t in _TOKEN.findall(v or "")]


def clean_version(raw: str) -> str:
    """Return one concrete dotted version from a scanner string, or '' if none.

    '3.X - 4.X' (a guess range from Nmap) deliberately returns '' because it is
    not an exact version.
    """
    if not raw:
        return ""
    raw = raw.strip()
    raw = re.sub(r"^\d+:", "", raw)  # Debian epoch "1:2.3.4"
    m = _VERSION_IN_TEXT.search(raw)
    if not m:
        return ""
    v = m.group(1)
    if m.group(2):
        v += m.group(2).lower()
    # Reject wildcard-looking versions like 2.x
    if re.search(r"\.x\b", raw[m.start():m.end() + 2], re.IGNORECASE):
        return ""
    return v


def split_base(v: str):
    """'7.2p2' -> ('7.2', 'p2'); '2.3.4' -> ('2.3.4', '')."""
    m = re.match(r"^(\d+(?:\.\d+)*)[._-]?(.*)$", v or "")
    if not m:
        return v, ""
    return m.group(1), m.group(2)


def backport_possible(*texts: str) -> bool:
    """Distro packages often backport fixes without changing upstream version."""
    return any(t and _BACKPORT.search(t) for t in texts)


def compare(a: str, b: str) -> int:
    """Return -1, 0, 1 like a classic cmp()."""
    ta, tb = tokenize(a), tokenize(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            px, py = x in PRE_RELEASE, y in PRE_RELEASE
            if px != py:
                return -1 if px else 1
            return -1 if x < y else 1
        # number vs letters at the same position: the number wins
        return -1 if isinstance(x, str) else 1

    if len(ta) == len(tb):
        return 0
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    rest = longer[min(len(ta), len(tb)):]
    if all(t == 0 for t in rest):           # 2.4 == 2.4.0
        return 0
    first = rest[0]
    if isinstance(first, str) and first in PRE_RELEASE:   # 2.0rc1 < 2.0
        return -sign
    return sign


def eq(a, b):
    return compare(a, b) == 0
