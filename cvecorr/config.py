"""Small settings store for the NVD API key.

Key lookup order:  --api-key flag  >  NVD_API_KEY environment variable  >  saved config file.
Config file: ~/.config/cvecorr/config.json (Linux/macOS) or %APPDATA%\\cvecorr\\config.json (Windows),
written with owner-only permissions (600).
"""
import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path

_PBKDF2_ROUNDS = 200_000


def config_path() -> Path:
    if os.name == "nt" and os.environ.get("APPDATA"):
        base = Path(os.environ["APPDATA"]) / "cvecorr"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "cvecorr"
    return Path(os.environ.get("CVECORR_CONFIG", base / "config.json"))


def load() -> dict:
    p = config_path()
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {}


def _write(data: dict):
    p = config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def saved_key() -> str:
    return load().get("nvd_api_key", "") or ""


def valid_key_format(key: str) -> bool:
    # NVD keys are UUIDs (8-4-4-4-12 hex); accept any 20-64 char token of safe characters.
    return bool(re.fullmatch(r"[A-Za-z0-9-]{20,64}", key or ""))


def save_key(key: str):
    data = load()
    data["nvd_api_key"] = key.strip()
    _write(data)


def remove_key():
    data = load()
    if data.pop("nvd_api_key", None) is not None:
        _write(data)


def resolve_key(cli_key=None):
    """Return (key, source) where source is 'flag', 'environment', 'saved' or ''."""
    if cli_key:
        return cli_key, "flag"
    if os.environ.get("NVD_API_KEY"):
        return os.environ["NVD_API_KEY"], "environment"
    k = saved_key()
    return (k, "saved") if k else ("", "")


def mask(key: str) -> str:
    if not key:
        return ""
    return ("•" * 8) + key[-4:]


# --------------------------------------------------------------- web auth
def get_secret_key() -> str:
    """Stable Flask session secret, persisted so logins survive restarts."""
    data = load()
    k = data.get("secret_key")
    if not k:
        k = secrets.token_hex(32)
        data["secret_key"] = k
        _write(data)
    return k


def _hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), _PBKDF2_ROUNDS).hex()


ROLES = ("admin", "user")
DEFAULT_USER = "redadmin"
DEFAULT_PASS = "redadmin"


def _make_user(username: str, password: str, role: str = "user", must_change: bool = False) -> dict:
    salt = secrets.token_hex(16)
    return {"user": username.strip(), "salt": salt, "hash": _hash_password(password, salt),
            "rounds": _PBKDF2_ROUNDS, "role": role if role in ROLES else "user",
            "must_change": bool(must_change)}


def _migrate(data: dict) -> dict:
    """Upgrade a legacy single-user {'auth': {...}} store to the users list in place."""
    if "users" not in data and data.get("auth"):
        a = dict(data["auth"])
        a.setdefault("role", "admin")
        a.setdefault("must_change", False)
        data["users"] = [a]
        data.pop("auth", None)
    return data


def users() -> list:
    return _migrate(load()).get("users", []) or []


def get_user(username: str):
    u = (username or "").strip()
    for x in users():
        if x.get("user") == u:
            return x
    return None


def user_role(username: str):
    x = get_user(username)
    return x.get("role") if x else None


def auth_disabled() -> bool:
    return bool(load().get("auth_disabled"))


def auth_enabled() -> bool:
    """Login is on when it has not been explicitly disabled and at least one user exists."""
    return (not auth_disabled()) and bool(users())


def add_user(username: str, password: str, role: str = "user", must_change: bool = False):
    """Create or replace a user. Turns the login on (clears any 'disabled' flag)."""
    data = _migrate(load())
    u = (username or "").strip()
    lst = [x for x in (data.get("users") or []) if x.get("user") != u]
    lst.append(_make_user(u, password, role, must_change))
    data["users"] = lst
    data["auth_disabled"] = False
    _write(data)


def delete_user(username: str) -> bool:
    data = _migrate(load())
    u = (username or "").strip()
    lst = data.get("users") or []
    kept = [x for x in lst if x.get("user") != u]
    data["users"] = kept
    _write(data)
    return len(kept) != len(lst)


def set_password(username: str, password: str, must_change: bool = False) -> bool:
    data = _migrate(load())
    u = (username or "").strip()
    for x in data.get("users") or []:
        if x.get("user") == u:
            x["salt"] = secrets.token_hex(16)
            x["hash"] = _hash_password(password, x["salt"])
            x["rounds"] = _PBKDF2_ROUNDS
            x["must_change"] = bool(must_change)
            _write(data)
            return True
    return False


def verify_user(username: str, password: str):
    """Return the stored user dict on success, else None."""
    x = get_user(username)
    salt = x["salt"] if x else "00" * 16
    rounds = x.get("rounds", _PBKDF2_ROUNDS) if x else _PBKDF2_ROUNDS
    try:
        got = hashlib.pbkdf2_hmac("sha256", (password or "").encode("utf-8"),
                                  bytes.fromhex(salt), rounds).hex()
    except (KeyError, ValueError):
        return None
    if x and hmac.compare_digest(got, x.get("hash", "")):
        return x
    return None


def disable_auth() -> bool:
    """Turn the login off (UI runs open). Remembered across restarts so it is not re-seeded."""
    data = _migrate(load())
    data["auth_disabled"] = True
    data["users"] = []
    _write(data)
    return True


def enable_auth():
    """Turn the login back on and seed the default admin if there are no users."""
    data = load()
    data["auth_disabled"] = False
    _write(data)
    return ensure_default_user()


def ensure_default_user():
    """Seed redadmin/redadmin (admin, must change password) when auth is on but no users exist."""
    if auth_disabled() or users():
        return None
    add_user(DEFAULT_USER, DEFAULT_PASS, role="admin", must_change=True)
    return DEFAULT_USER


# --- backward-compatible single-user shims (used by older callers and tests) ---
def set_auth(username: str, password: str, role: str = "admin", must_change: bool = False):
    add_user(username, password, role=role, must_change=must_change)


def get_auth():
    lst = users()
    return lst[0] if lst else None


def clear_auth() -> bool:
    data = _migrate(load())
    had = bool(data.get("users"))
    data["users"] = []
    _write(data)
    return had


def verify_auth(username: str, password: str) -> bool:
    return verify_user(username, password) is not None
