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


def set_auth(username: str, password: str):
    """Store a web-login user (PBKDF2-SHA256). Enables the login page."""
    salt = secrets.token_hex(16)
    data = load()
    data["auth"] = {"user": username.strip(), "salt": salt,
                    "hash": _hash_password(password, salt), "rounds": _PBKDF2_ROUNDS}
    _write(data)


def get_auth():
    return load().get("auth")


def auth_enabled() -> bool:
    return bool(get_auth())


def clear_auth():
    data = load()
    changed = data.pop("auth", None) is not None
    if changed:
        _write(data)
    return changed


def verify_auth(username: str, password: str) -> bool:
    a = get_auth()
    if not a:
        return False
    try:
        expected = a["hash"]
        got = hashlib.pbkdf2_hmac("sha256", (password or "").encode("utf-8"),
                                  bytes.fromhex(a["salt"]), a.get("rounds", _PBKDF2_ROUNDS)).hex()
    except (KeyError, ValueError):
        return False
    user_ok = hmac.compare_digest(username or "", a.get("user", ""))
    pass_ok = hmac.compare_digest(got, expected)
    return user_ok and pass_ok
