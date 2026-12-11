"""Small settings store for the NVD API key.

Key lookup order:  --api-key flag  >  NVD_API_KEY environment variable  >  saved config file.
Config file: ~/.config/cvecorr/config.json (Linux/macOS) or %APPDATA%\\cvecorr\\config.json (Windows),
written with owner-only permissions (600).
"""
import json
import os
import re
from pathlib import Path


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
