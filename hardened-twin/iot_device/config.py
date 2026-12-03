"""Hardened configuration for the IIoT Smart Controller (Hardened Twin).

Replaces the hardcoded SECRET_KEY fallback with a persisted per-install
random key, hardens session cookie flags (HttpOnly, SameSite=Lax, 8 h lifetime),
and keeps all API/GPIO configuration compatible with the vulnerable reference.
"""

import os
import secrets
from datetime import timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = "/var/lib/iot-device/iot.db"
WEAK_DEFAULT_SECRETS = frozenset({"", "iot-device-secret-2026", "changeme", "secret"})


def _default_db_path() -> str:
    parent = Path(DEFAULT_DB_PATH).parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
        if os.access(parent, os.W_OK):
            return DEFAULT_DB_PATH
    except OSError:
        pass
    local = BASE_DIR / "data"
    local.mkdir(parents=True, exist_ok=True)
    return str(local / "iot.db")


def load_or_create_secret_key(db_path: str, env_secret: str | None = None) -> str:
    """Return a strong SECRET_KEY, rejecting known hardcoded defaults."""
    if env_secret and env_secret.strip() not in WEAK_DEFAULT_SECRETS:
        return env_secret.strip()
    key_path = Path(db_path).with_name("secret.key")
    if key_path.exists():
        val = key_path.read_text(encoding="utf-8").strip()
        if val and val not in WEAK_DEFAULT_SECRETS:
            return val
    key_path.parent.mkdir(parents=True, exist_ok=True)
    generated = secrets.token_hex(32)
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(generated + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return generated


class Config:
    DB_PATH = os.environ.get("DB_PATH") or _default_db_path()
    SECRET_KEY = os.environ.get("SECRET_KEY", "")
    BIND_ADDR = os.environ.get("BIND_ADDR", "127.0.0.1")
    PORT = int(os.environ.get("PORT", "8080"))
    GPIO_ENABLED = os.environ.get("GPIO_ENABLED", "0")
    FIRMWARE = os.environ.get("FIRMWARE", "1.0.0-hardened")
    DEVICE_NAME = os.environ.get("DEVICE_NAME", "IIoT-SmartController-01")

    PING_TIMEOUT_SECONDS = int(os.environ.get("PING_TIMEOUT_SECONDS", "10"))
    OUTPUT_LIMIT = int(os.environ.get("OUTPUT_LIMIT", "4096"))
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", str(64 * 1024)))
    EVENTS_MAX_ROWS = int(os.environ.get("EVENTS_MAX_ROWS", "10000"))
    DIAG_CONCURRENCY = int(os.environ.get("DIAG_CONCURRENCY", "3"))

    # Hardened session cookie flags (CWE-614 / CWE-1004 / CWE-352).
    # SECURE stays False on plain HTTP LAN unless ENABLE_TLS=1 is explicitly set.
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SECURE = os.environ.get("ENABLE_TLS", "0") == "1"
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    DEBUG = False
    TESTING = False
