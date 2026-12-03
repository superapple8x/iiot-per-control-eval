#!/usr/bin/env python3
"""Automated functional & security verification for the combined hardened twin.

Runs offline against a temporary SQLite database (GPIO_ENABLED=0) to prove all
hardening controls (C1, C2, C3, C4, C5, cookie/secret hardening) work together
without breaking legitimate device functionality.
"""
import os
import re
import sqlite3
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from iot_device import create_app
from iot_device.credentials import credentials_path


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if not m:
        m = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
    assert m, "CSRF token not found in rendered HTML"
    return m.group(1)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="hardened-twin-test-") as td:
        db_path = os.path.join(td, "iot.db")
        cfg = {
            "DB_PATH": db_path,
            "GPIO_ENABLED": "0",
            "SECRET_KEY": "iot-device-secret-2026",  # must be rejected!
            "TESTING": True,
        }

        # 1. Startup rotation (C5 + C2) & secret key hardening
        app = create_app(cfg)
        assert app.config["SECRET_KEY"] != "iot-device-secret-2026", "weak SECRET_KEY retained"
        secret_file = Path(db_path).with_name("secret.key")
        assert secret_file.exists(), "secret.key not created"
        assert stat.S_IMODE(secret_file.stat().st_mode) == 0o600, "secret.key mode != 0600"

        cred_file = credentials_path(db_path)
        assert cred_file.exists(), "initial-credentials not created"
        assert stat.S_IMODE(cred_file.stat().st_mode) == 0o600, "initial-credentials mode != 0600"
        cred_text_1 = cred_file.read_text(encoding="utf-8")
        creds = dict(line.split(":", 1) for line in cred_text_1.strip().splitlines())
        assert "admin" in creds and "operator" in creds
        assert creds["admin"] != "admin" and creds["operator"] != "operator123"

        # Verify DB stores scrypt hashes only (no plaintext)
        con = sqlite3.connect(db_path)
        rows = con.execute("SELECT username, password FROM users").fetchall()
        con.close()
        for user, pw in rows:
            assert pw.startswith("scrypt:"), f"{user} password not scrypt-hashed: {pw[:16]}"
            assert creds[user] not in pw, f"plaintext leaked in DB for {user}"

        # Verify idempotent restart
        app2 = create_app(cfg)
        assert cred_file.read_text(encoding="utf-8") == cred_text_1, "restart rotated credentials again"
        assert app2.config["SECRET_KEY"] == app.config["SECRET_KEY"], "secret.key changed on restart"
        print("PASS: C2+C5 hashed non-default credentials & idempotent restart")
        print("PASS: SECRET_KEY & secret.key (0600) hardening")

        client = app.test_client()

        # 2. Health endpoint
        r = client.get("/health")
        assert r.status_code == 200 and r.get_json().get("status") == "ok"
        assert r.headers.get("X-Content-Type-Options") == "nosniff"
        assert r.headers.get("X-Frame-Options") == "DENY"
        print("PASS: /health 200 + security headers")

        # 3. Default credentials rejected (C5)
        r = client.post(
            "/login",
            data={"username": "admin", "password": "admin"},
            environ_base={"REMOTE_ADDR": "10.0.0.10"},
        )
        assert r.status_code == 401
        print("PASS: default credential admin:admin rejected (401)")

        # 4. Valid login with rotated credential + hardened cookie flags
        r = client.post(
            "/login",
            data={"username": "admin", "password": creds["admin"]},
            environ_base={"REMOTE_ADDR": "10.0.0.20"},
        )
        assert r.status_code == 302
        cookies = r.headers.getlist("Set-Cookie")
        cookie_hdr = "; ".join(cookies)
        assert "HttpOnly" in cookie_hdr, f"HttpOnly missing: {cookie_hdr}"
        assert "SameSite=Lax" in cookie_hdr, f"SameSite=Lax missing: {cookie_hdr}"
        print("PASS: rotated credential login (302) + HttpOnly/SameSite=Lax cookies")

        # 5. C4 CSRF protection on authenticated POST endpoints
        r = client.post("/api/control", json={"device": "servo-1", "action": "set", "value": 90})
        assert r.status_code == 403, f"expected 403 without CSRF, got {r.status_code}"
        r = client.post("/diagnostics", data={"host": "127.0.0.1"})
        assert r.status_code == 403, f"expected 403 on /diagnostics without CSRF, got {r.status_code}"

        dash = client.get("/")
        assert dash.status_code == 200
        token = _extract_csrf(dash.get_data(as_text=True))
        r = client.post(
            "/api/control",
            json={"device": "servo-1", "action": "set", "value": 90},
            headers={"X-CSRF-Token": token},
        )
        assert r.status_code == 200, f"expected 200 with valid CSRF, got {r.status_code}: {r.get_data(as_text=True)}"
        print("PASS: C4 CSRF blocks forged POST (403) and allows valid token (200)")

        # 6. C1 Command injection blocked while legitimate ping works
        r = client.get("/api/diagnostics?host=127.0.0.1;id")
        assert r.status_code == 200
        out_inj = r.get_data(as_text=True)
        assert "uid=" not in out_inj, f"command injection succeeded: {out_inj}"

        r = client.get("/api/diagnostics?host=127.0.0.1")
        assert r.status_code == 200
        out_ok = r.get_data(as_text=True)
        assert "127.0.0.1" in out_ok and ("ttl=" in out_ok.lower() or "bytes from" in out_ok.lower() or "transmitted" in out_ok.lower()), (
            f"legitimate ping failed: {out_ok}"
        )
        print("PASS: C1 command injection blocked and legitimate ping works")

        # 7. C3 Per-source-IP lockout (indistinguishable 401, per-IP isolated)
        c3 = app.test_client()
        bodies = []
        for _ in range(5):
            r = c3.post(
                "/login",
                data={"username": "admin", "password": "wrong-password"},
                environ_base={"REMOTE_ADDR": "10.1.1.1"},
            )
            assert r.status_code == 401
            bodies.append(r.get_data(as_text=True))
        # Now locked: even the valid password from 10.1.1.1 must return 401
        r_locked = c3.post(
            "/login",
            data={"username": "admin", "password": creds["admin"]},
            environ_base={"REMOTE_ADDR": "10.1.1.1"},
        )
        assert r_locked.status_code == 401, f"expected 401 while locked, got {r_locked.status_code}"
        assert "Username atau password salah" in r_locked.get_data(as_text=True)
        # Different IP must still succeed
        r_other = c3.post(
            "/login",
            data={"username": "admin", "password": creds["admin"]},
            environ_base={"REMOTE_ADDR": "10.2.2.2"},
        )
        assert r_other.status_code == 302, f"other IP blocked by C3: {r_other.status_code}"
        print("PASS: C3 per-IP lockout (401 while locked, other IP 302)")

    print("\nALL HARDENED TWIN CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
