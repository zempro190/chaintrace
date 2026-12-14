from __future__ import annotations

import json

import pytest

from app import admin_auth, curated
from app.config import settings

KEY = "unit-test-admin-key-123456"
HEADERS = {"X-ChainTrace-Session": "admin-test"}


@pytest.fixture(autouse=True)
def _fresh_throttle():
    admin_auth.clear_sessions()
    """Login throttling is process-global; tests must not inherit each other's lockouts."""
    admin_auth._FAILURES.clear()
    admin_auth._LOCKED_UNTIL.clear()
    yield
    admin_auth._FAILURES.clear()
    admin_auth._LOCKED_UNTIL.clear()


def _login(client, username: str = "rana"):
    response = client.post("/api/admin/login", json={"username": username, "key": KEY})
    assert response.status_code == 200, response.text
    return response


# ---------------------------------------------------------------------------
# auth
# ---------------------------------------------------------------------------


def test_admin_routes_reject_anonymous_access(client):
    assert client.get("/api/admin/overview").status_code == 401
    assert client.get("/api/admin/advisories").status_code == 401
    assert client.get("/api/admin/audit").status_code == 401


def test_wrong_key_is_rejected_and_right_key_opens_a_session(client):
    wrong = client.post("/api/admin/login", json={"username": "rana", "key": "not-the-key"})
    assert wrong.status_code == 401
    assert wrong.json()["detail"] == "Wrong username, password or code."  # no hint about which part failed

    _login(client)
    assert client.get("/api/admin/session").json()["authenticated"] is True
    assert client.get("/api/admin/overview").status_code == 200


def test_session_cookie_is_hardened(client):
    response = _login(client)
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert "path=/" in cookie


def test_tampered_cookie_is_rejected(client):
    _login(client)
    cookie = client.cookies.get(admin_auth.COOKIE_NAME)
    client.cookies.set(admin_auth.COOKIE_NAME, cookie[:-3] + "abc")
    assert client.get("/api/admin/overview").status_code == 401


def test_writes_require_the_admin_header(client):
    _login(client)
    without = client.post("/api/admin/advisories", json={"package": "left-pad", "affected": "*"})
    assert without.status_code == 403
    with_header = client.post(
        "/api/admin/advisories",
        json={"package": "left-pad", "affected": "*"},
        headers={admin_auth.ADMIN_HEADER: "1"},
    )
    assert with_header.status_code == 201


def test_logout_clears_the_session(client):
    _login(client)
    client.post("/api/admin/logout")
    assert client.get("/api/admin/overview").status_code == 401


def test_admin_is_disabled_without_a_key(client, monkeypatch):
    monkeypatch.setattr(settings, "admin_key", "")
    monkeypatch.setattr(settings, "admin_key_hash", "")
    state = client.get("/api/admin/session").json()
    assert state["enabled"] is False
    assert client.get("/api/admin/overview").status_code == 503
    # no default password is ever accepted
    assert client.post("/api/admin/login", json={"username": "admin", "key": "admin"}).status_code == 503


def test_repeated_failures_lock_the_client(client, monkeypatch):
    monkeypatch.setattr(admin_auth, "_LOCKOUT", 60)
    for _ in range(5):
        client.post("/api/admin/login", json={"username": "rana", "key": "wrong"})
    locked = client.post("/api/admin/login", json={"username": "rana", "key": KEY})
    assert locked.status_code == 429
    assert "attempts" in locked.json()["detail"].lower()


def test_username_must_also_match(client):
    wrong_user = client.post("/api/admin/login", json={"username": "someone-else", "key": KEY})
    assert wrong_user.status_code == 401
    empty_user = client.post("/api/admin/login", json={"key": KEY})
    assert empty_user.status_code == 401
    _login(client)


def test_only_the_newest_login_stays_valid(client, monkeypatch):
    monkeypatch.setattr(settings, "admin_single_session", True)
    first = client.cookies.get(admin_auth.COOKIE_NAME)
    assert first is None  # nothing before login

    _login(client)
    first_token = client.cookies.get(admin_auth.COOKIE_NAME)
    assert client.get("/api/admin/overview").status_code == 200

    # A second sign-in (other device) makes the first token stale.
    _login(client)
    client.cookies.set(admin_auth.COOKIE_NAME, first_token)
    assert client.get("/api/admin/overview").status_code == 401


def test_ip_allowlist_blocks_other_addresses(client, monkeypatch):
    monkeypatch.setattr(settings, "admin_ips", "203.0.113.9")
    blocked = client.post("/api/admin/login", json={"username": "rana", "key": KEY})
    assert blocked.status_code == 403

    monkeypatch.setattr(settings, "admin_ips", "")
    _login(client)


def test_session_reports_the_owner_identity(client):
    state = client.get("/api/admin/session").json()
    assert state["user"] == settings.admin_user
    assert state["single_session"] is True
    assert "ip_allowed" in state


# ---------------------------------------------------------------------------
# curated advisories
# ---------------------------------------------------------------------------


def test_curated_advisory_lifecycle(client):
    _login(client)
    created = client.post(
        "/api/admin/advisories",
        json={
            "package": "requests",
            "ecosystem": "pypi",
            "affected": "<2.31.0",
            "severity": "critical",
            "cvss_score": 9.1,
            "summary": "Internal finding: header injection in our wrapper",
            "details": "Reported by the platform team; no public advisory exists.",
            "fixed_version": "2.31.0",
        },
        headers={admin_auth.ADMIN_HEADER: "1"},
    )
    assert created.status_code == 201, created.text
    advisory = created.json()["advisory"]
    assert advisory["advisory_id"].startswith("CT-")
    assert advisory["ecosystem"] == "PyPI"

    listed = client.get("/api/admin/advisories").json()
    assert listed["total"] >= 1

    updated = client.put(
        f"/api/admin/advisories/{advisory['advisory_id']}",
        json={"severity": "medium"},
        headers={admin_auth.ADMIN_HEADER: "1"},
    )
    assert updated.status_code == 200
    assert updated.json()["advisory"]["severity"] == "medium"

    deleted = client.delete(f"/api/admin/advisories/{advisory['advisory_id']}", headers={admin_auth.ADMIN_HEADER: "1"})
    assert deleted.status_code == 200


def test_curated_advisory_validation(client):
    _login(client)
    response = client.post(
        "/api/admin/advisories",
        json={"package": "", "affected": "not-a-range", "severity": "banana", "cvss_score": 42, "url": "ftp://x"},
        headers={admin_auth.ADMIN_HEADER: "1"},
    )
    assert response.status_code == 422
    detail = response.json()["detail"]
    assert "Package name" in detail and "Affected range" in detail and "Severity" in detail


def test_import_and_export_round_trip(client):
    _login(client)
    payload = {
        "advisories": [
            {"package": "internal-sdk", "ecosystem": "npm", "affected": ">=1.0.0,<1.4.2", "severity": "high"},
            {"package": "internal-sdk", "ecosystem": "npm", "affected": "*(bad)", "severity": "high"},
        ]
    }
    result = client.post("/api/admin/advisories/import", json=payload, headers={admin_auth.ADMIN_HEADER: "1"})
    assert result.status_code == 200
    body = result.json()
    assert body["created"] == 1
    assert body["errors"] and "Affected range" in body["errors"][0]

    exported = client.get("/api/admin/advisories/export").json()
    assert any(item["package"] == "internal-sdk" for item in exported["advisories"])


def test_curated_advisory_appears_in_a_scan(client, monkeypatch):
    from app.advisories import LookupMeta

    _login(client)
    created = client.post(
        "/api/admin/advisories",
        json={
            "package": "requests",
            "ecosystem": "pypi",
            "affected": "<2.31.0",
            "severity": "high",
            "summary": "Internal advisory for requests",
            "fixed_version": "2.31.0",
        },
        headers={admin_auth.ADMIN_HEADER: "1"},
    )
    advisory_id = created.json()["advisory"]["advisory_id"]

    # No OSV data at all: the curated row is the only reason a finding exists.
    monkeypatch.setattr(
        "app.advisories.AdvisoryService._lookup_osv",
        lambda self, components: ({}, LookupMeta("live", "2026-01-01T00:00:00", 0)),
    )
    scan = client.post(
        "/api/scans",
        json={"filename": "requirements.txt", "project_name": "curated-check", "content": "requests==2.0.0\n"},
        headers=HEADERS,
    )
    assert scan.status_code in {200, 201}, scan.text
    body = scan.json()
    finding = next(item for item in body["findings"] if item["advisory_id"] == advisory_id)
    assert finding["severity_label"] == "high"
    assert finding["fixed_version"] == "2.31.0"
    assert finding["remediation"]["steps"]
    assert body["summary"]["component_count"] == 1
    assert any("curated" in warning.lower() for warning in body["summary"]["warnings"])


# ---------------------------------------------------------------------------
# overview, scans, audit
# ---------------------------------------------------------------------------


def test_overview_and_scan_inventory(client):
    _login(client)
    client.post(
        "/api/scans",
        json={"filename": "requirements.txt", "project_name": "admin-view", "content": "flask==2.0.0\n"},
        headers=HEADERS,
    )
    overview = client.get("/api/admin/overview").json()
    assert overview["counts"]["scans"] >= 1
    assert overview["environment"]["version"] == settings.version

    scans = client.get("/api/admin/scans").json()
    assert scans["total"] >= 1
    assert all("session" in row for row in scans["scans"])

    scan_id = scans["scans"][0]["id"]
    assert client.delete(f"/api/admin/scans/{scan_id}", headers={admin_auth.ADMIN_HEADER: "1"}).status_code == 200


def test_security_audit_runs_and_reports_checks(client):
    _login(client)
    audit = client.get("/api/admin/audit")
    assert audit.status_code == 200
    body = audit.json()
    keys = {check["key"] for check in body["checks"]}
    assert {"headers", "admin_required", "cookie_flags", "isolation", "upload_limit", "injection", "rate_limit"} <= keys
    assert body["counts"]["fail"] == 0, [c for c in body["checks"] if c["status"] == "fail"]
    assert body["passed"] is True


def test_settings_expose_limits_without_secrets(client):
    _login(client)
    body = client.get("/api/admin/settings").json()
    assert body["limits"]["max_upload_bytes"] == settings.max_upload_bytes
    assert "key_storage" in body["security"]
    serialised = json.dumps(body).lower()
    assert KEY.lower() not in serialised


# ---------------------------------------------------------------------------
# curated helpers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "version,spec,expected",
    [
        ("1.2.0", "<1.2.3", True),
        ("1.2.3", "<1.2.3", False),
        ("2.0.0", ">=1.0,<2.1", True),
        ("2.1.0", ">=1.0,<2.1", False),
        ("4.17.21", "*", True),
        ("4.17.21", "=4.17.21", True),
        ("4.17.21", "=4.17.20", False),
        (None, "*", False),
    ],
)
def test_version_spec_matching(version, spec, expected):
    assert curated.version_matches(version, spec) is expected


def test_wrong_username_costs_the_same_scrypt_work(client, monkeypatch):
    """The scrypt step must run even for a wrong owner id, or the response time leaks the id."""
    calls: list[str] = []
    real = admin_auth.verify_key

    def counting(key: str, encoded: str) -> bool:
        calls.append(key)
        return real(key, encoded)

    monkeypatch.setattr(admin_auth, "verify_key", counting)
    response = client.post("/api/admin/login", json={"username": "someone-else", "key": "guess"})
    assert response.status_code == 401
    assert calls, "verify_key must be called even when the username is wrong"


# ---------------------------------------------------------------------------
# two-step verification (TOTP)
# ---------------------------------------------------------------------------

ADMIN_WRITE = {"X-ChainTrace-Admin": "1"}


@pytest.fixture()
def totp_file(tmp_path, monkeypatch):
    path = tmp_path / ".admin-totp.txt"
    monkeypatch.setenv("CHAINTRACE_TOTP_FILE", str(path))
    monkeypatch.delenv("CHAINTRACE_ADMIN_TOTP_SECRET", raising=False)
    from app import totp

    totp._LAST_STEP.clear()
    yield path
    totp._LAST_STEP.clear()


def test_totp_matches_the_rfc6238_vectors():
    from app import totp

    # RFC 6238, SHA-1 secret "12345678901234567890", truncated to the 6 digits we use.
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode()
    assert totp.code_at(secret, 59) == "287082"
    assert totp.code_at(secret, 1111111109) == "081804"


def test_totp_accepts_drift_and_rejects_old_windows():
    from app import totp

    now = 1_700_000_000
    behind = totp.generate_secret()
    assert totp.verify(behind, totp.code_at(behind, now - 30), now)  # phone one step slow
    ahead = totp.generate_secret()
    assert totp.verify(ahead, totp.code_at(ahead, now + 30), now)  # phone one step fast

    secret = totp.generate_secret()
    assert totp.verify(secret, totp.code_at(secret, now), now)
    # Once a newer window is used, an older code stops working (no replays later on).
    assert not totp.verify(secret, totp.code_at(secret, now - 30), now)
    assert not totp.verify(secret, totp.code_at(secret, now - 300), now)
    assert not totp.verify(secret, "12345", now)
    assert not totp.verify(secret, "abcdef", now)


def test_login_requires_a_code_once_enabled(client, totp_file):
    from app import totp

    _login(client)
    setup = client.post("/api/admin/totp/enroll", headers=ADMIN_WRITE).json()
    assert len(setup["secret"]) == 32
    assert setup["uri"].startswith("otpauth://totp/CHAINTRACE:rana?secret=")
    confirmed = client.post("/api/admin/totp/confirm", json={"code": totp.code_at(setup["secret"])}, headers=ADMIN_WRITE)
    assert confirmed.status_code == 200
    assert totp_file.exists()

    client.post("/api/admin/logout", headers=ADMIN_WRITE)
    assert client.post("/api/admin/login", json={"username": "rana", "key": KEY}).status_code == 401
    assert client.post("/api/admin/login", json={"username": "rana", "key": KEY, "code": "000000"}).status_code == 401
    code = totp.code_at(totp_file.read_text().strip())
    ok = client.post("/api/admin/login", json={"username": "rana", "key": KEY, "code": code})
    assert ok.status_code == 200, ok.text
    assert ok.json()["authenticated"] is True


def test_wrong_code_consumes_an_attempt(client, totp_file):
    from app import totp

    _login(client)
    setup = client.post("/api/admin/totp/enroll", headers=ADMIN_WRITE).json()
    client.post("/api/admin/totp/confirm", json={"code": totp.code_at(setup["secret"])}, headers=ADMIN_WRITE)
    client.post("/api/admin/logout", headers=ADMIN_WRITE)

    first = client.post("/api/admin/login", json={"username": "rana", "key": KEY, "code": "000000"})
    assert first.status_code == 401
    state = client.get("/api/admin/session").json()
    assert state["attempts_left"] == 4


def test_two_step_can_only_be_switched_off_with_a_code(client, totp_file):
    from app import totp

    _login(client)
    setup = client.post("/api/admin/totp/enroll", headers=ADMIN_WRITE).json()
    client.post("/api/admin/totp/confirm", json={"code": totp.code_at(setup["secret"])}, headers=ADMIN_WRITE)

    assert client.post("/api/admin/totp/disable", json={}, headers=ADMIN_WRITE).status_code == 401
    code = totp.code_at(totp.load_secret())
    assert client.post("/api/admin/totp/disable", json={"code": code}, headers=ADMIN_WRITE).status_code == 200
    assert not totp_file.exists()


def test_enrolling_does_not_activate_before_confirmation(client, totp_file):
    from app import totp

    _login(client)
    client.post("/api/admin/totp/enroll", headers=ADMIN_WRITE)
    assert totp.is_enabled() is False  # not saved yet
    client.post("/api/admin/logout", headers=ADMIN_WRITE)
    assert client.post("/api/admin/login", json={"username": "rana", "key": KEY}).status_code == 200


def test_totp_secret_can_be_supplied_by_the_environment(monkeypatch, tmp_path):
    """The shipped owner build puts the secret in .env instead of a file."""
    from app import totp

    monkeypatch.setenv("CHAINTRACE_TOTP_FILE", str(tmp_path / "none.txt"))
    monkeypatch.setattr(settings, "admin_totp_secret", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    assert totp.is_enabled() is True
    assert totp.load_secret() == "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def test_session_cookie_does_not_transfer_between_installs(tmp_path, monkeypatch):
    """Two copies of the same build must not accept each other's cookies."""
    from app import admin_auth

    monkeypatch.delenv("CHAINTRACE_ADMIN_SECRET", raising=False)
    monkeypatch.setattr(admin_auth, "_INSTALL_SECRET", None)
    monkeypatch.setattr(settings, "session_secret_file", str(tmp_path / "one"))

    token_one = admin_auth.issue_token()
    assert admin_auth.read_token(token_one) is not None

    # Simulate a second install: same password hash, different random session key.
    monkeypatch.setattr(admin_auth, "_INSTALL_SECRET", None)
    monkeypatch.setattr(settings, "session_secret_file", str(tmp_path / "two"))
    admin_auth.clear_sessions()
    assert admin_auth.read_token(token_one) is None
    assert admin_auth.read_token(admin_auth.issue_token()) is not None
