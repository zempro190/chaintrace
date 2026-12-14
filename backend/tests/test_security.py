"""Attacker-shaped requests: headers, CSRF, sizes, names, fixation."""

from __future__ import annotations

from app.admin_auth import ADMIN_HEADER
from app.api import clean_filename

KEY = "unit-test-admin-key-123456"


def _login(client):
    response = client.post("/api/admin/login", json={"username": "rana", "key": KEY})
    assert response.status_code == 200, response.text
    return response


def test_hardening_headers_are_present(client):
    for path in ("/api/health", "/api/meta"):
        headers = client.get(path).headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in headers["content-security-policy"]
        assert headers["cross-origin-opener-policy"] == "same-origin"
        assert headers["permissions-policy"]
        assert headers["referrer-policy"]


def test_admin_pages_are_not_indexed(client):
    assert client.get("/api/admin/session").headers.get("x-robots-tag") == "noindex, nofollow"


def test_admin_write_without_the_custom_header_is_refused(client):
    _login(client)
    assert client.delete("/api/admin/advisories/anything").status_code == 403


def test_cross_origin_admin_write_is_refused(client):
    _login(client)
    payload = {"advisory_id": "TEST-1", "package": "left-pad", "ecosystem": "npm",
               "affected": "<1.0.0", "severity": "low", "summary": "x"}
    evil = client.post("/api/admin/advisories", json=payload,
                       headers={ADMIN_HEADER: "1", "Origin": "https://evil.example"})
    assert evil.status_code == 403
    assert "Cross-origin" in evil.json()["detail"]

    same = client.post("/api/admin/advisories", json=payload,
                       headers={ADMIN_HEADER: "1", "Origin": "http://testserver"})
    assert same.status_code == 201


def test_oversized_json_to_the_console_is_capped(client):
    blob = "a" * (300 * 1024)
    response = client.post("/api/admin/login", json={"username": "rana", "key": blob})
    assert response.status_code == 413


def test_absurd_login_values_are_truncated(client):
    response = client.post("/api/admin/login",
                           json={"username": "rana" * 500, "key": "x" * 50_000, "code": "1" * 5_000})
    assert response.status_code == 401


def test_login_rotates_the_session_token(client):
    first = _login(client)
    old_token = first.cookies.get("chaintrace_admin")
    second = _login(client)
    new_token = second.cookies.get("chaintrace_admin")
    assert old_token and new_token and old_token != new_token
    # the previous token is no longer the active session
    stale = client.get("/api/admin/session", cookies={"chaintrace_admin": old_token})
    assert stale.json()["authenticated"] is False  # the old session is retired


def test_filenames_are_reduced_to_a_safe_basename():
    assert clean_filename("../../etc/passwd") == "passwd"
    win = "C:" + chr(92) + "Users" + chr(92) + "Rana" + chr(92) + "package-lock.json"
    assert clean_filename(win) == "package-lock.json"
    assert clean_filename('we"ird<>|name.json') == "weirdname.json"
    assert clean_filename("line\nbreak.json") == "linebreak.json"
    assert clean_filename("") == "upload.txt"
    assert clean_filename("...") == "upload.txt"
    long_name = clean_filename("a" * 400 + ".json")
    assert len(long_name) <= 120 and long_name.endswith(".json")


def test_control_characters_in_a_scan_name_still_scan(client):
    response = client.post(
        "/api/scans",
        files={"file": ("../doom\nlock.json", b'{"name":"x","version":"1.0.0","dependencies":{"lodash":"4.17.15"}}', "application/json")},
        data={"project_name": "<script>alert(1)</script>"},
        headers={"X-ChainTrace-Session": "sec-test-1"},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["project_name"] == "<script>alert(1)</script>"
    assert "/" not in body["filename"] and "\n" not in body["filename"]
