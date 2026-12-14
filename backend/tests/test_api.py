from __future__ import annotations

import json

SESSION = {"X-ChainTrace-Session": "test-session-0001"}
OTHER = {"X-ChainTrace-Session": "test-session-0002"}


def _create(client, payload, headers=SESSION):
    response = client.post("/api/scans", json=payload, headers=headers)
    assert response.status_code == 201, response.text
    return response.json()


def test_health_and_meta(client):
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    meta = client.get("/api/meta")
    body = meta.json()
    assert {item["kind"] for item in body["inputs"]} == {
        "npm-lockfile",
        "pip-requirements",
        "npm-manifest",
        "project-archive",
    }
    assert body["limits"]["max_upload_bytes"] > 0
    assert "not proof" in body["disclaimer"]


def test_scan_create_returns_evidence(client, scan_payload, fake_advisories):
    scan = _create(client, scan_payload)
    assert scan["summary"]["component_count"] == 3
    assert scan["summary"]["finding_count"] == 2
    assert scan["summary"]["worst_severity"] == "critical"
    assert scan["status"] == "completed"
    assert scan["components"] and scan["graph"]["edges"]

    lodash_finding = next(item for item in scan["findings"] if "lodash" in item["component_key"])
    assert lodash_finding["risk_score"] > 0
    assert len(lodash_finding["risk_factors"]) == 5
    assert lodash_finding["fixed_version"]
    assert lodash_finding["dependency_path"][0] == "unit-test-app"
    assert lodash_finding["url"].startswith("https://osv.dev/")

    dev_component = next(item for item in scan["components"] if item["name"] == "jest")
    assert dev_component["scope"] == "dev"


def test_scan_lists_only_own_session_plus_demo(client, scan_payload, fake_advisories):
    scan = _create(client, scan_payload)
    mine = client.get("/api/scans", headers=SESSION).json()["scans"]
    assert any(item["id"] == scan["id"] for item in mine)

    theirs = client.get("/api/scans", headers=OTHER).json()["scans"]
    assert all(item["id"] != scan["id"] for item in theirs)

    assert client.get(f"/api/scans/{scan['id']}", headers=OTHER).status_code == 404
    assert client.get(f"/api/scans/{scan['id']}", headers=SESSION).status_code == 200


def test_object_level_authorization_on_exports(client, scan_payload, fake_advisories):
    scan = _create(client, scan_payload)
    for suffix in ("sbom", "report.json", "report.html"):
        assert client.get(f"/api/scans/{scan['id']}/{suffix}", headers=OTHER).status_code == 404


def test_sbom_export_is_valid_cyclonedx(client, scan_payload, fake_advisories):
    scan = _create(client, scan_payload)
    response = client.get(f"/api/scans/{scan['id']}/sbom", headers=SESSION)
    assert response.status_code == 200
    assert response.headers["x-sbom-valid"] == "true"
    assert "attachment" in response.headers["content-disposition"]
    bom = response.json()
    assert bom["bomFormat"] == "CycloneDX"
    assert len(bom["components"]) == 3


def test_report_html_is_self_contained_and_escaped(client, fake_advisories):
    payload = {
        "filename": "requirements.txt",
        "project_name": "<script>alert(1)</script>",
        "content": "flask==1.1.1\nlodash==4.17.15\n",
    }
    scan = _create(client, payload)
    response = client.get(f"/api/scans/{scan['id']}/report.html", headers=SESSION)
    assert response.status_code == 200
    html = response.text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html
    assert "CycloneDX" not in html
    assert "Scope and evidence" in html


def test_what_if_simulation(client, scan_payload, fake_advisories):
    scan = _create(client, scan_payload)
    lodash = next(item for item in scan["components"] if item["name"] == "lodash")
    response = client.post(
        f"/api/scans/{scan['id']}/what-if",
        json={"component_key": lodash["key"], "version": "4.17.21"},
        headers=SESSION,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["to_version"] == "4.17.21"
    assert body["before"]["count"] >= body["after"]["count"]
    assert "resolved" in body and "remaining" in body


def test_what_if_validates_version(client, scan_payload, fake_advisories):
    scan = _create(client, scan_payload)
    component = scan["components"][0]
    bad = client.post(
        f"/api/scans/{scan['id']}/what-if",
        json={"component_key": component["key"], "version": "not-a-version"},
        headers=SESSION,
    )
    assert bad.status_code == 400


def test_multipart_upload_path(client, fake_advisories):
    files = {
        "file": ("requirements.txt", b"flask==1.1.1\nrequests==2.19.0\n", "text/plain"),
    }
    response = client.post("/api/scans", files=files, headers=SESSION)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["ecosystem"] == "PyPI"
    assert body["summary"]["component_count"] == 2


def test_unsupported_input_returns_422(client, fake_advisories):
    response = client.post(
        "/api/scans",
        json={"filename": "notes.md", "content": "hello world, this is prose"},
        headers=SESSION,
    )
    assert response.status_code == 422
    assert "Unsupported input" in response.json()["detail"]


def test_binary_upload_is_rejected(client, fake_advisories):
    files = {"file": ("weird.txt", b"\x00\x01\x02binary", "text/plain")}
    response = client.post("/api/scans", files=files, headers=SESSION)
    assert response.status_code == 415


def test_oversized_payload_is_rejected(client, fake_advisories):
    response = client.post(
        "/api/scans",
        json={"filename": "package.json", "content": "x" * 1_600_000},
        headers=SESSION,
    )
    assert response.status_code in (413, 422)


def test_delete_scan(client, scan_payload, fake_advisories):
    scan = _create(client, scan_payload)
    assert client.delete(f"/api/scans/{scan['id']}", headers=SESSION).status_code == 204
    assert client.get(f"/api/scans/{scan['id']}", headers=SESSION).status_code == 404


def test_overview_aggregates_real_scans(client, scan_payload, fake_advisories):
    _create(client, scan_payload)
    body = client.get("/api/overview", headers=SESSION).json()
    assert body["scan_count"] >= 1
    assert body["total_findings"] >= 2
    assert body["severity_counts"]["critical"] >= 1
    assert body["recent_scans"] and body["top_findings"]


def test_security_headers_present(client):
    response = client.get("/api/health")
    assert "default-src 'self'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


def test_scans_endpoint_rejects_unknown_scan_id(client):
    assert client.get("/api/scans/does-not-exist", headers=SESSION).status_code == 404


def test_zip_project_upload_scans_every_manifest(client) -> None:
    import io
    import zipfile
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "sample-projects"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(root / "acme-web" / "package-lock.json", "web/package-lock.json")
        archive.write(root / "data-pipeline" / "requirements.txt", "etl/requirements.txt")
    buffer.seek(0)

    response = client.post(
        "/api/scans",
        files={"file": ("project.zip", buffer.getvalue(), "application/zip")},
        data={"project_name": "monorepo"},
        headers={"X-ChainTrace-Session": "zip-session"},
    )
    assert response.status_code in {200, 201}, response.text
    payload = response.json()
    assert payload["kind"] == "project-archive"
    ecosystems = {component["ecosystem"] for component in payload["components"]}
    assert ecosystems == {"npm", "PyPI"}
    assert any("Scanned" in warning for warning in payload["summary"]["warnings"])
    assert payload["findings"][0]["remediation"]["steps"]


def test_security_txt_is_published(client):
    response = client.get("/.well-known/security.txt")  # RFC 9116 says the root path
    assert response.status_code == 200
    body = response.text
    assert "Contact:" in body and "Expires:" in body and "Preferred-Languages:" in body


def test_hardening_headers_cover_clickjacking_and_mime_sniffing(client):
    headers = client.get("/api/health").headers
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
    assert "object-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Permitted-Cross-Domain-Policies"] == "none"


def test_nine_megabyte_upload_passes_the_old_cap(client, fake_advisories) -> None:
    """The cap used to be 8 MB; anything above that was rejected before parsing."""
    import io
    import os
    import zipfile

    lock = {
        "name": "big",
        "lockfileVersion": 3,
        "packages": {"": {"name": "big", "dependencies": {"lodash": "^4.17.15"}},
                     "node_modules/lodash": {"version": "4.17.15"}},
    }
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app/package-lock.json", json.dumps(lock))
        archive.writestr("app/assets/blob.bin", os.urandom(9_000_000))  # incompressible filler
    blob = buffer.getvalue()
    assert len(blob) > 8_000_000

    response = client.post(
        "/api/scans",
        files={"file": ("big.zip", blob, "application/zip")},
        data={"project_name": "big"},
        headers=SESSION,
    )
    assert response.status_code in {200, 201}, response.text
    assert response.json()["summary"]["component_count"] >= 1


def test_upload_limit_is_fifty_megabytes(client):
    assert client.get("/api/meta").json()["limits"]["max_upload_bytes"] == 50_000_000
