"""Test configuration.

Environment is pinned *before* importing the app, so tests never touch a real
database, never seed demo data and never depend on the network.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

TMP_DIR = Path(tempfile.mkdtemp(prefix="chaintrace-tests-"))
os.environ["CHAINTRACE_DATABASE_URL"] = f"sqlite:///{(TMP_DIR / 'test.db').as_posix()}"
os.environ["CHAINTRACE_SEED_DEMO"] = "0"
os.environ["CHAINTRACE_SERVE_FRONTEND"] = "0"
os.environ["CHAINTRACE_SCANS_PER_MINUTE"] = "500"
os.environ["CHAINTRACE_SCANS_PER_HOUR"] = "500"
os.environ["CHAINTRACE_ADMIN_KEY"] = "unit-test-admin-key-123456"
# Tests must never pick up a real .admin-totp.txt from the developer's checkout.
os.environ["CHAINTRACE_TOTP_FILE"] = str(TMP_DIR / ".admin-totp.txt")
os.environ["CHAINTRACE_SESSION_FILE"] = str(TMP_DIR / ".admin-session")
os.environ.pop("CHAINTRACE_ADMIN_TOTP_SECRET", None)


@pytest.fixture(scope="session", autouse=True)
def _database():
    """Tables must exist even when a single test file runs on its own."""
    from app.db import init_db

    init_db()
    yield


@pytest.fixture(autouse=True)
def _no_leftover_second_factor():
    """A previous test may have written a TOTP secret; every test starts without one."""
    from app import totp

    totp.clear_secret()
    totp._LAST_STEP.clear()
    yield
    totp.clear_secret()
    totp._LAST_STEP.clear()


@pytest.fixture(scope="session")
def app_module():
    from app.main import app

    return app


@pytest.fixture()
def client(app_module):
    from fastapi.testclient import TestClient

    with TestClient(app_module) as test_client:
        yield test_client


@pytest.fixture()
def scan_payload() -> dict:
    return {
        "filename": "package.json",
        "project_name": "unit-test-app",
        "content": json.dumps(
            {
                "name": "unit-test-app",
                "version": "1.0.0",
                "dependencies": {"lodash": "4.17.15", "express": "^4.17.1"},
                "devDependencies": {"jest": "26.0.0"},
            }
        ),
    }


class FakeAdvisoryService:
    """Deterministic stand-in for OSV: two advisories on lodash, none elsewhere."""

    calls: list[list[str]] = []

    def __init__(self, db=None) -> None:
        self.db = db

    def lookup(self, components):
        from app.advisories import Hit, LookupMeta

        FakeAdvisoryService.calls.append([component.name for component in components])
        hits: dict[str, list[Hit]] = {}

        for component in components:
            key = component.key
            if component.name.lower() == "lodash" and (component.version or "").startswith("4.17"):
                hits[key] = [
                    Hit(
                        advisory_id="GHSA-test-lodash-1",
                        summary="Prototype pollution in lodash",
                        detail_snippet="Test advisory used for deterministic tests.",
                        severity_label="high",
                        cvss_score=7.4,
                        cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        aliases=["CVE-2020-8203"],
                        affected_range=">= 0, < 4.17.19",
                        fixed_version="4.17.19",
                        published="2020-07-15T00:00:00",
                        modified="2021-01-01T00:00:00",
                        url="https://osv.dev/vulnerability/GHSA-test-lodash-1",
                        confidence=0.95,
                    ),
                    Hit(
                        advisory_id="GHSA-test-lodash-2",
                        summary="Command injection in lodash template",
                        detail_snippet="Second test advisory.",
                        severity_label="critical",
                        cvss_score=9.1,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                        aliases=[],
                        affected_range=">= 4.0.0, < 4.17.21",
                        fixed_version="4.17.21",
                        published="2021-02-15T00:00:00",
                        modified="2021-03-01T00:00:00",
                        url="https://osv.dev/vulnerability/GHSA-test-lodash-2",
                        confidence=0.95,
                    ),
                ]
            if component.name.lower() == "express" and component.version == "4.17.1":
                hits[key] = [
                    Hit(
                        advisory_id="GHSA-test-express-1",
                        summary="Open redirect in express",
                        detail_snippet="Transitive-only test advisory.",
                        severity_label="medium",
                        cvss_score=5.3,
                        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        aliases=[],
                        affected_range="< 4.18.0",
                        fixed_version="4.18.0",
                        published="2022-01-01T00:00:00",
                        modified="2022-01-02T00:00:00",
                        url="https://osv.dev/vulnerability/GHSA-test-express-1",
                        confidence=0.95,
                    )
                ]
        return hits, LookupMeta(source="live", fetched_at="2026-01-01T00:00:00+00:00", advisory_count=3)


@pytest.fixture()
def fake_advisories(monkeypatch):
    import app.services as services

    monkeypatch.setattr(services, "AdvisoryService", FakeAdvisoryService)
    FakeAdvisoryService.calls = []
    return FakeAdvisoryService


def pytest_terminal_summary(terminalreporter, exitstatus, config):  # noqa: ARG001
    """Record a machine-readable test result for the SELF-GUARD tests panel."""
    passed = len(terminalreporter.stats.get("passed", []))
    failed = len(terminalreporter.stats.get("failed", [])) + len(terminalreporter.stats.get("error", []))
    skipped = len(terminalreporter.stats.get("skipped", []))
    payload = {
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "finished_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "evidence": [
            f"{passed} passed",
            f"{failed} failed",
            f"{skipped} skipped",
            "parser, risk, SBOM, authorization and malformed-input suites",
        ],
    }
    target = Path(__file__).resolve().parent.parent / ".test-status.json"
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def pytest_sessionfinish(session, exitstatus):  # noqa: ARG001
    shutil.rmtree(TMP_DIR, ignore_errors=True)
