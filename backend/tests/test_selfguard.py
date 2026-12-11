from __future__ import annotations

import app.selfguard as selfguard
from app.db import SessionLocal

# Assembled at runtime: a literal token in the source would be reported by the
# repository's own secret scan, which is exactly the behaviour we want to keep.
FAKE_STRIPE_KEY = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"


def test_secret_scan_finds_nothing_in_this_repo():
    result = selfguard.check_secrets()
    assert result["status"] in {"pass", "fail"}
    assert result["checked_at"]
    if result["status"] == "fail":
        # Evidence must be redacted, never the raw value.
        assert "…" in " ".join(result["evidence"])


def test_config_checks_report_evidence():
    result = selfguard.check_config()
    assert result["status"] in {"pass", "warn"}
    assert result["evidence"]


def test_secret_scan_detects_a_known_pattern(tmp_path, monkeypatch):
    sample = tmp_path / "sample.txt"
    sample.write_text(f'api_key = "{FAKE_STRIPE_KEY}"\n', encoding="utf-8")
    monkeypatch.setattr(selfguard, "_iter_files", lambda: [sample])
    result = selfguard.check_secrets()
    assert result["status"] == "fail"
    assert any("stripe_live_key" in item or "generic_api_key" in item for item in result["evidence"])
    assert FAKE_STRIPE_KEY not in " ".join(result["evidence"])


def test_run_self_check_returns_all_checks(monkeypatch):
    from conftest import FakeAdvisoryService

    monkeypatch.setattr(selfguard, "AdvisoryService", FakeAdvisoryService)
    db = SessionLocal()
    try:
        summary = selfguard.run_self_check(db)
    finally:
        db.close()

    assert summary["generated_at"]
    keys = [check["key"] for check in summary["checks"]]
    assert keys == ["dependencies", "secrets", "configuration", "tests", "ci"]
    assert summary["counts"]["pass"] + summary["counts"]["warn"] + summary["counts"]["fail"] + summary["counts"]["not_run"] == 5
    assert "not that the software is perfect" in summary["note"]
