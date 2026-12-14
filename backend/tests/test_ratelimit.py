from __future__ import annotations

from app import ratelimit
from app.config import settings

MANIFEST = "lodash==4.17.15" + chr(10) + "requests==2.25.1" + chr(10)
OLD = "name: demo\nversion: 1.0.0\ndependencies:\n  lodash: 4.17.15\n"


def _scan(client, session: str):
    return client.post(
        "/api/scans",
        files={"file": ("requirements.txt", MANIFEST.encode(), "text/plain")},
        headers={"X-ChainTrace-Session": session},
    )


def test_scan_limit_counts_visitors_not_addresses(client, monkeypatch):
    """Twenty people behind one office address must not share a single bucket."""
    ratelimit._HITS.clear()
    monkeypatch.setattr(settings, "scans_per_minute", 2)
    monkeypatch.setattr(settings, "scans_per_ip_minute", 100)

    for visitor in range(10):
        for _ in range(2):
            assert _scan(client, f"visitor-{visitor}-abcd").status_code == 201

    # one visitor alone still hits the cap
    assert _scan(client, "noisy-1-abcd").status_code == 201
    assert _scan(client, "noisy-1-abcd").status_code == 201
    blocked = _scan(client, "noisy-1-abcd")
    assert blocked.status_code == 429
    assert blocked.headers.get("retry-after")


def test_address_ceiling_still_applies_when_sessions_rotate(client, monkeypatch):
    ratelimit._HITS.clear()
    monkeypatch.setattr(settings, "scans_per_minute", 100)
    monkeypatch.setattr(settings, "scans_per_ip_minute", 3)

    for visitor in range(3):
        assert _scan(client, f"rotate-{visitor}-abcd").status_code == 201
    assert _scan(client, "rotate-9-abcd").status_code == 429


def test_anonymous_scans_fall_back_to_the_address(client, monkeypatch):
    ratelimit._HITS.clear()
    monkeypatch.setattr(settings, "scans_per_minute", 1)

    assert _scan(client, "").status_code == 201
    assert _scan(client, "").status_code == 429
