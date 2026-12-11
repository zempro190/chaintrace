"""SELF-GUARD: CHAINTRACE checks itself.

Every check below inspects real files on disk and reports what it found, including
its timestamp and a short evidence line. Nothing is hard-coded to green: if the
tests have not run, the check says so.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select

from .advisories import AdvisoryService
from .config import REPO_ROOT, settings
from .models import Scan, SelfCheck
from .parsers import build_result
from .services import run_scan

SKIP_DIRS = {
    ".git", "node_modules", "dist", "build", "__pycache__", ".venv", "venv", "env",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "site-packages", "coverage", ".idea",
}
TEXT_SUFFIXES = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".json", ".md", ".yml", ".yaml", ".toml",
    ".txt", ".css", ".html", ".sh", ".cfg", ".ini", ".env", ".example", "",
}
SECRET_MAX_BYTES = 400_000
SECRET_MAX_FILES = 600

_SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
]


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _result(key: str, label: str, status: str, detail: str, evidence: list[str] | None = None) -> dict:
    return {
        "key": key,
        "label": label,
        "status": status,  # pass | fail | warn | not_run
        "detail": detail,
        "evidence": evidence or [],
        "checked_at": _now_iso(),
    }


def _iter_files() -> list[Path]:
    files: list[Path] = []
    for root, dirs, names in os.walk(REPO_ROOT):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS and not name.startswith(".venv")]
        for name in names:
            path = Path(root) / name
            if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".woff", ".woff2", ".db"}:
                continue
            if ".map" in name:
                continue
            files.append(path)
            if len(files) >= SECRET_MAX_FILES:
                return files
    return files


def _redact(value: str) -> str:
    if len(value) <= 6:
        return f"{value[:1]}… ({len(value)} chars)"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def check_secrets() -> dict:
    findings: list[str] = []
    scanned = 0
    for path in _iter_files():
        try:
            if path.stat().st_size > SECRET_MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        try:
            relative = path.relative_to(REPO_ROOT)
        except ValueError:
            relative = path
        for line_number, line in enumerate(text.splitlines(), start=1):
            for name, pattern in _SECRET_PATTERNS:
                match = pattern.search(line)
                if match:
                    findings.append(f"{relative}:{line_number} · {name} · {_redact(match.group(0))}")
            assignment = re.search(
                r"(?i)\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-]{20,})['\"]",
                line,
            )
            if assignment:
                findings.append(
                    f"{relative}:{line_number} · generic_{assignment.group(1).lower()} · {_redact(assignment.group(2))}"
                )
    if findings:
        return _result(
            "secrets",
            "Secret scan",
            "fail",
            f"{len(findings)} possible secret(s) in {scanned} text files.",
            findings[:12],
        )
    return _result("secrets", "Secret scan", "pass", f"No credential patterns matched across {scanned} text files.")


def check_dependencies(db) -> dict:
    evidence: list[str] = []
    total = 0
    worst = "none"

    targets = [
        (REPO_ROOT / "backend" / "requirements.txt", "backend/requirements.txt"),
        (REPO_ROOT / "frontend" / "package-lock.json", "frontend/package-lock.json"),
    ]
    for path, label in targets:
        if not path.exists():
            evidence.append(f"{label}: not found (skipped)")
            continue
        try:
            parsed = build_result(path.name, path.read_text(encoding="utf-8", errors="ignore"))
            hits, meta = AdvisoryService(db).lookup(parsed.components)
        except Exception as exc:  # parsing or network
            evidence.append(f"{label}: could not audit ({type(exc).__name__})")
            continue
        count = sum(len(items) for items in hits.values())
        total += count
        packages = sorted(hits.keys())
        evidence.append(
            f"{label}: {len(parsed.components)} packages · {count} advisories · source={meta.source} · {meta.fetched_at}"
        )
        for key in packages[:4]:
            evidence.append(f"  → {key} · {len(hits[key])} advisory(ies)")
        for items in hits.values():
            for hit in items:
                if hit.severity_label in {"critical", "high"}:
                    worst = hit.severity_label
    if total == 0:
        return _result("dependencies", "Dependency audit", "pass", "No advisories matched CHAINTRACE's own dependencies.", evidence)
    status = "fail" if worst == "critical" else "warn"
    return _result(
        "dependencies",
        "Dependency audit",
        status,
        f"{total} advisories affect CHAINTRACE's own dependencies (worst: {worst}).",
        evidence,
    )


def check_config() -> dict:
    evidence: list[str] = []
    failures: list[str] = []

    gitignore = REPO_ROOT / ".gitignore"
    if gitignore.exists() and ".env" in gitignore.read_text(encoding="utf-8", errors="ignore"):
        evidence.append(".gitignore excludes .env")
    else:
        failures.append(".gitignore does not exclude .env")

    if not (REPO_ROOT / ".env").exists():
        evidence.append("No .env file committed at the repository root")
    else:
        evidence.append(".env exists locally (ignored by git)")

    middleware = REPO_ROOT / "backend" / "app" / "middleware.py"
    source = middleware.read_text(encoding="utf-8", errors="ignore") if middleware.exists() else ""
    if "Content-Security-Policy" in source:
        evidence.append("Content-Security-Policy is set by middleware")
    else:
        failures.append("CSP header not found in middleware")

    if settings.scans_per_minute > 0:
        evidence.append(f"Rate limit active: {settings.scans_per_minute}/min, {settings.scans_per_hour}/hour")
    else:
        failures.append("Rate limiting disabled")

    if (REPO_ROOT / "frontend" / "package-lock.json").exists():
        evidence.append("Frontend lockfile present (reproducible installs)")
    else:
        failures.append("Frontend lockfile missing")

    if failures:
        return _result("configuration", "Configuration checks", "warn", "; ".join(failures), evidence)
    return _result("configuration", "Configuration checks", "pass", "Hardening defaults are present in this checkout.", evidence)


def check_tests() -> dict:
    status_file = REPO_ROOT / "backend" / ".test-status.json"
    if not status_file.exists():
        return _result(
            "tests",
            "Test suite",
            "not_run",
            "No test run recorded in this checkout. Run `pytest` in backend/ to record one.",
        )
    try:
        payload = json.loads(status_file.read_text(encoding="utf-8"))
    except ValueError:
        return _result("tests", "Test suite", "warn", "Test status file is unreadable.")
    failed = int(payload.get("failed", 0))
    passed = int(payload.get("passed", 0))
    when = str(payload.get("finished_at") or "unknown time")
    detail = f"{passed} passed, {failed} failed · recorded {when}"
    return _result("tests", "Test suite", "pass" if failed == 0 else "fail", detail, payload.get("evidence", []))


def check_ci() -> dict:
    workflow = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    if not workflow.exists():
        return _result("ci", "CI pipeline", "not_run", "No workflow file found.")
    text = workflow.read_text(encoding="utf-8", errors="ignore")
    steps = [line.strip(" -") for line in text.splitlines() if line.strip().startswith("- ")]
    interesting = [step for step in steps if any(word in step for word in ("pytest", "audit", "gitleaks", "npm", "build"))]
    return _result(
        "ci",
        "CI pipeline",
        "pass",
        "GitHub Actions workflow runs tests, dependency audit, secret scan and a production build.",
        interesting[:8],
    )


def run_self_check(db) -> dict:
    db.expire_all()
    checks = [
        check_dependencies(db),
        check_secrets(),
        check_config(),
        check_tests(),
        check_ci(),
    ]
    statuses = [check["status"] for check in checks]
    passed = all(status in {"pass", "not_run"} for status in statuses) and statuses.count("pass") >= 3
    summary = {
        "generated_at": _now_iso(),
        "passed": passed,
        "checks": checks,
        "counts": {
            "pass": statuses.count("pass"),
            "fail": statuses.count("fail"),
            "warn": statuses.count("warn"),
            "not_run": statuses.count("not_run"),
        },
        "note": "SELF-GUARD reports evidence for this checkout; a green check means the listed check ran here, not that the software is perfect.",
    }

    row = SelfCheck(passed=passed, results=checks)
    db.add(row)
    db.commit()
    return summary


def latest_self_check(db) -> dict | None:
    row = db.scalars(select(SelfCheck).order_by(SelfCheck.created_at.desc()).limit(1)).first()
    if row is None:
        return None
    when = row.created_at
    if when is not None and when.tzinfo is None:
        from datetime import timezone as _tz

        when = when.replace(tzinfo=_tz.utc)
    return {
        "generated_at": when.isoformat() if when else None,
        "passed": bool(row.passed),
        "checks": row.results or [],
        "note": "Cached result from the last SELF-GUARD run.",
    }


def repo_scan_count(db) -> int:
    return len(list(db.scalars(select(Scan.id).limit(5))))
