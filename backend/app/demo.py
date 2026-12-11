"""Demo data.

The two demo scans are produced by the real scan pipeline from the files in
``sample-projects/``. Nothing is mocked: if the advisory source changes, the demo
numbers change with it, and the timestamp on screen tells you when.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from sqlalchemy import select

from .config import REPO_ROOT, settings
from .db import session_scope
from .models import Scan
from .services import run_scan

logger = logging.getLogger("chaintrace.demo")
SAMPLE_ROOT = REPO_ROOT / "sample-projects"
DEMO_SESSION = "demo"


def seed_demo_scans() -> None:
    if not settings.seed_demo or not SAMPLE_ROOT.exists():
        return
    with session_scope() as db:
        existing = db.scalars(select(Scan.id).where(Scan.is_demo.is_(True)).limit(1)).first()
        if existing:
            return

    for folder in sorted(path for path in SAMPLE_ROOT.iterdir() if path.is_dir()):
        meta_path = folder / "sample.json"
        if not meta_path.exists():
            continue
        try:
            info = json.loads(meta_path.read_text(encoding="utf-8"))
            filename = str(info.get("filename") or "")
            target = folder / filename
            if not target.exists():
                continue
            text = target.read_text(encoding="utf-8")
        except (OSError, ValueError) as exc:
            logger.warning("sample %s unreadable: %s", folder.name, exc)
            continue

        with session_scope() as db:
            try:
                scan = run_scan(
                    db,
                    session_id=DEMO_SESSION,
                    filename=filename,
                    text=text,
                    project_name=str(info.get("name") or folder.name),
                    is_demo=True,
                )
                logger.info("demo scan ready: %s (%s findings)", scan.project_name, scan.finding_count)
            except Exception as exc:
                logger.warning("demo scan failed for %s: %s", folder.name, exc)
