"""Cheap, in-process abuse control.

A single-process demo does not need Redis. Two sliding windows per client plus a
global concurrency gate is enough to stop a runaway tab or a naive loop, and it
keeps the project dependency-free.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

from .config import settings

_LOCK = threading.Lock()
_HITS: dict[str, deque[float]] = defaultdict(deque)
_SEMAPHORE = threading.BoundedSemaphore(max(1, settings.scan_concurrency))


def client_key(request: Request) -> str:
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def check_scan_rate(request: Request) -> str:
    key = client_key(request)
    now = time.time()
    with _LOCK:
        bucket = _HITS[key]
        while bucket and now - bucket[0] > 3600:
            bucket.popleft()
        last_minute = sum(1 for stamp in bucket if now - stamp <= 60)
        if last_minute >= settings.scans_per_minute:
            raise HTTPException(status_code=429, detail="Too many scans in a minute. Wait a moment and retry.")
        if len(bucket) >= settings.scans_per_hour:
            raise HTTPException(status_code=429, detail="Hourly scan limit reached. Try again later.")
        bucket.append(now)
    return key


class scan_slot:  # noqa: N801 - context manager, lowercase reads better at call sites
    """Bounds total concurrent scans so one client cannot starve the others."""

    def __enter__(self):
        if not _SEMAPHORE.acquire(timeout=25):
            raise HTTPException(status_code=503, detail="Scanner is busy. Try again in a few seconds.")
        return self

    def __exit__(self, *exc_info):
        _SEMAPHORE.release()
        return False
