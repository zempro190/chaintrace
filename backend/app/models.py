"""Persistence model.

Design notes
------------
* A scan is immutable once completed: components, edges and findings are written
  in one transaction, so a report always reproduces the scan it belongs to.
* ``session_id`` is a random, client-held identifier. It gives object-level
  isolation (you never see somebody else's scan) without storing accounts.
  Rows flagged ``is_demo`` are shared read-only samples.
* Advisory payloads are cached so repeated scans stay fast and stay honest about
  when the data was fetched.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True)
    session_id = Column(String(64), nullable=False, index=True)
    is_demo = Column(Boolean, nullable=False, default=False)

    project_name = Column(String(160), nullable=False, default="Untitled project")
    filename = Column(String(200), nullable=False)
    ecosystem = Column(String(24), nullable=False)
    kind = Column(String(40), nullable=False)

    status = Column(String(20), nullable=False, default="completed")
    error = Column(Text, nullable=True)
    warnings = Column(JSON, nullable=False, default=list)

    component_count = Column(Integer, nullable=False, default=0)
    finding_count = Column(Integer, nullable=False, default=0)
    risk_score = Column(Float, nullable=False, default=0.0)
    severity_counts = Column(JSON, nullable=False, default=dict)

    data_source = Column(String(40), nullable=False, default="osv")
    source_fetched_at = Column(String(40), nullable=True)

    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    duration_ms = Column(Integer, nullable=True)

    components = None  # populated via relationship-free queries (kept simple)
    edges = None
    findings = None

    __table_args__ = (Index("ix_scans_session_created", "session_id", "created_at"),)


class Component(Base):
    __tablename__ = "components"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    key = Column(String(320), nullable=False)
    name = Column(String(200), nullable=False)
    version = Column(String(80), nullable=True)
    ecosystem = Column(String(24), nullable=False)
    scope = Column(String(16), nullable=False, default="direct")
    version_source = Column(String(24), nullable=False, default="lockfile")
    declared = Column(String(120), nullable=True)
    depth = Column(Integer, nullable=False, default=1)


class Edge(Base):
    __tablename__ = "edges"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    parent = Column(String(320), nullable=False)
    child = Column(String(320), nullable=False)


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    component_key = Column(String(320), nullable=False)

    advisory_id = Column(String(80), nullable=False)
    aliases = Column(JSON, nullable=False, default=list)
    summary = Column(Text, nullable=False, default="")
    detail_snippet = Column(Text, nullable=False, default="")
    severity_label = Column(String(16), nullable=False, default="info")
    cvss_score = Column(Float, nullable=True)
    cvss_vector = Column(String(120), nullable=True)
    confidence = Column(Float, nullable=False, default=0.5)
    risk_score = Column(Float, nullable=False, default=0.0)
    risk_factors = Column(JSON, nullable=False, default=list)
    affected_range = Column(String(200), nullable=True)
    fixed_version = Column(String(80), nullable=True)
    url = Column(String(300), nullable=True)
    published = Column(String(40), nullable=True)
    modified = Column(String(40), nullable=True)
    dependency_path = Column(JSON, nullable=False, default=list)
    is_direct = Column(Boolean, nullable=False, default=False)
    dependents = Column(Integer, nullable=False, default=0)


class AdvisoryCache(Base):
    __tablename__ = "advisory_cache"

    advisory_id = Column(String(80), primary_key=True)
    payload = Column(JSON, nullable=False)
    fetched_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class SelfCheck(Base):
    __tablename__ = "self_checks"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    passed = Column(Boolean, nullable=False, default=False)
    results = Column(JSON, nullable=False, default=list)


class CustomAdvisory(Base):
    """Owner-curated advisories, merged into scans alongside OSV.

    Used for internal or not-yet-published issues: "this version of our vendor SDK is
    affected", a withdrawn advisory, or a fix that exists only in a private registry.
    """

    __tablename__ = "custom_advisories"

    id = Column(Integer, primary_key=True, autoincrement=True)
    advisory_id = Column(String(80), nullable=False, unique=True, index=True)
    package = Column(String(200), nullable=False, index=True)
    ecosystem = Column(String(20), nullable=False, default="npm")
    affected = Column(String(200), nullable=False, default="*")
    fixed_version = Column(String(80), nullable=True)
    severity = Column(String(16), nullable=False, default="high")
    cvss_score = Column(Float, nullable=True)
    summary = Column(Text, nullable=False, default="")
    details = Column(Text, nullable=False, default="")
    url = Column(String(300), nullable=True)
    aliases = Column(JSON, nullable=False, default=list)
    active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)
