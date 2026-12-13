export type Severity = "critical" | "high" | "medium" | "low" | "info" | "unknown" | "none";

export type FixStep = {
  title: string;
  detail: string;
  command: string | null;
};

export type Remediation = {
  summary: string;
  effort: "low" | "medium" | "high";
  steps: FixStep[];
  caveat: string | null;
};

export type RiskFactor = {
  key: string;
  label: string;
  points: number;
  reason: string;
};

export type Finding = {
  id: number;
  component_key: string;
  component_name: string;
  component_version: string | null;
  ecosystem: string | null;
  scope: string;
  advisory_id: string;
  aliases: string[];
  summary: string;
  detail_snippet: string;
  malicious: boolean;
  severity_label: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  confidence: number;
  risk_score: number;
  risk_factors: RiskFactor[];
  affected_range: string | null;
  fixed_version: string | null;
  url: string | null;
  published: string | null;
  modified: string | null;
  dependency_path: string[];
  is_direct: boolean;
  dependents: number;
  remediation: Remediation;
  scan_id?: string;
  project_name?: string;
};

export type ScanComponent = {
  key: string;
  name: string;
  version: string | null;
  ecosystem: string;
  scope: string;
  version_source: string;
  declared: string | null;
  depth: number;
  risk_score: number;
  worst_severity: Severity | null;
};

export type ScanSummary = {
  component_count: number;
  finding_count: number;
  risk_score: number;
  severity_counts: Partial<Record<Severity, number>>;
  worst_severity: Severity;
  warnings: string[];
};

export type Scan = {
  id: string;
  project_name: string;
  filename: string;
  ecosystem: string;
  kind: string;
  status: string;
  created_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  data_source: string;
  source_fetched_at: string | null;
  is_demo: boolean;
  summary: ScanSummary;
  components: ScanComponent[];
  findings: Finding[];
  graph: {
    nodes: ScanComponent[];
    edges: { source: string; target: string }[];
    root: { key: string; name: string };
  };
};

export type ScanListItem = {
  id: string;
  project_name: string;
  filename: string;
  ecosystem: string;
  kind: string;
  status: string;
  created_at: string | null;
  component_count: number;
  finding_count: number;
  risk_score: number;
  severity_counts: Partial<Record<Severity, number>>;
  worst_severity: Severity;
  data_source: string;
  is_demo: boolean;
  duration_ms: number | null;
};

export type Overview = {
  scan_count: number;
  total_components: number;
  total_findings: number;
  severity_counts: Partial<Record<Severity, number>>;
  average_risk: number;
  worst_risk: number;
  recent_scans: ScanListItem[];
  top_findings: Finding[];
  data_sources: string[];
};

export type Meta = {
  app: string;
  tagline: string;
  version: string;
  inputs: { kind: string; files: string[]; ecosystem: string; note: string }[];
  limits: { max_upload_bytes: number; max_components: number; scans_per_minute: number; scans_per_hour: number };
  data_source: { name: string; url: string; cache_ttl_hours: number; offline_snapshot: boolean };
  disclaimer: string;
};

export type SelfGuardCheck = {
  key: string;
  label: string;
  status: "pass" | "fail" | "warn" | "not_run";
  detail: string;
  evidence: string[];
  checked_at: string;
};

export type SelfGuard = {
  generated_at: string | null;
  passed: boolean;
  checks: SelfGuardCheck[];
  counts?: Record<string, number>;
  note: string;
};

export type Sample = {
  id: string;
  name: string;
  description: string;
  ecosystem: string;
  filename: string;
  content: string;
  highlights: string[];
};

export type WhatIf = {
  package: { key: string; name: string; ecosystem: string };
  from_version: string | null;
  to_version: string;
  before: { count: number; max_risk: number; worst_severity: Severity };
  after: { count: number; max_risk: number; worst_severity: Severity };
  resolved: string[];
  remaining: string[];
  introduced: string[];
  data_source: string;
  confidence_note: string;
};
