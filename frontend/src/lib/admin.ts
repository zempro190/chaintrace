import { ApiError } from "./api";
import type { Severity } from "./types";

/** Admin calls are cookie-based, so they carry no session header. */

const ADMIN_HEADER = { "X-ChainTrace-Admin": "1" };

async function adminRequest<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !(init.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  if (init?.method && !["GET", "HEAD"].includes(init.method)) {
    Object.entries(ADMIN_HEADER).forEach(([key, value]) => headers.set(key, value));
  }

  let response: Response;
  try {
    response = await fetch(`/api/admin${path}`, { ...init, headers, credentials: "same-origin" });
  } catch {
    throw new ApiError("Network error — is the server running?", 0);
  }

  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = text;
    }
  }

  if (!response.ok) {
    const detail =
      payload && typeof payload === "object" && "detail" in payload
        ? String((payload as { detail: unknown }).detail)
        : `Request failed (${response.status})`;
    throw new ApiError(detail, response.status);
  }
  return payload as T;
}

export type AdminTotpState = {
  enabled: boolean;
  account: string;
  issuer: string;
  digits: number;
  period: number;
  pending: boolean;
};

export type AdminTotpSetup = {
  secret: string;
  uri: string;
  account: string;
  issuer: string;
  digits: number;
  period: number;
};

export type AdminSession = {
  enabled: boolean;
  user: string;
  username_required: boolean;
  totp_required: boolean;
  ip_allowed: boolean;
  allowlist_size: number;
  single_session: boolean;
  authenticated: boolean;
  expires_at: string | null;
  attempts_left: number;
  locked_for: number;
  session_hours: number;
};

export type CuratedAdvisory = {
  id: number;
  advisory_id: string;
  package: string;
  ecosystem: string;
  affected: string;
  fixed_version: string | null;
  severity: Severity;
  cvss_score: number | null;
  summary: string;
  details: string;
  url: string | null;
  aliases: string[];
  active: boolean;
  created_at: string | null;
  updated_at: string | null;
};

export type AdminScanRow = {
  id: string;
  project_name: string;
  filename: string;
  kind: string;
  ecosystem: string;
  session: string;
  is_demo: boolean;
  risk_score: number;
  severity_counts: Partial<Record<Severity, number>>;
  finding_count: number;
  component_count: number;
  created_at: string | null;
  duration_ms: number | null;
  data_source: string;
};

export type AdminOverview = {
  counts: {
    scans: number;
    findings: number;
    components: number;
    sessions: number;
    cached_advisories: number;
    curated_advisories: number;
    active_curated: number;
    scans_last_7_days: number;
  };
  timeline: Record<string, number>;
  worst_scans: AdminScanRow[];
  curated: CuratedAdvisory[];
  environment: {
    version: string;
    admin_enabled: boolean;
    session_hours: number;
    advisory_source: string;
    cache_ttl_hours: number;
  };
};

export type AuditCheck = {
  key: string;
  label: string;
  status: "pass" | "warn" | "fail";
  detail: string;
  evidence: string[];
};

export type AuditResult = {
  generated_at: string;
  passed: boolean;
  counts: Record<string, number>;
  checks: AuditCheck[];
  duration_ms: number | null;
};

export type AdminSettings = {
  version: string;
  app_name: string;
  limits: Record<string, number>;
  security: {
    admin_enabled: boolean;
    session_hours: number;
    cookie: Record<string, string | number | boolean>;
    admin_header: string;
    key_storage: string;
  };
  data: {
    advisory_source: string;
    cache_ttl_hours: number;
    database: string;
    snapshot_present: boolean;
  };
};

export const adminApi = {
  session: () => adminRequest<AdminSession>("/session"),
  login: (username: string, key: string, code?: string) =>
    adminRequest<{ authenticated: boolean; user: string; expires_in: number }>("/login", {
      method: "POST",
      body: JSON.stringify({ username, key, ...(code ? { code } : {}) }),
    }),
  totpState: () => adminRequest<AdminTotpState>("/totp"),
  totpEnroll: () => adminRequest<AdminTotpSetup>("/totp/enroll", { method: "POST" }),
  totpConfirm: (code: string) =>
    adminRequest<{ enabled: boolean; stored_in: string }>("/totp/confirm", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),
  totpCancel: () => adminRequest<{ pending: boolean }>("/totp/cancel", { method: "POST" }),
  totpDisable: (code: string) =>
    adminRequest<{ enabled: boolean }>("/totp/disable", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),
  logout: () => adminRequest<{ authenticated: boolean }>("/logout", { method: "POST" }),
  overview: () => adminRequest<AdminOverview>("/overview"),
  scans: (limit = 200) => adminRequest<{ total: number; scans: AdminScanRow[] }>(`/scans?limit=${limit}`),
  deleteScan: (id: string) => adminRequest<{ deleted: string }>(`/scans/${id}`, { method: "DELETE" }),
  advisories: () => adminRequest<{ total: number; advisories: CuratedAdvisory[] }>("/advisories"),
  createAdvisory: (body: Partial<CuratedAdvisory>) =>
    adminRequest<{ advisory: CuratedAdvisory }>("/advisories", { method: "POST", body: JSON.stringify(body) }),
  updateAdvisory: (id: string, body: Partial<CuratedAdvisory>) =>
    adminRequest<{ advisory: CuratedAdvisory }>(`/advisories/${id}`, { method: "PUT", body: JSON.stringify(body) }),
  deleteAdvisory: (id: string) => adminRequest<{ deleted: string }>(`/advisories/${id}`, { method: "DELETE" }),
  importAdvisories: (advisories: unknown[]) =>
    adminRequest<{ created: number; skipped: number; errors: string[]; total: number }>("/advisories/import", {
      method: "POST",
      body: JSON.stringify({ advisories }),
    }),
  exportAdvisories: () =>
    adminRequest<{ generated_at: string; advisories: CuratedAdvisory[] }>("/advisories/export"),
  audit: () => adminRequest<AuditResult>("/audit"),
  settings: () => adminRequest<AdminSettings>("/settings"),
};
