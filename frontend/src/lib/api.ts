import type { Meta, Overview, Sample, Scan, ScanListItem, SelfGuard, WhatIf } from "./types";

const SESSION_KEY = "chaintrace.session";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.status = status;
    this.name = "ApiError";
  }
}

function makeId(): string {
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
}

/** Session id gives object-level isolation without accounts. Losing it only means
 *  older scans stop being listed — demo scans remain visible to everyone. */
export function sessionId(): string {
  try {
    const existing = localStorage.getItem(SESSION_KEY);
    if (existing && /^[A-Za-z0-9_-]{4,64}$/.test(existing)) return existing;
    const created = makeId();
    localStorage.setItem(SESSION_KEY, created);
    return created;
  } catch {
    return makeId();
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("X-ChainTrace-Session", sessionId());
  if (init?.body && !(init.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }

  let response: Response;
  try {
    response = await fetch(`/api${path}`, { ...init, headers });
  } catch {
    throw new ApiError("Network error — is the API running on port 8000?", 0);
  }

  if (response.status === 204) return undefined as T;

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

export const api = {
  meta: () => request<Meta>("/meta"),
  overview: () => request<Overview>("/overview"),
  scans: () => request<{ scans: ScanListItem[] }>("/scans"),
  scan: (id: string) => request<Scan>(`/scans/${id}`),
  deleteScan: (id: string) => request<void>(`/scans/${id}`, { method: "DELETE" }),
  selfguard: (refresh = false) => request<SelfGuard>(`/selfguard${refresh ? "?refresh=true" : ""}`),
  samples: () => request<{ samples: Sample[] }>("/samples"),
  whatIf: (scanId: string, componentKey: string, version: string) =>
    request<WhatIf>(`/scans/${scanId}/what-if`, {
      method: "POST",
      body: JSON.stringify({ component_key: componentKey, version }),
    }),

  createScan: (input: { file?: File; content?: string; filename?: string; projectName?: string }) => {
    if (input.file) {
      const form = new FormData();
      form.append("file", input.file);
      if (input.projectName) form.append("project_name", input.projectName);
      return request<Scan>("/scans", { method: "POST", body: form });
    }
    return request<Scan>("/scans", {
      method: "POST",
      body: JSON.stringify({
        filename: input.filename || "pasted.txt",
        project_name: input.projectName || undefined,
        content: input.content || "",
      }),
    });
  },

  exportUrl: (scanId: string, kind: "sbom" | "report.json" | "report.html") =>
    `/api/scans/${scanId}/${kind}`,
};
