import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  BadgeCheck,
  Boxes,
  CircleAlert,
  Database,
  Download,
  Gauge,
  KeyRound,
  LogOut,
  Package,
  Plus,
  RefreshCw,
  Save,
  ScanLine,
  ShieldCheck,
  ShieldEllipsis,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { ApiError } from "../lib/api";
import {
  adminApi,
  type AdminScanRow,
  type AdminSession,
  type AdminSettings,
  type AdminOverview,
  type AuditResult,
  type CuratedAdvisory,
} from "../lib/admin";
import { Sparkline } from "../components/charts";
import { SeverityChip, SkeletonRows, Stat } from "../components/ui";

type Tab = "overview" | "advisories" | "audit" | "settings";

const TABS: { key: Tab; label: string; icon: typeof Gauge }[] = [
  { key: "overview", label: "Overview", icon: Gauge },
  { key: "advisories", label: "Advisory feed", icon: Package },
  { key: "audit", label: "Security audit", icon: ShieldEllipsis },
  { key: "settings", label: "Settings", icon: Database },
];

const EMPTY_FORM = {
  advisory_id: "",
  package: "",
  ecosystem: "npm",
  affected: "<1.0.0",
  fixed_version: "",
  severity: "high",
  cvss_score: "",
  summary: "",
  details: "",
  url: "",
  aliases: "",
  active: true,
};

export function AdminPage() {
  const [session, setSession] = useState<AdminSession | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("overview");

  const refreshSession = useCallback(async () => {
    try {
      setSession(await adminApi.session());
      setError(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not reach the admin API.");
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  useEffect(() => {
    document.title = "CHAINTRACE — owner console";
    const meta = document.createElement("meta");
    meta.name = "robots";
    meta.content = "noindex, nofollow";
    document.head.appendChild(meta);
    return () => {
      meta.remove();
    };
  }, []);

  if (error) {
    return (
      <div className="admin-shell">
        <div className="admin-gate card">
          <CircleAlert size={22} style={{ color: "var(--critical)" }} />
          <h1>Console unavailable</h1>
          <p className="muted">{error}</p>
          <button className="btn" onClick={() => void refreshSession()}>
            <RefreshCw size={14} /> Retry
          </button>
        </div>
      </div>
    );
  }

  if (!session) {
    return (
      <div className="admin-shell">
        <div className="admin-gate card">
          <div className="skeleton" style={{ height: 22, width: 180, margin: "0 auto 14px" }} />
          <div className="skeleton" style={{ height: 40, width: 260, margin: "0 auto" }} />
        </div>
      </div>
    );
  }

  if (!session.enabled) {
    return (
      <div className="admin-shell">
        <div className="admin-gate card">
          <ShieldEllipsis size={26} style={{ color: "var(--medium)" }} />
          <h1>Console not configured</h1>
          <p className="muted">
            No admin key is set on this server, so the console stays locked instead of falling back to a default
            password.
          </p>
          <pre className="admin-code">
{`# set once, then restart the server
CHAINTRACE_ADMIN_KEY="<your-long-random-key>"`}
          </pre>
          <p className="small muted">
            On Render: Environment → add variable → redeploy. The key is hashed with scrypt at startup and never stored in
            plain text.
          </p>
          <Link className="btn" to="/app">
            Back to workspace
          </Link>
        </div>
      </div>
    );
  }

  if (!session.ip_allowed) {
    return (
      <div className="admin-shell">
        <div className="admin-gate card">
          <ShieldEllipsis size={24} style={{ color: "var(--medium)" }} />
          <h1>Console closed from here</h1>
          <p className="muted">
            This build restricts the owner console to specific addresses. Add this one to CHAINTRACE_ADMIN_IPS or open the
            console from an allowed network.
          </p>
        </div>
      </div>
    );
  }

  if (!session.authenticated) {
    return <AdminLogin session={session} onSuccess={refreshSession} />;
  }

  return <AdminConsole session={session} tab={tab} setTab={setTab} onLogout={refreshSession} />;
}

function AdminLogin({ session, onSuccess }: { session: AdminSession; onSuccess: () => Promise<void> }) {
  const [user, setUser] = useState(session.user || "");
  const [key, setKey] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const needsCode = session.totp_required;

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!user.trim() || !key.trim() || busy) return;
    if (needsCode && code.replace(/\D/g, "").length !== 6) return;
    setBusy(true);
    setError(null);
    try {
      await adminApi.login(user.trim(), key.trim(), needsCode ? code.replace(/\D/g, "") : undefined);
      setKey("");
      setCode("");
      await onSuccess();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Login failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="admin-shell">
      <form className="admin-gate card" onSubmit={submit}>
        <div className="admin-gate__icon">
          <KeyRound size={20} />
        </div>
        <h1>Owner console</h1>
        <p className="muted">
          Private area: all scans, the curated advisory feed and the live security audit. Not linked from the public
          navigation.
        </p>
        <label className="admin-field">
          <span>Owner id</span>
          <input
            value={user}
            onChange={(event) => setUser(event.target.value)}
            placeholder="rana"
            autoComplete="username"
            autoFocus
            required
          />
        </label>
        <label className="admin-field">
          <span>Password</span>
          <input
            type="password"
            autoComplete="current-password"
            value={key}
            onChange={(event) => setKey(event.target.value)}
            placeholder="Paste the key configured on the server"
            aria-invalid={Boolean(error)}
            required
          />
        </label>
        {needsCode ? (
          <label className="admin-field">
            <span>6-digit code</span>
            <input
              value={code}
              onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 6))}
              placeholder="123456"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={6}
              className="mono"
              aria-invalid={Boolean(error)}
              required
            />
          </label>
        ) : null}
        {error ? (
          <p className="admin-error" role="alert">
            <CircleAlert size={13} /> {error}
          </p>
        ) : null}
        <button
          className="btn btn--primary full"
          type="submit"
          disabled={busy || !key.trim() || !user.trim() || (needsCode && code.length !== 6)}
        >
          {busy ? <RefreshCw size={14} className="spin" /> : <KeyRound size={14} />}
          Unlock
        </button>
        <p className="small muted">
          {session.attempts_left} of 5 attempts left · 15 minute lockout after 5 failures · {session.session_hours}h
          session, HttpOnly cookie
          {session.single_session ? " · one active device" : ""}
          {needsCode ? " · two-step verification on" : ""}
          {session.allowlist_size ? ` · ${session.allowlist_size} allowed address(es)` : ""}
        </p>
        <Link className="admin-back" to="/app">
          ← Back to workspace
        </Link>
      </form>
    </div>
  );
}

function AdminConsole({
  session,
  tab,
  setTab,
  onLogout,
}: {
  session: AdminSession;
  tab: Tab;
  setTab: (tab: Tab) => void;
  onLogout: () => Promise<void>;
}) {
  const logout = async () => {
    try {
      await adminApi.logout();
    } finally {
      await onLogout();
    }
  };

  return (
    <div className="admin-console">
      <header className="admin-top">
        <div className="admin-top__brand">
          <span className="admin-dot" aria-hidden="true" />
          <div>
            <strong>CHAINTRACE</strong>
            <span>Owner console</span>
          </div>
        </div>
        <nav className="admin-tabs" aria-label="Console sections">
          {TABS.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                className={`admin-tab${tab === item.key ? " is-active" : ""}`}
                onClick={() => setTab(item.key)}
                aria-current={tab === item.key ? "page" : undefined}
              >
                <Icon size={14} />
                {item.label}
              </button>
            );
          })}
        </nav>
        <div className="admin-top__right">
          <Link to="/app" className="admin-link">
            <ScanLine size={13} /> Workspace
          </Link>
          <span className="admin-session" title={`Signed in as ${session.user} · expires ${session.expires_at ?? ""}`}>
            <ShieldCheck size={13} /> {session.user}
            {session.single_session ? " · 1 device" : ""}
          </span>
          <button className="icon-btn" onClick={() => void logout()} aria-label="Sign out">
            <LogOut size={15} />
          </button>
        </div>
      </header>

      <main className="admin-body">
        {tab === "overview" ? <OverviewTab /> : null}
        {tab === "advisories" ? <AdvisoriesTab /> : null}
        {tab === "audit" ? <AuditTab /> : null}
        {tab === "settings" ? <SettingsTab /> : null}
      </main>
    </div>
  );
}

function OverviewTab() {
  const [data, setData] = useState<AdminOverview | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    adminApi
      .overview()
      .then(setData)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Could not load the overview."));
  }, []);

  if (error) return <p className="admin-error">{error}</p>;
  if (!data) return <SkeletonRows rows={6} />;

  const days = Object.keys(data.timeline).sort();
  const values = days.map((day) => data.timeline[day]);

  return (
    <div className="stack">
      <div className="admin-stats">
        <Stat label="Scans" value={data.counts.scans} icon={<Boxes />} />
        <Stat label="Findings" value={data.counts.findings} icon={<ShieldEllipsis />} tone="danger" />
        <Stat label="Components" value={data.counts.components} icon={<Package />} tone="blue" />
        <Stat label="Sessions" value={data.counts.sessions} icon={<Activity />} tone="violet" />
        <Stat label="Curated advisories" value={data.counts.curated_advisories} icon={<Plus />} />
        <Stat label="Cached advisories" value={data.counts.cached_advisories} icon={<Database />} tone="blue" />
      </div>

      <div className="admin-grid">
        <section className="card admin-card">
          <header className="admin-card__head">
            <h3>Scans in the last 7 days</h3>
            <span className="tag">{data.counts.scans_last_7_days} total</span>
          </header>
          {values.length > 1 ? (
            <Sparkline values={values} height={70} />
          ) : (
            <p className="muted small">Not enough history yet — run a scan and this fills in.</p>
          )}
          <div className="admin-timeline">
            {days.slice(-7).map((day) => (
              <span key={day}>
                {day.slice(5)} <b>{data.timeline[day]}</b>
              </span>
            ))}
          </div>
        </section>

        <section className="card admin-card">
          <header className="admin-card__head">
            <h3>Highest exposure</h3>
            <span className="tag">{data.environment.version}</span>
          </header>
          <ul className="admin-list">
            {data.worst_scans.map((scan) => (
              <li key={scan.id}>
                <Link to={`/app/scans/${scan.id}`}>
                  <b>{scan.project_name}</b>
                  <span className="mono">{scan.risk_score.toFixed(1)}</span>
                </Link>
                <small>
                  {scan.finding_count} findings · {scan.component_count} deps · session {scan.session}
                </small>
              </li>
            ))}
            {data.worst_scans.length === 0 ? <li className="muted small">No scans yet.</li> : null}
          </ul>
        </section>
      </div>

      <section className="card admin-card">
        <header className="admin-card__head">
          <h3>Latest curated advisories</h3>
          <span className="tag tag--pass">{data.counts.active_curated} active</span>
        </header>
        {data.curated.length ? (
          <div className="admin-rows">
            {data.curated.map((row) => (
              <div key={row.advisory_id} className="admin-row">
                <span className="mono">{row.advisory_id}</span>
                <b>{row.package}</b>
                <span className="mono small">{row.ecosystem} · {row.affected}</span>
                <SeverityChip severity={row.severity} />
              </div>
            ))}
          </div>
        ) : (
          <p className="muted small">
            Nothing curated yet. The advisory feed tab adds private findings that OSV will never know about.
          </p>
        )}
      </section>

      <AllScansCard />

      <p className="small muted">
        Advisory source: <span className="mono">{data.environment.advisory_source}</span> · cache{" "}
        {data.environment.cache_ttl_hours}h · admin{" "}
        {data.environment.admin_enabled ? "enabled" : "disabled"}
      </p>
    </div>
  );
}

function AllScansCard() {
  const [rows, setRows] = useState<AdminScanRow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");

  const load = useCallback(async () => {
    try {
      const payload = await adminApi.scans(300);
      setRows(payload.scans);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load scans.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const remove = async (row: AdminScanRow) => {
    if (!window.confirm(`Delete the scan for ${row.project_name}?`)) return;
    try {
      await adminApi.deleteScan(row.id);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Delete failed.");
    }
  };

  const visible = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!rows) return [];
    if (!needle) return rows.slice(0, 50);
    return rows
      .filter((row) => `${row.project_name} ${row.filename} ${row.session} ${row.kind}`.toLowerCase().includes(needle))
      .slice(0, 50);
  }, [rows, query]);

  return (
    <section className="card admin-card">
      <header className="admin-card__head">
        <h3>Every scan, every session</h3>
        <input
          className="admin-search"
          placeholder="Filter by project, file or session"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          aria-label="Filter scans"
        />
      </header>
      {error ? <p className="admin-error">{error}</p> : null}
      {rows === null ? (
        <SkeletonRows rows={4} />
      ) : rows.length === 0 ? (
        <p className="muted small">No scans yet.</p>
      ) : (
        <div className="table-wrap">
          <table className="table table--compact">
            <thead>
              <tr>
                <th>Project</th>
                <th>Session</th>
                <th>Deps</th>
                <th>Findings</th>
                <th>Risk</th>
                <th>Source</th>
                <th aria-label="Actions" />
              </tr>
            </thead>
            <tbody>
              {visible.map((row) => (
                <tr key={row.id}>
                  <td>
                    <Link to={`/app/scans/${row.id}`}>{row.project_name}</Link>
                    <small className="muted"> {row.is_demo ? "demo" : row.kind}</small>
                  </td>
                  <td className="mono">{row.session}</td>
                  <td className="mono">{row.component_count}</td>
                  <td className="mono">{row.finding_count}</td>
                  <td className="mono">{row.risk_score.toFixed(1)}</td>
                  <td className="mono small">{row.data_source}</td>
                  <td>
                    <button
                      className="icon-btn icon-btn--sm"
                      onClick={() => void remove(row)}
                      aria-label={`Delete scan ${row.project_name}`}
                    >
                      <Trash2 size={13} />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="small muted">
        Showing {visible.length} of {rows?.length ?? 0} · sessions are shown as a 6-character prefix, never the full
        id.
      </p>
    </section>
  );
}

function AdvisoriesTab() {
  const [rows, setRows] = useState<CuratedAdvisory[] | null>(null);
  const [form, setForm] = useState({ ...EMPTY_FORM });
  const [editing, setEditing] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [importText, setImportText] = useState("");

  const load = useCallback(async () => {
    try {
      const payload = await adminApi.advisories();
      setRows(payload.advisories);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not load advisories.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const reset = () => {
    setForm({ ...EMPTY_FORM });
    setEditing(null);
  };

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    const payload = {
      advisory_id: form.advisory_id || undefined,
      package: form.package,
      ecosystem: form.ecosystem,
      affected: form.affected,
      fixed_version: form.fixed_version || null,
      severity: form.severity as CuratedAdvisory["severity"],
      cvss_score: form.cvss_score === "" ? null : Number(form.cvss_score),
      summary: form.summary,
      details: form.details,
      url: form.url || null,
      aliases: form.aliases
        .split(",")
        .map((alias) => alias.trim())
        .filter(Boolean),
      active: form.active,
    };
    try {
      if (editing) {
        await adminApi.updateAdvisory(editing, payload as Partial<CuratedAdvisory>);
        setMessage(`Updated ${editing}. New scans pick up the change immediately.`);
      } else {
        const created = await adminApi.createAdvisory(payload);
        setMessage(`Added ${created.advisory.advisory_id}. It now appears in scans of ${form.package}.`);
      }
      reset();
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Save failed.");
    } finally {
      setBusy(false);
    }
  };

  const startEdit = (row: CuratedAdvisory) => {
    setEditing(row.advisory_id);
    setForm({
      advisory_id: row.advisory_id,
      package: row.package,
      ecosystem: row.ecosystem,
      affected: row.affected,
      fixed_version: row.fixed_version ?? "",
      severity: row.severity,
      cvss_score: row.cvss_score === null ? "" : String(row.cvss_score),
      summary: row.summary,
      details: row.details,
      url: row.url ?? "",
      aliases: (row.aliases || []).join(", "),
      active: row.active,
    });
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const remove = async (row: CuratedAdvisory) => {
    if (!window.confirm(`Delete ${row.advisory_id}? Existing scans keep their stored findings.`)) return;
    try {
      await adminApi.deleteAdvisory(row.advisory_id);
      if (editing === row.advisory_id) reset();
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Delete failed.");
    }
  };

  const runImport = async () => {
    setError(null);
    setMessage(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(importText);
    } catch {
      setError("Import needs valid JSON (an array of advisories, or an object with an `advisories` array).");
      return;
    }
    const list = Array.isArray(parsed) ? parsed : Array.isArray((parsed as { advisories?: unknown[] }).advisories)
      ? (parsed as { advisories: unknown[] }).advisories
      : null;
    if (!list) {
      setError("Expected an array of advisories.");
      return;
    }
    try {
      const result = await adminApi.importAdvisories(list);
      setMessage(`Imported ${result.created}, skipped ${result.skipped} duplicate(s).`);
      if (result.errors.length) setError(result.errors.join(" · "));
      setImportText("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Import failed.");
    }
  };

  const exportJson = async () => {
    try {
      const payload = await adminApi.exportAdvisories();
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = "chaintrace-advisories.json";
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Export failed.");
    }
  };

  return (
    <div className="stack">
      <section className="card admin-card">
        <header className="admin-card__head">
          <h3>{editing ? `Edit ${editing}` : "Add an advisory only you know about"}</h3>
          <span className="tag">merged into every scan</span>
        </header>

        <form className="admin-form" onSubmit={submit}>
          <label className="admin-field">
            <span>Package</span>
            <input
              value={form.package}
              onChange={(event) => setForm({ ...form, package: event.target.value })}
              placeholder="internal-sdk"
              required
            />
          </label>
          <label className="admin-field">
            <span>Ecosystem</span>
            <select value={form.ecosystem} onChange={(event) => setForm({ ...form, ecosystem: event.target.value })}>
              <option value="npm">npm</option>
              <option value="PyPI">PyPI</option>
            </select>
          </label>
          <label className="admin-field">
            <span>Affected versions</span>
            <input
              value={form.affected}
              onChange={(event) => setForm({ ...form, affected: event.target.value })}
              placeholder="<2.1.0 or >=1.0,<1.4.2"
              required
            />
          </label>
          <label className="admin-field">
            <span>Fixed version</span>
            <input
              value={form.fixed_version}
              onChange={(event) => setForm({ ...form, fixed_version: event.target.value })}
              placeholder="2.1.0 (leave empty if none)"
            />
          </label>
          <label className="admin-field">
            <span>Severity</span>
            <select value={form.severity} onChange={(event) => setForm({ ...form, severity: event.target.value })}>
              {["critical", "high", "medium", "low", "info"].map((level) => (
                <option key={level} value={level}>
                  {level}
                </option>
              ))}
            </select>
          </label>
          <label className="admin-field">
            <span>CVSS (optional)</span>
            <input
              type="number"
              min={0}
              max={10}
              step={0.1}
              value={form.cvss_score}
              onChange={(event) => setForm({ ...form, cvss_score: event.target.value })}
              placeholder="9.1"
            />
          </label>
          <label className="admin-field admin-field--wide">
            <span>Summary</span>
            <input
              value={form.summary}
              onChange={(event) => setForm({ ...form, summary: event.target.value })}
              placeholder="Header injection in our internal wrapper"
            />
          </label>
          <label className="admin-field admin-field--wide">
            <span>Details</span>
            <textarea
              rows={3}
              value={form.details}
              onChange={(event) => setForm({ ...form, details: event.target.value })}
              placeholder="What breaks, who reported it, how to verify. Shown in the finding drawer."
            />
          </label>
          <label className="admin-field">
            <span>Reference URL</span>
            <input
              value={form.url}
              onChange={(event) => setForm({ ...form, url: event.target.value })}
              placeholder="https://wiki.internal/security/..."
            />
          </label>
          <label className="admin-field">
            <span>Aliases</span>
            <input
              value={form.aliases}
              onChange={(event) => setForm({ ...form, aliases: event.target.value })}
              placeholder="JIRA-4411, CVE-2026-0001"
            />
          </label>
          <label className="admin-field admin-field--check">
            <input
              type="checkbox"
              checked={form.active}
              onChange={(event) => setForm({ ...form, active: event.target.checked })}
            />
            <span>Active — include in scans</span>
          </label>

          <div className="admin-form__actions">
            <button className="btn btn--primary" type="submit" disabled={busy}>
              {busy ? <RefreshCw size={14} className="spin" /> : editing ? <Save size={14} /> : <Plus size={14} />}
              {editing ? "Save changes" : "Add advisory"}
            </button>
            {editing ? (
              <button className="btn" type="button" onClick={reset}>
                <X size={14} /> Cancel
              </button>
            ) : null}
            <span className="mono small muted">{form.advisory_id || "id assigned automatically (CT-YEAR-###)"}</span>
          </div>
        </form>

        {message ? <p className="admin-note admin-note--ok">{message}</p> : null}
        {error ? (
          <p className="admin-error" role="alert">
            <CircleAlert size={13} /> {error}
          </p>
        ) : null}
      </section>

      <section className="card admin-card">
        <header className="admin-card__head">
          <h3>Curated feed</h3>
          <div className="row gap-8">
            <button className="btn btn--sm" onClick={() => void exportJson()}>
              <Download size={13} /> Export
            </button>
          </div>
        </header>
        {rows === null ? (
          <SkeletonRows rows={3} />
        ) : rows.length === 0 ? (
          <p className="muted small">Empty. Add the first advisory above, or paste a JSON list below.</p>
        ) : (
          <div className="table-wrap">
            <table className="table table--compact">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Package</th>
                  <th>Affected</th>
                  <th>Severity</th>
                  <th>Fix</th>
                  <th>State</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.advisory_id}>
                    <td className="mono">{row.advisory_id}</td>
                    <td>
                      <b>{row.package}</b> <span className="small muted">{row.ecosystem}</span>
                    </td>
                    <td className="mono">{row.affected}</td>
                    <td>
                      <SeverityChip severity={row.severity} />
                    </td>
                    <td className="mono">{row.fixed_version ?? "—"}</td>
                    <td>
                      <span className={`tag ${row.active ? "tag--pass" : "tag--warn"}`}>
                        {row.active ? "active" : "paused"}
                      </span>
                    </td>
                    <td>
                      <div className="row gap-6">
                        <button className="icon-btn icon-btn--sm" onClick={() => startEdit(row)} aria-label="Edit">
                          <Save size={13} />
                        </button>
                        <button className="icon-btn icon-btn--sm" onClick={() => void remove(row)} aria-label="Delete">
                          <Trash2 size={13} />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card admin-card">
        <header className="admin-card__head">
          <h3>Bulk import</h3>
          <span className="tag">max 200 per call</span>
        </header>
        <p className="small muted">
          Paste an array (or an exported file) and import. Duplicate ids are skipped, invalid rows are reported without
          blocking the rest.
        </p>
        <textarea
          className="admin-import"
          rows={6}
          value={importText}
          onChange={(event) => setImportText(event.target.value)}
          placeholder={`[{"package":"internal-sdk","ecosystem":"npm","affected":"<1.4.2","severity":"high"}]`}
        />
        <div className="row gap-8 mt-8">
          <button className="btn btn--sm" onClick={() => void runImport()} disabled={!importText.trim()}>
            <Upload size={13} /> Import
          </button>
          <button className="btn btn--ghost btn--sm" onClick={() => setImportText("")}>
            Clear
          </button>
        </div>
      </section>
    </div>
  );
}

function AuditTab() {
  const [result, setResult] = useState<AuditResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      setResult(await adminApi.audit());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Audit failed.");
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void run();
  }, [run]);

  const grouped = useMemo(() => {
    if (!result) return [];
    return [
      { key: "fail", label: "Failing", items: result.checks.filter((check) => check.status === "fail") },
      { key: "warn", label: "Needs attention", items: result.checks.filter((check) => check.status === "warn") },
      { key: "pass", label: "Passing", items: result.checks.filter((check) => check.status === "pass") },
    ].filter((group) => group.items.length);
  }, [result]);

  return (
    <div className="stack">
      <section className="card admin-card">
        <header className="admin-card__head">
          <h3>Live security audit</h3>
          <button className="btn btn--sm" onClick={() => void run()} disabled={busy}>
            <RefreshCw size={13} className={busy ? "spin" : undefined} /> {busy ? "Running" : "Re-run"}
          </button>
        </header>
        <p className="small muted">
          These checks call the running service and assert what the threat model claims: headers, admin auth, session
          isolation, input limits, injection safety, rate limiting, output escaping, cookie flags. Temporary scans are
          created and deleted, so nothing is left behind.
        </p>
        {error ? (
          <p className="admin-error" role="alert">
            <CircleAlert size={13} /> {error}
          </p>
        ) : null}
        {result ? (
          <>
            <div className="audit-summary">
              <span className={`audit-badge ${result.passed ? "is-pass" : "is-fail"}`}>
                {result.passed ? <BadgeCheck size={15} /> : <CircleAlert size={15} />}
                {result.passed ? "All checks pass" : `${result.counts.fail ?? 0} failing`}
              </span>
              <span className="mono small">
                {result.counts.pass ?? 0} pass · {result.counts.warn ?? 0} warn · {result.counts.fail ?? 0} fail ·{" "}
                {result.duration_ms ?? 0} ms
              </span>
            </div>
            {grouped.map((group) => (
              <div key={group.key} className="audit-group">
                <h4>{group.label}</h4>
                {group.items.map((check) => (
                  <div key={check.key} className={`audit-row audit-row--${check.status}`}>
                    <span className="audit-row__dot" aria-hidden="true" />
                    <div>
                      <b>{check.label}</b>
                      <p>{check.detail}</p>
                      {check.evidence.length ? (
                        <ul>
                          {check.evidence.map((line) => (
                            <li key={line} className="mono">
                              {line}
                            </li>
                          ))}
                        </ul>
                      ) : null}
                    </div>
                  </div>
                ))}
              </div>
            ))}
            <p className="small muted">Generated {result.generated_at} · re-run after any deploy or config change.</p>
          </>
        ) : (
          <SkeletonRows rows={5} />
        )}
      </section>
    </div>
  );
}

function TwoFactorCard() {
  const [state, setState] = useState<{ enabled: boolean; pending: boolean } | null>(null);
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const load = useCallback(() => {
    adminApi
      .totpState()
      .then((data) => setState({ enabled: data.enabled, pending: data.pending }))
      .catch((err) => setError(err instanceof ApiError ? err.message : "Could not read the 2FA state."));
  }, []);

  useEffect(load, [load]);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setError(null);
    setNote(null);
    try {
      await action();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    } finally {
      setBusy(false);
    }
  };

  const start = () =>
    run(async () => {
      const data = await adminApi.totpEnroll();
      setSetup({ secret: data.secret, uri: data.uri });
      setCode("");
    });

  const confirm = () =>
    run(async () => {
      const result = await adminApi.totpConfirm(code);
      setSetup(null);
      setCode("");
      setNote(`Two-step verification is on. Secret saved in ${result.stored_in}.`);
      load();
    });

  const disable = () =>
    run(async () => {
      await adminApi.totpDisable(code);
      setCode("");
      setNote("Two-step verification is off.");
      load();
    });

  const grouped = setup ? setup.secret.match(/.{1,4}/g)?.join(" ") ?? setup.secret : "";

  return (
    <section className="card admin-card">
      <header className="admin-card__head">
        <h3>Two-step verification</h3>
        <span className={`tag ${state?.enabled ? "tag--pass" : "tag--warn"}`}>
          {state?.enabled ? "TOTP on" : "TOTP off"}
        </span>
      </header>

      {state?.enabled ? (
        <>
          <p className="small muted">
            Every sign-in needs the 6-digit code from your authenticator app, so a leaked password alone cannot open the
            console. Turning it off requires a current code.
          </p>
          <label className="admin-field">
            <span>Code from the app</span>
            <input
              value={code}
              onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 6))}
              placeholder="123456"
              inputMode="numeric"
              autoComplete="one-time-code"
              className="mono"
              maxLength={6}
            />
          </label>
          <div className="admin-actions">
            <button className="btn btn--ghost" type="button" onClick={disable} disabled={busy || code.length !== 6}>
              <ShieldEllipsis size={14} /> Turn off 2FA
            </button>
          </div>
        </>
      ) : setup ? (
        <>
          <p className="small muted">
            Open Google Authenticator, Authy, 1Password or iOS Passwords → <b>Enter a setup key</b> → paste this:
          </p>
          <div className="admin-secret">
            <code className="mono">{grouped}</code>
            <button
              className="btn btn--ghost btn--sm"
              type="button"
              onClick={() => navigator.clipboard?.writeText(setup.secret)}
            >
              Copy
            </button>
          </div>
          <p className="small muted mono wrap-any">{setup.uri}</p>
          <label className="admin-field">
            <span>Code shown by the app</span>
            <input
              value={code}
              onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 6))}
              placeholder="123456"
              inputMode="numeric"
              autoComplete="one-time-code"
              className="mono"
              maxLength={6}
              autoFocus
            />
          </label>
          <div className="admin-actions">
            <button className="btn btn--primary" type="button" onClick={confirm} disabled={busy || code.length !== 6}>
              <ShieldCheck size={14} /> Confirm and turn on
            </button>
            <button
              className="btn btn--ghost"
              type="button"
              onClick={() => {
                setSetup(null);
                setCode("");
                void adminApi.totpCancel().catch(() => undefined);
              }}
              disabled={busy}
            >
              Cancel
            </button>
          </div>
        </>
      ) : (
        <>
          <p className="small muted">
            Add a second factor: a 30-second code from your phone on top of the password. Setup takes about a minute and
            needs no restart.
          </p>
          <button className="btn btn--primary" type="button" onClick={start} disabled={busy}>
            <KeyRound size={14} /> Set up two-step verification
          </button>
        </>
      )}

      {error ? (
        <p className="admin-error" role="alert">
          <CircleAlert size={13} /> {error}
        </p>
      ) : null}
      {note ? <p className="small success-text">{note}</p> : null}
      <p className="small muted">
        Standard TOTP (SHA-1, 6 digits, 30 seconds). Losing the phone? Delete <code>.admin-totp.txt</code> and restart.
      </p>
    </section>
  );
}

function SettingsTab() {
  const [data, setData] = useState<AdminSettings | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    adminApi
      .settings()
      .then(setData)
      .catch((err) => setError(err instanceof ApiError ? err.message : "Could not load settings."));
  }, []);

  if (error) return <p className="admin-error">{error}</p>;
  if (!data) return <SkeletonRows rows={6} />;

  const cookie = data.security.cookie as Record<string, unknown>;

  return (
    <div className="admin-grid">
      <section className="card admin-card">
        <header className="admin-card__head">
          <h3>Security posture</h3>
          <span className={`tag ${data.security.admin_enabled ? "tag--pass" : "tag--fail"}`}>
            {data.security.admin_enabled ? "admin on" : "admin off"}
          </span>
        </header>
        <dl className="kv">
          <div className="kv__row">
            <dt>Admin key storage</dt>
            <dd>{data.security.key_storage}</dd>
          </div>
          <div className="kv__row">
            <dt>Session length</dt>
            <dd className="mono">{data.security.session_hours}h</dd>
          </div>
          <div className="kv__row">
            <dt>Cookie</dt>
            <dd className="mono">
              {String(cookie.name)} · HttpOnly · SameSite={String(cookie.samesite)} · Secure {String(cookie.secure)}
            </dd>
          </div>
          <div className="kv__row">
            <dt>Write header</dt>
            <dd className="mono">{data.security.admin_header}: 1</dd>
          </div>
          <div className="kv__row">
            <dt>Advisory source</dt>
            <dd className="mono">{data.data.advisory_source}</dd>
          </div>
          <div className="kv__row">
            <dt>Cache TTL</dt>
            <dd className="mono">{data.data.cache_ttl_hours}h</dd>
          </div>
          <div className="kv__row">
            <dt>Offline snapshot</dt>
            <dd>{data.data.snapshot_present ? "bundled" : "missing"}</dd>
          </div>
        </dl>
      </section>

      <TwoFactorCard />

      <section className="card admin-card">
        <header className="admin-card__head">
          <h3>Effective limits</h3>
          <span className="tag">{data.version}</span>
        </header>
        <div className="admin-rows">
          {Object.entries(data.limits).map(([key, value]) => (
            <div key={key} className="admin-row">
              <span className="mono small">{key}</span>
              <b>{value.toLocaleString()}</b>
            </div>
          ))}
        </div>
        <p className="small muted">
          Change these with environment variables (for example <code>CHAINTRACE_MAX_UPLOAD_BYTES</code>) and restart.
        </p>
      </section>
    </div>
  );
}


