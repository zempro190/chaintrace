import { Link, useNavigate } from "react-router-dom";
import { ArrowRight, Boxes, Database, RefreshCw, ScanLine, ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { fullDate, plural, relativeTime } from "../lib/format";
import { SeverityDonut, SeverityBars, Sparkline } from "../components/charts";
import { Empty, ErrorBox, Notice, SeverityChip, SeverityStrip, SkeletonRows, Stat } from "../components/ui";
import { ScanTable } from "../components/ScanTable";
import { Tilt } from "../components/motion";

export function Overview() {
  const navigate = useNavigate();
  const { data, error, loading, reload } = useAsync(() => api.overview(), "overview");

  const onDelete = async (id: string) => {
    await api.deleteScan(id);
    reload();
  };

  if (loading && !data) {
    return (
      <>
        <div className="page-head">
          <div>
            <h1 className="page-title">Supply-chain posture</h1>
            <p className="page-sub">Loading your workspace…</p>
          </div>
        </div>
        <div className="grid grid--4">
          {[0, 1, 2, 3].map((index) => (
            <div className="card card--pad" key={index}>
              <SkeletonRows rows={2} height={14} />
            </div>
          ))}
        </div>
      </>
    );
  }

  if (error && !data) {
    return (
      <>
        <div className="page-head">
          <div>
            <h1 className="page-title">Supply-chain posture</h1>
            <p className="page-sub">The dashboard could not reach the API.</p>
          </div>
        </div>
        <ErrorBox>{error}</ErrorBox>
        <div className="row mt-16">
          <button className="btn" onClick={reload}>
            <RefreshCw />
            Retry
          </button>
        </div>
      </>
    );
  }

  const overview = data!;
  const latest = overview.recent_scans[0];
  const isFirstRun = overview.scan_count === 0;

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Supply-chain posture</h1>
          <p className="page-sub">
            Everything below is produced by real scans in this workspace. Demo scans are always visible; your own scans
            are scoped to this browser session.
          </p>
        </div>
        <div className="page-actions">
          <button className="btn" onClick={reload} aria-label="Refresh dashboard">
            <RefreshCw />
            Refresh
          </button>
          <Link to="/app/scan" className="btn btn--primary">
            <ScanLine />
            New scan
          </Link>
        </div>
      </div>

      {isFirstRun ? (
        <div className="card">
          <Empty
            title="No scans yet"
            icon={<ScanLine size={22} />}
            action={
              <Link to="/app/scan" className="btn btn--primary mt-6">
                Run your first scan
              </Link>
            }
          >
            Upload a <span className="mono">package-lock.json</span>, <span className="mono">package.json</span> or{" "}
            <span className="mono">requirements.txt</span> — or try one of the sample projects on the scan page.
          </Empty>
        </div>
      ) : (
        <>
          <div className="grid grid--4">
            <Tilt className="card card--link">
              <Link to="/app/scans">
                <Stat
                  label="Scans"
                  value={overview.scan_count}
                  hint={latest ? `last ${relativeTime(latest.created_at)}` : undefined}
                  icon={<Boxes size={16} />}
                />
              </Link>
            </Tilt>
            <Tilt className="card card--link">
              <Stat
                label="Dependencies"
                value={overview.total_components}
                hint={`${plural(overview.total_findings, "finding")} across all scans`}
                icon={<Database size={16} />}
                tone="blue"
              />
            </Tilt>
            <Tilt className="card card--link">
              <Stat
                label="Findings"
                value={overview.total_findings}
                hint={
                  <span className="row gap-6">
                    <SeverityChip severity="critical" /> {overview.severity_counts.critical ?? 0}
                    <SeverityChip severity="high" /> {overview.severity_counts.high ?? 0}
                  </span>
                }
                icon={<ShieldAlert size={16} />}
                tone="danger"
              />
            </Tilt>
            <Tilt className="card card--link">
              <Stat
                label="Worst risk"
                value={overview.worst_risk.toFixed(1)}
                hint={`average ${overview.average_risk.toFixed(1)} / 100`}
                icon={<ShieldCheck size={16} />}
                tone="violet"
              />
            </Tilt>
          </div>

          <div className="grid grid--2 mt-16">
            <div className="card">
              <div className="card__head">
                <div>
                  <div className="card__title">Severity distribution</div>
                  <div className="card__sub">all scans in this workspace</div>
                </div>
                <SeverityStrip counts={overview.severity_counts} />
              </div>
              <div className="card__body">
                <SeverityDonut counts={overview.severity_counts} />
                <div className="divider" />
                <SeverityBars counts={overview.severity_counts} />
              </div>
            </div>

            <div className="card">
              <div className="card__head">
                <div>
                  <div className="card__title">Top findings by priority</div>
                  <div className="card__sub">highest score first, deduplicated by advisory</div>
                </div>
                <button className="btn btn--ghost btn--sm" onClick={() => navigate(latest ? `/app/scans/${latest.id}` : "/app/scans")}>
                  Open latest scan
                  <ArrowRight />
                </button>
              </div>
              <div className="card__body stack gap-10">
                {overview.top_findings.length === 0 ? (
                  <p className="muted" style={{ fontSize: 13 }}>
                    No advisories matched the scanned components.
                  </p>
                ) : (
                  overview.top_findings.slice(0, 5).map((finding) => (
                    <Link
                      key={`${finding.scan_id}-${finding.advisory_id}-${finding.component_key}`}
                      to={finding.scan_id ? `/app/scans/${finding.scan_id}?finding=${finding.id}` : "/app/scans"}
                      className="card card--link"
                      style={{ padding: "12px 14px", background: "rgba(150,180,235,.04)" }}
                    >
                      <div className="row row--between" style={{ gap: 10 }}>
                        <div style={{ minWidth: 0 }}>
                          <div className="row gap-10" style={{ marginBottom: 6 }}>
                            <SeverityChip severity={finding.severity_label} />
                            <span className="mono" style={{ fontSize: 11.5, color: "var(--muted)" }}>
                              {finding.component_name} {finding.component_version ?? ""}
                            </span>
                          </div>
                          <div className="truncate" style={{ fontSize: 13, color: "var(--text)" }}>
                            {finding.summary}
                          </div>
                          <div className="card__sub" style={{ marginTop: 4 }}>
                            {finding.project_name} · {finding.advisory_id}
                          </div>
                        </div>
                        <div className="mono" style={{ color: "var(--high)", whiteSpace: "nowrap" }}>
                          {finding.risk_score.toFixed(1)}
                        </div>
                      </div>
                    </Link>
                  ))
                )}

                <div className="source-banner mt-6">
                  <span className="chip chip--dot" style={{ color: "var(--teal)" }}>
                    {latest?.data_source ?? "osv"}
                  </span>
                  <span>Advisory data fetched {fullDate(latest?.created_at)}</span>
                  <span className="mono" style={{ marginLeft: "auto" }}>
                    <Sparkline values={overview.recent_scans.map((scan) => scan.risk_score).reverse()} />
                  </span>
                </div>
              </div>
            </div>
          </div>

          <div className="card mt-16">
            <div className="card__head">
              <div>
                <div className="card__title">Recent scans</div>
                <div className="card__sub">demo scans are shared · your scans are private to this session</div>
              </div>
              <Link to="/app/scans" className="btn btn--ghost btn--sm">
                View all
                <ArrowRight />
              </Link>
            </div>
            <ScanTable scans={overview.recent_scans} onDelete={onDelete} />
          </div>

          {overview.severity_counts.critical ? (
            <div className="mt-16">
              <Notice tone="danger">
                <b>{overview.severity_counts.critical} critical</b> finding(s) are open. Open a scan to see the advisory,
                the affected range and whether a fixed release exists.
              </Notice>
            </div>
          ) : null}
        </>
      )}
    </>
  );
}
