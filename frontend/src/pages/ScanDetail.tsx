import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import {
  ArrowLeft,
  ClipboardCheck,
  Copy,
  Download,
  ExternalLink,
  FileJson,
  FileText,
  Filter,
  GitBranch,
  Info,
  Layers,
  Loader2,
  Package,
  ScanLine,
  ShieldCheck,
  Trash2,
  TrendingDown,
  TriangleAlert,
} from "lucide-react";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { fullDate, relativeTime } from "../lib/format";
import type { Finding, Scan, ScanComponent } from "../lib/types";
import { RiskRing, SeverityBars, SeverityDonut } from "../components/charts";
import { Confidence, Drawer, ErrorBox, Notice, SeverityChip, SeverityStrip, Stat } from "../components/ui";
import { GraphView } from "../components/Graph";
import { Tilt } from "../components/motion";

type Tab = "findings" | "graph" | "sbom" | "whatif" | "report";

const TABS: { id: Tab; label: string; icon: typeof Filter }[] = [
  { id: "findings", label: "Findings", icon: Filter },
  { id: "graph", label: "Dependency graph", icon: GitBranch },
  { id: "sbom", label: "SBOM", icon: Layers },
  { id: "whatif", label: "What-if", icon: TrendingDown },
  { id: "report", label: "Report", icon: FileText },
];

export function ScanDetail() {
  const { id = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const { data: scan, error, loading } = useAsync(() => api.scan(id), `scan:${id}`);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [graphNode, setGraphNode] = useState<ScanComponent | null>(null);
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("all");
  const [scope, setScope] = useState("all");

  const tab = (params.get("tab") as Tab) ?? "findings";
  const setTab = (next: Tab) => {
    const updated = new URLSearchParams(params);
    updated.set("tab", next);
    setParams(updated, { replace: true });
  };

  useEffect(() => {
    if (!scan) return;
    const findingId = params.get("finding");
    if (findingId) {
      const match = scan.findings.find((item) => String(item.id) === findingId);
      if (match) setSelected(match);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scan]);

  const filtered = useMemo(() => {
    if (!scan) return [];
    const needle = query.trim().toLowerCase();
    return scan.findings.filter((finding) => {
      if (severity !== "all" && finding.severity_label !== severity) return false;
      if (scope === "direct" && !finding.is_direct) return false;
      if (scope === "transitive" && finding.is_direct) return false;
      if (!needle) return true;
      return (
        finding.component_name.toLowerCase().includes(needle) ||
        finding.advisory_id.toLowerCase().includes(needle) ||
        finding.summary.toLowerCase().includes(needle) ||
        (finding.component_version ?? "").includes(needle)
      );
    });
  }, [scan, query, severity, scope]);

  const onDelete = async () => {
    if (!scan || scan.is_demo) return;
    await api.deleteScan(scan.id);
    navigate("/app/scans");
  };

  if (loading && !scan) {
    return (
      <div className="stack gap-16">
        <div className="skeleton" style={{ height: 34, width: 280 }} />
        <div className="grid grid--4">
          {[0, 1, 2, 3].map((index) => (
            <div className="card card--pad" key={index}>
              <div className="skeleton" style={{ height: 64 }} />
            </div>
          ))}
        </div>
      </div>
    );
  }

  if (error || !scan) {
    return (
      <>
        <ErrorBox>{error ?? "Scan not found."}</ErrorBox>
        <Link to="/app/scans" className="btn mt-16">
          <ArrowLeft />
          Back to scans
        </Link>
      </>
    );
  }

  return (
    <>
      <Link to="/app/scans" className="row gap-6 muted" style={{ fontSize: 12.5, marginBottom: 10 }}>
        <ArrowLeft size={13} /> All scans
      </Link>

      <div className="page-head" style={{ marginBottom: 18 }}>
        <div>
          <div className="row gap-10" style={{ marginBottom: 8 }}>
            <span className="tag mono">{scan.ecosystem}</span>
            <span className="tag mono">{scan.filename}</span>
            <span className="tag mono">{scan.id.slice(0, 8)}</span>
            {scan.is_demo ? <span className="chip chip--teal">demo scan</span> : null}
            {scan.data_source === "snapshot" ? (
              <span className="chip" style={{ color: "var(--medium)" }}>
                offline snapshot
              </span>
            ) : (
              <span className="chip chip--teal">OSV {scan.data_source}</span>
            )}
          </div>
          <h1 className="page-title">{scan.project_name}</h1>
          <p className="page-sub">
            Scanned {relativeTime(scan.created_at)} · {scan.duration_ms ?? 0} ms · advisory data fetched{" "}
            {fullDate(scan.source_fetched_at ?? scan.created_at)}
          </p>
        </div>
        <div className="page-actions">
          <a className="btn" href={api.exportUrl(scan.id, "report.html")} target="_blank" rel="noreferrer">
            <FileText />
            HTML report
          </a>
          <Link className="btn btn--primary" to="/app/scan">
            <ScanLine />
            New scan
          </Link>
          {!scan.is_demo ? (
            <button className="btn btn--danger" onClick={onDelete} aria-label="Delete scan">
              <Trash2 />
            </button>
          ) : null}
        </div>
      </div>

      <div className="grid grid--4" style={{ marginBottom: 16 }}>
        <Tilt className="card">
          <Stat
            label="Dependencies"
            value={scan.summary.component_count}
            hint={`${scan.components.filter((component) => component.scope === "direct").length} direct`}
            icon={<Package size={16} />}
          />
        </Tilt>
        <Tilt className="card">
          <Stat
            label="Findings"
            value={scan.summary.finding_count}
            hint={<SeverityStrip counts={scan.summary.severity_counts} />}
            icon={<TriangleAlert size={16} />}
            tone="danger"
          />
        </Tilt>
        <Tilt className="card">
          <Stat
            label="Worst severity"
            value={<span style={{ fontSize: 24, textTransform: "capitalize" }}>{scan.summary.worst_severity}</span>}
            hint={`${scan.summary.severity_counts.critical ?? 0} critical · ${scan.summary.severity_counts.high ?? 0} high`}
            icon={<ShieldCheck size={16} />}
            tone="violet"
          />
        </Tilt>
        <div className="card card--pad row" style={{ justifyContent: "space-between" }}>
          <RiskRing score={scan.summary.risk_score} size={92} stroke={8} label="risk" />
          <div className="stack gap-6" style={{ fontSize: 12, color: "var(--muted)" }}>
            <span>Project exposure</span>
            <span className="mono" style={{ color: "var(--text)" }}>
              {scan.summary.risk_score.toFixed(1)} / 100
            </span>
            <span>worst finding + compounding</span>
          </div>
        </div>
      </div>

      {scan.summary.warnings.length ? (
        <div className="stack gap-10" style={{ marginBottom: 16 }}>
          {scan.summary.warnings.map((warning) => (
            <Notice key={warning} tone={warning.includes("unreachable") || warning.includes("snapshot") ? "warn" : "info"}>
              {warning}
            </Notice>
          ))}
        </div>
      ) : null}

      <div className="row row--between" style={{ marginBottom: 14 }}>
        <div className="tabs" role="tablist" aria-label="Scan sections">
          {TABS.map((item) => (
            <button
              key={item.id}
              className={`tab ${tab === item.id ? "is-active" : ""}`}
              onClick={() => setTab(item.id)}
              role="tab"
              aria-selected={tab === item.id}
            >
              <item.icon size={13} style={{ marginRight: 6, verticalAlign: -2 }} />
              {item.label}
            </button>
          ))}
        </div>
        <span className="muted" style={{ fontSize: 12 }}>
          {filtered.length} of {scan.findings.length} findings shown
        </span>
      </div>

      {tab === "findings" ? (
        <>
          <div className="filters" style={{ marginBottom: 12 }}>
            <input
              className="input"
              placeholder="Search package, advisory or summary"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              aria-label="Search findings"
            />
            <select className="select" value={severity} onChange={(event) => setSeverity(event.target.value)} aria-label="Severity filter">
              <option value="all">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select className="select" value={scope} onChange={(event) => setScope(event.target.value)} aria-label="Dependency scope filter">
              <option value="all">Direct + transitive</option>
              <option value="direct">Direct only</option>
              <option value="transitive">Transitive only</option>
            </select>
          </div>

          <div className="card">
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th>Package</th>
                    <th>Severity</th>
                    <th>Advisory</th>
                    <th>Risk</th>
                    <th>Confidence</th>
                    <th>Role</th>
                    <th>Fix</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((finding) => (
                    <tr key={finding.id} className="is-clickable" onClick={() => setSelected(finding)}>
                      <td>
                        <div className="cell-stack">
                          <strong className="mono">{finding.component_name}</strong>
                          <small className="mono">{finding.component_version ?? "range only"}</small>
                        </div>
                      </td>
                      <td>
                        <SeverityChip severity={finding.severity_label} />
                      </td>
                      <td style={{ maxWidth: 380 }}>
                        <div className="cell-stack">
                          <span className="truncate" style={{ color: "var(--text-dim)" }}>
                            {finding.summary}
                          </span>
                          <small className="mono">
                            {finding.advisory_id}
                            {finding.malicious ? <em className="tag" style={{ color: "var(--critical)", fontStyle: "normal", marginLeft: 6 }}>malicious</em> : null}
                          </small>
                        </div>
                      </td>
                      <td className="mono">{finding.risk_score.toFixed(1)}</td>
                      <td>
                        <Confidence value={finding.confidence} />
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {finding.is_direct ? "direct" : "transitive"}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {finding.fixed_version ?? "—"}
                      </td>
                    </tr>
                  ))}
                  {filtered.length === 0 ? (
                    <tr>
                      <td colSpan={7}>
                        <div className="empty" style={{ padding: 28 }}>
                          <h3>No findings match these filters</h3>
                          <p>Clear the search or widen the severity filter.</p>
                        </div>
                      </td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </div>
          </div>
        </>
      ) : null}

      {tab === "graph" ? (
        <div className="stack gap-16">
          <GraphView scan={scan} onSelect={setGraphNode} />
          <div className="grid grid--2" style={{ alignItems: "start" }}>
            <div className="card">
              <div className="card__head">
                <div className="card__title">{graphNode ? graphNode.name : "Select a node"}</div>
                <span className="card__sub">{graphNode ? `depth ${graphNode.depth}` : "click the graph"}</span>
              </div>
              <div className="card__body stack gap-10">
                {graphNode ? (
                  <>
                    <div className="row gap-10">
                      <span className="tag mono">{graphNode.ecosystem}</span>
                      <span className="tag mono">{graphNode.version ?? "range"}</span>
                      <span className="tag mono">{graphNode.scope}</span>
                    </div>
                    <div className="row row--between">
                      <span className="muted" style={{ fontSize: 12.5 }}>
                        Component risk
                      </span>
                      <span className="mono">{graphNode.risk_score.toFixed(1)}</span>
                    </div>
                    {scan.findings
                      .filter((finding) => finding.component_key === graphNode.key)
                      .map((finding) => (
                        <button
                          key={finding.id}
                          className="card card--link"
                          style={{ padding: "10px 12px", background: "rgba(150,180,235,.04)", textAlign: "left" }}
                          onClick={() => setSelected(finding)}
                        >
                          <div className="row gap-10" style={{ marginBottom: 4 }}>
                            <SeverityChip severity={finding.severity_label} />
                            <span className="mono" style={{ fontSize: 11 }}>
                              {finding.advisory_id}
                            </span>
                          </div>
                          <div style={{ fontSize: 12.5 }}>{finding.summary}</div>
                        </button>
                      ))}
                    {scan.findings.some((finding) => finding.component_key === graphNode.key) ? null : (
                      <span className="muted" style={{ fontSize: 12.5 }}>
                        No advisories matched this component.
                      </span>
                    )}
                  </>
                ) : (
                  <p className="muted" style={{ fontSize: 13 }}>
                    The graph is laid out by dependency depth. Click any node to inspect its risk and advisories, or use the
                    table toggle for a text alternative.
                  </p>
                )}
              </div>
            </div>
            <div className="card">
              <div className="card__head">
                <div className="card__title">Severity spread</div>
                <span className="card__sub">{scan.summary.finding_count} findings</span>
              </div>
              <div className="card__body">
                <SeverityBars counts={scan.summary.severity_counts} />
                <div className="divider" style={{ margin: "16px 0" }} />
                <SeverityDonut counts={scan.summary.severity_counts} size={112} thickness={11} />
              </div>
            </div>
          </div>
        </div>
      ) : null}

      {tab === "sbom" ? <SbomTab scan={scan} /> : null}
      {tab === "whatif" ? <WhatIfTab scan={scan} /> : null}
      {tab === "report" ? <ReportTab scan={scan} /> : null}

      {selected ? (
        <FindingDrawer
          finding={selected}
          onClose={() => setSelected(null)}
          onSimulate={(version) => {
            setSelected(null);
            const updated = new URLSearchParams(params);
            updated.set("tab", "whatif");
            updated.set("pkg", selected.component_key);
            updated.set("target", version);
            setParams(updated, { replace: true });
          }}
        />
      ) : null}
    </>
  );
}

function FindingDrawer({
  finding,
  onClose,
  onSimulate,
}: {
  finding: Finding;
  onClose: () => void;
  onSimulate: (version: string) => void;
}) {
  const [copiedCmd, setCopiedCmd] = useState<number | null>(null);

  return (
    <Drawer
      title={finding.summary}
      subtitle={
        <span className="row gap-10">
          <SeverityChip severity={finding.severity_label} />
          <span className="mono">
            {finding.component_name} {finding.component_version ?? "(range)"}
          </span>
          <span className="mono">{finding.advisory_id}</span>
        </span>
      }
      onClose={onClose}
      footer={
        <>
          {finding.fixed_version ? (
            <button className="btn btn--primary btn--sm" onClick={() => onSimulate(finding.fixed_version!)}>
              <TrendingDown />
              Simulate {finding.fixed_version}
            </button>
          ) : null}
          {finding.url ? (
            <a className="btn btn--sm" href={finding.url} target="_blank" rel="noreferrer">
              <ExternalLink />
              Open advisory
            </a>
          ) : null}
        </>
      }
    >
      <div className="drawer-section">
        {finding.malicious ? (
          <Notice tone="warn">
            This release is registered as a <strong>malicious package</strong> (OSV record {finding.advisory_id}).
            No CVSS score is published for these records, so it is scored as critical: remove or replace the
            package rather than waiting for a patch.
          </Notice>
        ) : null}
        <h4>Evidence</h4>
        <dl className="kv">
          <div className="kv__row">
            <dt>Affected range</dt>
            <dd className="mono">{finding.affected_range ?? "see advisory"}</dd>
          </div>
          <div className="kv__row">
            <dt>Installed version</dt>
            <dd className="mono">{finding.component_version ?? "not resolved (range only)"}</dd>
          </div>
          <div className="kv__row">
            <dt>Fixed version</dt>
            <dd className="mono">{finding.fixed_version ?? "no published fix"}</dd>
          </div>
          <div className="kv__row">
            <dt>CVSS</dt>
            <dd className="mono">
              {finding.cvss_score ?? "—"} {finding.cvss_vector ? <span className="muted">· {finding.cvss_vector}</span> : null}
            </dd>
          </div>
          <div className="kv__row">
            <dt>Confidence</dt>
            <dd>
              <Confidence value={finding.confidence} />
            </dd>
          </div>
          <div className="kv__row">
            <dt>Aliases</dt>
            <dd className="mono">{finding.aliases.length ? finding.aliases.join(", ") : "—"}</dd>
          </div>
          <div className="kv__row">
            <dt>Published</dt>
            <dd>{finding.published ?? "—"}</dd>
          </div>
          <div className="kv__row">
            <dt>Last modified</dt>
            <dd>{finding.modified ?? "—"}</dd>
          </div>
          <div className="kv__row">
            <dt>Dependents</dt>
            <dd>{finding.dependents}</dd>
          </div>
        </dl>
      </div>

      <div className="drawer-section">
        <div className="row row--between" style={{ marginBottom: 10 }}>
          <h4 style={{ margin: 0 }}>How to fix it</h4>
          <span
            className={`tag tag--${finding.remediation.effort === "low" ? "pass" : finding.remediation.effort === "high" ? "fail" : "warn"}`}
          >
            {finding.remediation.effort} effort
          </span>
        </div>
        <p className="muted" style={{ fontSize: 12.5, marginTop: 0 }}>
          {finding.remediation.summary}
        </p>
        <ol className="fix-steps">
          {finding.remediation.steps.map((step, index) => (
            <li key={`${step.title}-${index}`} className="fix-step">
              <span className="fix-step__index">{index + 1}</span>
              <div className="fix-step__body">
                <b>{step.title}</b>
                <p>{step.detail}</p>
                {step.command ? (
                  <div className="fix-step__cmd">
                    <code>{step.command}</code>
                    <button
                      type="button"
                      className="icon-btn icon-btn--sm"
                      aria-label={`Copy command: ${step.title}`}
                      onClick={() => {
                        void navigator.clipboard?.writeText(step.command ?? "");
                        setCopiedCmd(index);
                        window.setTimeout(() => setCopiedCmd(null), 1600);
                      }}
                    >
                      {copiedCmd === index ? <ClipboardCheck size={13} /> : <Copy size={13} />}
                    </button>
                  </div>
                ) : null}
              </div>
            </li>
          ))}
        </ol>
        {finding.remediation.caveat ? (
          <p className="fix-caveat">
            <Info size={12} /> {finding.remediation.caveat}
          </p>
        ) : null}
      </div>

      <div className="drawer-section">
        <h4>Dependency path</h4>
        <div className="path">
          {finding.dependency_path.map((node, index) => (
            <span key={`${node}-${index}`} className="row gap-6">
              {index > 0 ? <span className="path__arrow">→</span> : null}
              <span className="path__node">{node}</span>
            </span>
          ))}
        </div>
      </div>

      <div className="drawer-section">
        <h4>Why this score</h4>
        <div className="row row--between" style={{ marginBottom: 10 }}>
          <span className="muted" style={{ fontSize: 12.5 }}>
            Priority score
          </span>
          <span className="mono" style={{ fontSize: 18 }}>
            {finding.risk_score.toFixed(1)} <span className="muted">/ 100</span>
          </span>
        </div>
        <div className="factors">
          {finding.risk_factors.map((factor) => (
            <div className="factor" key={factor.key}>
              <span className="factor__label">{factor.label}</span>
              <span className="factor__points">
                {factor.key === "confidence" ? `×${factor.points}` : `+${factor.points}`}
              </span>
              <span className="factor__reason">{factor.reason}</span>
            </div>
          ))}
        </div>
      </div>

      {finding.detail_snippet ? (
        <div className="drawer-section">
          <h4>Advisory excerpt</h4>
          <p className="muted" style={{ fontSize: 13 }}>
            {finding.detail_snippet}
          </p>
        </div>
      ) : null}

      <Notice>
        Matching is deterministic: package identity plus version range. A fixed version exists only if the advisory
        publishes one; upgrade still needs human review.
      </Notice>
    </Drawer>
  );
}

function SbomTab({ scan }: { scan: Scan }) {
  const [copied, setCopied] = useState(false);
  const direct = scan.components.filter((component) => component.scope === "direct").length;

  return (
    <div className="grid grid--3" style={{ alignItems: "start" }}>
      <div className="span-2 card">
        <div className="card__head">
          <div>
            <div className="card__title">Component inventory</div>
            <div className="card__sub">{scan.components.length} components · {direct} direct</div>
          </div>
          <a className="btn btn--sm" href={api.exportUrl(scan.id, "sbom")} target="_blank" rel="noreferrer">
            <Download />
            CycloneDX JSON
          </a>
        </div>
        <div className="table-wrap" style={{ maxHeight: 520, overflowY: "auto" }}>
          <table className="data">
            <thead>
              <tr>
                <th>Package</th>
                <th>Version</th>
                <th>Ecosystem</th>
                <th>Scope</th>
                <th>Depth</th>
                <th>Risk</th>
              </tr>
            </thead>
            <tbody>
              {scan.components.map((component) => (
                <tr key={component.key}>
                  <td>
                    <strong className="mono">{component.name}</strong>
                  </td>
                  <td className="mono">{component.version ?? "—"}</td>
                  <td>{component.ecosystem}</td>
                  <td>{component.scope}</td>
                  <td>{component.depth}</td>
                  <td className="mono">{component.risk_score ? component.risk_score.toFixed(1) : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="stack gap-16">
        <div className="card card--pad">
          <div className="card__title" style={{ marginBottom: 10 }}>
            Export format
          </div>
          <dl className="kv">
            <div className="kv__row">
              <dt>Standard</dt>
              <dd>CycloneDX 1.5</dd>
            </div>
            <div className="kv__row">
              <dt>Components</dt>
              <dd className="mono">{scan.components.length}</dd>
            </div>
            <div className="kv__row">
              <dt>Vulnerabilities</dt>
              <dd className="mono">{scan.findings.length}</dd>
            </div>
            <div className="kv__row">
              <dt>Validation</dt>
              <dd className="row gap-6">
                <ClipboardCheck size={14} style={{ color: "var(--teal)" }} />
                checked on export
              </dd>
            </div>
          </dl>
          <p className="card__sub mt-10">
            The exporter validates its own bom-ref values and dependency targets before the file is served.
          </p>
        </div>

        <div className="card card--pad">
          <div className="card__title" style={{ marginBottom: 8 }}>
            JSON report
          </div>
          <p className="card__sub" style={{ marginBottom: 12 }}>
            The same evidence, machine readable, including risk factors and dependency paths.
          </p>
          <a className="btn full" href={api.exportUrl(scan.id, "report.json")} target="_blank" rel="noreferrer">
            <FileJson />
            Download report.json
          </a>
          <button
            className="btn btn--ghost full mt-10"
            onClick={async () => {
              await navigator.clipboard.writeText(api.exportUrl(scan.id, "sbom"));
              setCopied(true);
              window.setTimeout(() => setCopied(false), 1800);
            }}
          >
            {copied ? "Copied URL" : "Copy SBOM URL"}
          </button>
        </div>
      </div>
    </div>
  );
}

function WhatIfTab({ scan }: { scan: Scan }) {
  const [params] = useSearchParams();
  const [target, setTarget] = useState<Record<string, string>>({});
  const [result, setResult] = useState<Record<string, Awaited<ReturnType<typeof api.whatIf>>>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const vulnerable = useMemo(() => {
    const map = new Map<string, { component: ScanComponent; finding: Finding }>();
    for (const finding of scan.findings) {
      if (!map.has(finding.component_key)) {
        const component = scan.components.find((item) => item.key === finding.component_key);
        if (component) map.set(finding.component_key, { component, finding });
      }
    }
    return [...map.values()].sort((a, b) => b.finding.risk_score - a.finding.risk_score);
  }, [scan]);

  const prefilledKey = params.get("pkg");
  const prefilledVersion = params.get("target");

  const simulate = async (key: string, version: string) => {
    if (!version.trim()) {
      setError("Enter a version to simulate.");
      return;
    }
    setBusy(key);
    setError(null);
    try {
      const outcome = await api.whatIf(scan.id, key, version.trim());
      setResult((current) => ({ ...current, [key]: outcome }));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Simulation failed.");
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="stack gap-16">
      <Notice>
        Simulations assume no other package pins a different version, so they are estimates. CHAINTRACE never edits your
        files — a human approves the upgrade.
      </Notice>

      {error ? <ErrorBox>{error}</ErrorBox> : null}

      <div className="grid grid--2" style={{ alignItems: "start" }}>
        {vulnerable.slice(0, 8).map(({ component, finding }) => {
          const outcome = result[component.key];
          const defaultVersion = target[component.key] ?? (component.key === prefilledKey ? prefilledVersion ?? "" : finding.fixed_version ?? "");
          return (
            <div className="card" key={component.key}>
              <div className="card__head">
                <div>
                  <div className="card__title mono">{component.name}</div>
                  <div className="card__sub">
                    {component.version ?? "range"} · {component.scope} · {finding.risk_score.toFixed(1)} risk
                  </div>
                </div>
                <SeverityChip severity={finding.severity_label} />
              </div>
              <div className="card__body stack gap-10">
                <div className="row gap-10">
                  <input
                    className="input"
                    style={{ flex: 1 }}
                    placeholder="target version, e.g. 4.17.21"
                    value={defaultVersion}
                    onChange={(event) => setTarget((current) => ({ ...current, [component.key]: event.target.value }))}
                    aria-label={`Target version for ${component.name}`}
                  />
                  <button
                    className="btn btn--primary btn--sm"
                    onClick={() => simulate(component.key, defaultVersion)}
                    disabled={busy === component.key}
                  >
                    {busy === component.key ? <Loader2 size={14} className="spin" /> : <TrendingDown size={14} />}
                    Simulate
                  </button>
                </div>

                {outcome ? (
                  <div className="stack gap-10">
                    <div className="row row--between">
                      <span className="muted" style={{ fontSize: 12 }}>
                        {outcome.from_version ?? "range"} → {outcome.to_version}
                      </span>
                      <span className="tag">{outcome.data_source}</span>
                    </div>
                    <div className="grid grid--2" style={{ gap: 10 }}>
                      <div className="factor">
                        <span className="factor__label">Before</span>
                        <span className="factor__points">{outcome.before.max_risk.toFixed(1)}</span>
                        <span className="factor__reason">
                          {outcome.before.count} advisory(ies) · worst {outcome.before.worst_severity}
                        </span>
                      </div>
                      <div className="factor">
                        <span className="factor__label">After</span>
                        <span className="factor__points" style={{ color: outcome.after.count < outcome.before.count ? "var(--teal)" : "var(--high)" }}>
                          {outcome.after.max_risk.toFixed(1)}
                        </span>
                        <span className="factor__reason">
                          {outcome.after.count} advisory(ies) · worst {outcome.after.worst_severity}
                        </span>
                      </div>
                    </div>
                    {outcome.resolved.length ? (
                      <span className="muted" style={{ fontSize: 12 }}>
                        Resolved: {outcome.resolved.join(", ")}
                      </span>
                    ) : null}
                    {outcome.remaining.length ? (
                      <span className="muted" style={{ fontSize: 12 }}>
                        Still applies: {outcome.remaining.join(", ")}
                      </span>
                    ) : null}
                    {outcome.introduced.length ? (
                      <span style={{ fontSize: 12, color: "var(--medium)" }}>
                        New advisories introduced: {outcome.introduced.join(", ")}
                      </span>
                    ) : null}
                    <span className="card__sub">{outcome.confidence_note}</span>
                  </div>
                ) : null}
              </div>
            </div>
          );
        })}
      </div>

      {vulnerable.length === 0 ? (
        <div className="card">
          <div className="empty">
            <h3>Nothing to simulate</h3>
            <p>No advisories matched, so there is no upgrade to compare.</p>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function ReportTab({ scan }: { scan: Scan }) {
  return (
    <div className="grid grid--2" style={{ alignItems: "start" }}>
      <div className="card card--pad">
        <div className="card__title" style={{ marginBottom: 12 }}>
          Exports
        </div>
        <div className="stack gap-10">
          <a className="btn full" href={api.exportUrl(scan.id, "report.html")} target="_blank" rel="noreferrer">
            <FileText />
            Executive + technical report (HTML)
          </a>
          <a className="btn full" href={api.exportUrl(scan.id, "report.json")} target="_blank" rel="noreferrer">
            <FileJson />
            Machine-readable report (JSON)
          </a>
          <a className="btn full" href={api.exportUrl(scan.id, "sbom")} target="_blank" rel="noreferrer">
            <Layers />
            CycloneDX SBOM (JSON)
          </a>
        </div>
        <div className="divider" style={{ margin: "16px 0" }} />
        <div className="card__sub">
          Every export records the scan id, input filename, scanner version, advisory source and fetch timestamp.
        </div>
      </div>

      <div className="stack gap-16">
        <div className="card card--pad">
          <div className="card__title" style={{ marginBottom: 10 }}>
            Scope and limitations
          </div>
          <ul className="stack gap-10" style={{ paddingLeft: 18, color: "var(--muted)", fontSize: 13 }}>
            <li>Only the components listed in the uploaded file are analysed.</li>
            <li>requirements.txt is a flat list: transitive Python packages are not visible.</li>
            <li>Range-only matches are estimates and carry lower confidence.</li>
            <li>Absence of findings is not proof of absence of vulnerabilities.</li>
            <li>Severity is derived from the advisory&apos;s CVSS v3 vector; missing vectors fall back to the source label.</li>
          </ul>
        </div>
        <div className="card card--pad">
          <div className="card__title" style={{ marginBottom: 10 }}>
            Data source
          </div>
          <dl className="kv">
            <div className="kv__row">
              <dt>Provider</dt>
              <dd>OSV (https://osv.dev)</dd>
            </div>
            <div className="kv__row">
              <dt>Mode</dt>
              <dd className="mono">{scan.data_source}</dd>
            </div>
            <div className="kv__row">
              <dt>Fetched</dt>
              <dd>{fullDate(scan.source_fetched_at)}</dd>
            </div>
            <div className="kv__row">
              <dt>Components</dt>
              <dd className="mono">{scan.components.length}</dd>
            </div>
          </dl>
          <div className="row gap-6 mt-10 muted" style={{ fontSize: 11.5 }}>
            <Info size={13} /> A clean result means “nothing detected by these sources at this time”.
          </div>
        </div>
      </div>
    </div>
  );
}
