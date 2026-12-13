import { Link } from "react-router-dom";
import { AlertTriangle, BookOpen, Database, FileCode2, Lock, ScanLine, ShieldCheck, TestTube2 } from "lucide-react";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { bytes } from "../lib/format";
import { ErrorBox, Notice, SkeletonRows } from "../components/ui";
import { Tilt } from "../components/motion";

const FACTORS = [
  { name: "Advisory severity", points: "0 – 55", detail: "CVSS v3 base score × 5.5, computed locally from the vector." },
  { name: "Dependency role", points: "6 – 16", detail: "Direct dependencies weigh more than transitive or dev-only ones." },
  { name: "Blast radius", points: "0 – 14", detail: "How many packages depend on it, and whether a top-level path reaches it." },
  { name: "Fix availability", points: "0 – 9", detail: "No published fix increases priority; an available upgrade lowers it." },
  { name: "Evidence multiplier", points: "× 0.55 – 1.0", detail: "Exact lockfile version scores full; a declared range is discounted." },
];

const IMPLEMENTED = [
  "Lockfile + manifest parsing for npm and PyPI",
  "Whole-project .zip intake with bounded, in-memory parsing",
  "Per-finding remediation plan with exact commands",
  "Exact-version and range-based OSV correlation with caching",
  "Five-factor explainable risk score",
  "Dependency graph with depth, fan-in and path evidence",
  "CycloneDX 1.5 export with internal validation",
  "HTML and JSON reports with scope + limitations",
  "What-if upgrade simulation",
  "SELF-GUARD with real, dated checks",
  "62 backend tests + GitHub Actions pipeline",
];

const PLANNED = [
  "Accounts and shared team workspaces",
  "Scheduled re-scans with new-advisory diffs",
  "Repository-URL intake (needs worker isolation)",
  "Additional ecosystems (Maven, Go modules, Cargo)",
  "Licence and secret analysis inside scanned projects",
];

export function About() {
  const { data: meta, error, loading } = useAsync(() => api.meta(), "about-meta");

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">About &amp; limits</h1>
          <p className="page-sub">
            What CHAINTRACE does, what it deliberately does not claim, and the controls that protect the scanner itself.
          </p>
        </div>
        <div className="page-actions">
          <Link to="/app/scan" className="btn btn--primary">
            <ScanLine />
            New scan
          </Link>
        </div>
      </div>

      {loading && !meta ? (
        <div className="card card--pad">
          <SkeletonRows rows={5} />
        </div>
      ) : error ? (
        <ErrorBox>{error}</ErrorBox>
      ) : meta ? (
        <>
          <div className="grid grid--2" style={{ alignItems: "start" }}>
            <Tilt className="card card--pad">
              <div className="row gap-10" style={{ marginBottom: 12 }}>
                <ShieldCheck size={18} style={{ color: "var(--teal)" }} />
                <div className="card__title">The honest claim</div>
              </div>
              <p style={{ fontSize: 13.5, color: "var(--text-dim)" }}>
                A clean scan is evidence, not proof. CHAINTRACE reports what its supported parsers, the OSV dataset and its
                scoring rules detect at the recorded time. It never executes uploaded code, never installs packages and
                never invents an advisory.
              </p>
              <div className="divider" style={{ margin: "14px 0" }} />
              <dl className="kv">
                <div className="kv__row">
                  <dt>Version</dt>
                  <dd className="mono">
                    {meta.app} {meta.version}
                  </dd>
                </div>
                <div className="kv__row">
                  <dt>Advisory source</dt>
                  <dd>
                    {meta.data_source.name} · {meta.data_source.url}
                  </dd>
                </div>
                <div className="kv__row">
                  <dt>Cache window</dt>
                  <dd>{meta.data_source.cache_ttl_hours} hours</dd>
                </div>
                <div className="kv__row">
                  <dt>Offline snapshot</dt>
                  <dd>{meta.data_source.offline_snapshot ? "bundled and dated" : "not available"}</dd>
                </div>
              </dl>
            </Tilt>

            <Tilt className="card card--pad">
              <div className="row gap-10" style={{ marginBottom: 12 }}>
                <Database size={18} style={{ color: "var(--blue)" }} />
                <div className="card__title">Supported inputs</div>
              </div>
              <div className="kv">
                {meta.inputs.map((input) => (
                  <div className="kv__row" key={input.kind}>
                    <dt className="mono">{input.files.join(", ")}</dt>
                    <dd>
                      {input.note}
                      <div style={{ marginTop: 5 }}>
                        <span className="tag">{input.ecosystem}</span>
                      </div>
                    </dd>
                  </div>
                ))}
              </div>
              <div className="source-banner mt-16">
                <FileCode2 size={13} />
                <span>
                  Max upload {bytes(meta.limits.max_upload_bytes)} · {meta.limits.max_components} components ·{" "}
                  {meta.limits.scans_per_minute}/min, {meta.limits.scans_per_hour}/hour
                </span>
              </div>
            </Tilt>
          </div>

          <div className="card mt-16">
            <div className="card__head">
              <div>
                <div className="card__title">Risk model</div>
                <div className="card__sub">score = min(100, raw × confidence). Reproducible by hand.</div>
              </div>
              <span className="tag">documented arithmetic</span>
            </div>
            <div className="table-wrap">
              <table className="data">
                <thead>
                  <tr>
                    <th>Factor</th>
                    <th>Points</th>
                    <th>Why it matters</th>
                  </tr>
                </thead>
                <tbody>
                  {FACTORS.map((factor) => (
                    <tr key={factor.name}>
                      <td>
                        <strong>{factor.name}</strong>
                      </td>
                      <td className="mono">{factor.points}</td>
                      <td>{factor.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid grid--2 mt-16" style={{ alignItems: "start" }}>
            <div className="card card--pad">
              <div className="row gap-10" style={{ marginBottom: 12 }}>
                <TestTube2 size={17} style={{ color: "var(--teal)" }} />
                <div className="card__title">Implemented</div>
              </div>
              <ul className="stack gap-10" style={{ paddingLeft: 18, fontSize: 13, color: "var(--text-dim)" }}>
                {IMPLEMENTED.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
            <div className="card card--pad">
              <div className="row gap-10" style={{ marginBottom: 12 }}>
                <BookOpen size={17} style={{ color: "var(--medium)" }} />
                <div className="card__title">Planned, not built</div>
              </div>
              <ul className="stack gap-10" style={{ paddingLeft: 18, fontSize: 13, color: "var(--muted)" }}>
                {PLANNED.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              <div className="mt-16">
                <Notice>Labelled as planned so the roadmap never reads as a feature list.</Notice>
              </div>
            </div>
          </div>

          <div className="card card--pad mt-16">
            <div className="row gap-10" style={{ marginBottom: 12 }}>
              <Lock size={17} style={{ color: "var(--violet)" }} />
              <div className="card__title">How the scanner protects itself</div>
            </div>
            <div className="grid grid--3" style={{ gap: 12 }}>
              {[
                ["No execution", "Uploaded files are parsed, never imported, installed or evaluated."],
                ["Bounded parsing", "Size, component, line and advisory caps on every input path."],
                ["Rate limiting", `${meta.limits.scans_per_minute}/min and ${meta.limits.scans_per_hour}/hour per client, plus a concurrency gate.`],
                ["Strict headers", "CSP, nosniff, frame-deny, referrer and permissions policies on every response."],
                ["Session isolation", "Scans are scoped to a signed-in-browser session id; exports re-check ownership."],
                ["Continuous checks", "Tests, dependency audit, secret scan and build run in CI, mirrored by SELF-GUARD."],
              ].map(([title, text]) => (
                <div className="factor" key={title}>
                  <span className="factor__label">{title}</span>
                  <span className="factor__reason">{text}</span>
                </div>
              ))}
            </div>
            <div className="mt-16">
              <Notice tone="warn">
                <b>Data handling:</b> uploaded file contents are parsed in memory. Component names, versions and findings
                are stored so a report can be reproduced; the raw file is not kept.
              </Notice>
            </div>
          </div>

          <div className="mt-16">
            <div className="row gap-10 muted" style={{ fontSize: 12 }}>
              <AlertTriangle size={13} />
              <span>{meta.disclaimer}</span>
            </div>
          </div>

          <div className="mt-24">
            <div className="row gap-10" style={{ alignItems: "baseline", flexWrap: "wrap" }}>
              <span className="site-foot__label">Designed &amp; built by</span>
              <span className="owner-sign">RANA PRIKESHAT</span>
              <span className="muted" style={{ fontSize: 12 }}>
                · MIT licensed · {new Date().getFullYear()}
              </span>
            </div>
          </div>
        </>
      ) : null}
    </>
  );
}
