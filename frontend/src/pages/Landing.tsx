import { Link } from "react-router-dom";
import {
  ArrowRight,
  Boxes,
  Braces,
  FileJson,
  GitBranch,
  Layers,
  Lock,
  Package,
  ScanLine,
  ShieldCheck,
  Sparkles,
  Waypoints,
} from "lucide-react";
import { Reveal, Tilt } from "../components/motion";
import { SeverityChip } from "../components/ui";
import { RiskRing } from "../components/charts";

const FEATURES = [
  {
    icon: Braces,
    title: "Explainable risk, not a black box",
    text: "Every score is the sum of five named factors you can read: advisory severity, dependency role, blast radius, fix availability and evidence confidence.",
  },
  {
    icon: Waypoints,
    title: "Blast radius on the graph",
    text: "See which top-level packages inherit a transitive problem, with the exact path from your project to the vulnerable version.",
  },
  {
    icon: FileJson,
    title: "CycloneDX SBOM, validated",
    text: "Export a standard inventory of the components that produced the findings — and the exporter checks its own references before download.",
  },
  {
    icon: Package,
    title: "Fix plans you can paste",
    text: "Every finding ends with an ordered plan: exact upgrade command, the parent to bump when it is transitive, an override when it is not, or contain-and-watch when no patch exists.",
  },
  {
    icon: GitBranch,
    title: "What-if upgrades",
    text: "Compare a proposed version against current findings before touching your code. Labelled as an estimate, because pins elsewhere still matter.",
  },
  {
    icon: ShieldCheck,
    title: "SELF-GUARD",
    text: "The product audits its own dependencies, secrets, configuration, tests and CI pipeline, with timestamps and evidence shown.",
  },
  {
    icon: Lock,
    title: "Untrusted input, treated as data",
    text: "Nothing you upload is executed or installed. Parsing is bounded, sizes are capped and answers say where they came from.",
  },
];

const STEPS = [
  { title: "Drop a manifest or a .zip", text: "package-lock.json, package.json, requirements.txt — or a .zip of the whole repository, every manifest merged into one graph." },
  { title: "Parse dependencies", text: "Direct and transitive packages are extracted with their depth and declared range." },
  { title: "Correlate advisories", text: "Versions are matched against OSV; the scan records the source and the query time." },
  { title: "Score & explain", text: "Findings are ranked by evidence and blast radius, then exported as SBOM and report." },
];

export function LandingPage() {
  return (
    <div className="landing">
      <div className="bg-scene" aria-hidden="true">
        <div className="orb orb--teal" />
        <div className="orb orb--blue" />
        <div className="orb orb--violet" />
        <div className="grid-floor" />
        <div className="noise" />
      </div>

      <header className="nav">
        <div className="nav__inner">
          <Link to="/" className="brand">
            <span className="brand__mark" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round">
                <path d="M4 7h16M4 12h11M4 17h16" />
              </svg>
            </span>
            <span className="brand__text">
              <span className="brand__name">CHAINTRACE</span>
              <span className="brand__tag">supply-chain risk</span>
            </span>
          </Link>

          <nav className="nav__links" aria-label="Landing">
            <a href="#features">Capabilities</a>
            <a href="#how">How it works</a>
            <a href="#evidence">Evidence model</a>
          </nav>

          <div className="row gap-10">
            <Link to="/app" className="btn btn--ghost btn--sm">
              Open console
            </Link>
            <Link to="/app/scan" className="btn btn--primary btn--sm">
              <ScanLine />
              Scan a project
            </Link>
          </div>
        </div>
      </header>

      <section className="hero">
        <div>
          <span className="eyebrow">
            <span className="eyebrow__dot" aria-hidden="true" />
            Dependency risk intelligence
          </span>
          <h1 className="hero__title">
            Know <span className="grad-text">why</span> a dependency is risky,
            <br />
            not just that it is.
          </h1>
          <p className="hero__lead">
            CHAINTRACE reads your lockfile, correlates exact versions with OSV advisories, maps how far each problem
            travels through your dependency tree, and shows the evidence behind every score before it recommends a fix.
          </p>

          <div className="hero__actions">
            <Link to="/app/scan" className="btn btn--primary">
              <ScanLine />
              Scan a lockfile
            </Link>
            <Link to="/app" className="btn">
              Explore the demo console
              <ArrowRight />
            </Link>
          </div>

          <div className="hero__stats">
            <div>
              <b>2 ecosystems</b>
              <span>npm + PyPI</span>
            </div>
            <div>
              <b>5 factors</b>
              <span>per risk score</span>
            </div>
            <div>
              <b>0 fabricated rows</b>
              <span>every finding sourced</span>
            </div>
          </div>
        </div>

        <div className="hero__visual" aria-hidden="true">
          <div className="hero__orb" />
          <div className="hero__ring" />
          <div className="hero__ring hero__ring--inner" />

          <div className="chip-float chip-float--a">
            <span className="dot" />
            <strong>y18n</strong> 4.0.0
          </div>
          <div className="chip-float chip-float--b">
            <span className="dot" />
            <strong>ejs</strong> 3.1.6
          </div>
          <div className="chip-float chip-float--c">
            <span className="dot" />
            <strong>pyyaml</strong> 5.3.1
          </div>
          <div className="chip-float chip-float--d">
            <span className="dot" />
            <strong>axios</strong> 0.21.1
          </div>

          <div className="hero__panel">
            <div className="scanline" />
            <div className="panel-head">
              <span>example output</span>
              <span className="mono">risk 80.5</span>
            </div>
            <div className="panel-row">
              <span className="row gap-10">
                <SeverityChip severity="critical" />
                <span className="mono">ejs 3.1.6</span>
              </span>
              <span className="mono">fix 3.1.7</span>
            </div>
            <div className="panel-row">
              <span className="row gap-10">
                <SeverityChip severity="high" />
                <span className="mono">lodash 4.17.15</span>
              </span>
              <span className="mono">transitive</span>
            </div>
            <div className="panel-row">
              <span className="row gap-10">
                <SeverityChip severity="medium" />
                <span className="mono">qs 6.7.0</span>
              </span>
              <span className="mono">depth 3</span>
            </div>
            <div className="panel-row">
              <span className="muted" style={{ fontSize: 11.5 }}>
                evidence: lockfile · OSV · 4 dependents
              </span>
              <span className="tag">live</span>
            </div>
          </div>
        </div>
      </section>

      <section className="section" id="features">
        <Reveal>
          <div className="section__head">
            <span className="kicker">
              <Layers size={13} /> Capabilities
            </span>
            <h2 className="section__title">Built for the question developers actually ask</h2>
            <p className="section__lead">
              A list of CVEs is noise. CHAINTRACE is designed around four questions: is this really my version, how bad
              is it here, where does the risk travel, and what is the safe next step.
            </p>
          </div>
        </Reveal>

        <div className="feature-grid">
          {FEATURES.map((feature) => (
            <Reveal key={feature.title}>
              <Tilt className="feature">
                <div className="feature__icon">
                  <feature.icon size={19} aria-hidden="true" />
                </div>
                <h3>{feature.title}</h3>
                <p>{feature.text}</p>
              </Tilt>
            </Reveal>
          ))}
        </div>
      </section>

      <section className="section" id="how">
        <Reveal>
          <div className="section__head">
            <span className="kicker">
              <Boxes size={13} /> Pipeline
            </span>
            <h2 className="section__title">From lockfile to signed-off decision in four steps</h2>
          </div>
        </Reveal>
        <div className="steps">
          {STEPS.map((step, index) => (
            <Reveal key={step.title}>
              <div className="step">
                <span className="step__num">0{index + 1}</span>
                <h4>{step.title}</h4>
                <p>{step.text}</p>
              </div>
            </Reveal>
          ))}
        </div>
      </section>

      <section className="section" id="evidence">
        <div className="grid grid--2" style={{ alignItems: "stretch" }}>
          <Reveal>
            <div>
              <span className="kicker">
                <Sparkles size={13} /> Evidence model
              </span>
              <h2 className="section__title" style={{ marginTop: 12 }}>
                A score you can defend in a review
              </h2>
              <p className="section__lead">
                The priority score is arithmetic, not a model. Severity is computed from the advisory&apos;s CVSS v3
                vector locally, role and blast radius come from your own graph, and a confidence multiplier keeps
                range-based matches from outranking exact ones.
              </p>
              <ul className="stack gap-10" style={{ marginTop: 22, paddingLeft: 18, color: "var(--text-dim)", fontSize: 14 }}>
                <li>Direct dependencies outrank dev-only tooling.</li>
                <li>No published fix raises priority; an available fix lowers it.</li>
                <li>Uncertain matches are labelled, never presented as confirmed.</li>
                <li>Every export records the advisory source and the fetch timestamp.</li>
              </ul>
              <div className="row gap-10 mt-24">
                <Link to="/app/selfguard" className="btn">
                  <ShieldCheck />
                  See SELF-GUARD
                </Link>
                <Link to="/app/about" className="btn btn--ghost">
                  Read the limits
                </Link>
              </div>
            </div>
          </Reveal>

          <Reveal>
            <Tilt className="card card--pad">
              <div className="row row--between" style={{ marginBottom: 18 }}>
                <div>
                  <div className="card__title">ejs 3.1.6 · GHSA-phwq-j96m-2c2q</div>
                  <div className="card__sub">example evidence breakdown</div>
                </div>
                <RiskRing score={68.5} size={92} stroke={8} label="priority" />
              </div>
              <div className="factors">
                {[
                  { label: "Advisory severity", points: 53.9, reason: "CVSS 9.8 (critical) from vector CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
                  { label: "Dependency role", points: 16, reason: "Declared directly by this project: one import away from your code." },
                  { label: "Blast radius", points: 9.6, reason: "3 packages depend on it and it reaches a top-level dependency." },
                  { label: "Fix availability", points: 0, reason: "A fixed release exists (3.1.7), so an upgrade path is available." },
                  { label: "Evidence multiplier", points: 0.98, reason: "Evidence confidence 95%: exact installed version from a lockfile." },
                ].map((factor) => (
                  <div className="factor" key={factor.label}>
                    <span className="factor__label">{factor.label}</span>
                    <span className="factor__points">{factor.label === "Evidence multiplier" ? `×${factor.points}` : `+${factor.points}`}</span>
                    <span className="factor__reason">{factor.reason}</span>
                  </div>
                ))}
              </div>
            </Tilt>
          </Reveal>
        </div>
      </section>

      <section className="section">
        <Reveal>
          <div className="cta-panel">
            <div>
              <h2>Point it at your own project</h2>
              <p className="page-sub" style={{ marginTop: 8 }}>
                Paste a lockfile or drop the file. Nothing is installed or executed, and the result keeps its evidence.
              </p>
            </div>
            <div className="row gap-10">
              <Link to="/app/scan" className="btn btn--primary">
                <ScanLine />
                Start a scan
              </Link>
              <Link to="/app" className="btn btn--ghost">
                Browse demo scans
              </Link>
            </div>
          </div>
        </Reveal>
      </section>

      <footer className="landing-foot">
        <div className="landing-foot__brand">
          <strong>CHAINTRACE</strong>
          <span>Defensive supply-chain risk intelligence.</span>
          <span className="landing-foot__note">A clean scan is evidence, not proof of safety.</span>
        </div>

        <nav className="landing-foot__links" aria-label="Footer">
          <Link to="/app">Workspace</Link>
          <Link to="/app/scan">New scan</Link>
          <Link to="/app/selfguard">SELF-GUARD</Link>
          <Link to="/app/about">About &amp; limits</Link>
          <a href="/api/docs" target="_blank" rel="noreferrer">API docs</a>
        </nav>

        <div className="landing-foot__owner">
          <span className="site-foot__label">Designed &amp; built by</span>
          <span className="owner-sign">RANA PRIKESHAT</span>
          <span className="landing-foot__year">
            MIT licensed · {new Date().getFullYear()}
          </span>
        </div>
      </footer>
    </div>
  );
}
