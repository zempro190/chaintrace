"""Human-readable HTML report.

Self-contained, print friendly (A4) and deliberately boring: the report is the
artifact someone forwards to a lead, so it carries scope, data source, timestamps
and limitations alongside the findings.
"""

from __future__ import annotations

from html import escape

from .config import settings

_CSS = """
:root{--ink:#0f172a;--muted:#5b6b82;--line:#e2e8f0;--bg:#ffffff;--soft:#f6f8fb;
--crit:#b42318;--high:#c2410c;--med:#a16207;--low:#1d4ed8;--info:#475569}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif}
.wrap{max-width:940px;margin:0 auto;padding:40px 28px 80px}
header{display:flex;justify-content:space-between;gap:24px;border-bottom:1px solid var(--line);padding-bottom:18px}
.brand{font:700 20px/1 ui-monospace,SFMono-Regular,Menlo,monospace;letter-spacing:.14em}
.brand small{display:block;margin-top:8px;font:400 11px/1.4 -apple-system,Segoe UI,sans-serif;color:var(--muted);letter-spacing:.02em}
h1{font-size:22px;margin:26px 0 4px}
h2{font-size:15px;margin:34px 0 10px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.sub{color:var(--muted);margin:0 0 8px}
.meta{font:12px/1.5 ui-monospace,Menlo,monospace;color:var(--muted);text-align:right}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:22px 0 6px}
.card{border:1px solid var(--line);border-radius:12px;padding:14px;background:var(--soft)}
.card span{display:block;font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.card b{display:block;font-size:26px;margin-top:6px;letter-spacing:-.02em}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:11px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);background:var(--soft)}
code{font:12px ui-monospace,Menlo,monospace;background:var(--soft);padding:1px 5px;border-radius:4px;border:1px solid var(--line)}
.sev{display:inline-block;font:700 10px/1 ui-monospace,Menlo,monospace;letter-spacing:.08em;padding:4px 7px;border-radius:5px;border:1px solid currentColor}
.sev-critical{color:var(--crit)}.sev-high{color:var(--high)}.sev-medium{color:var(--med)}
.sev-low{color:var(--low)}.sev-info,.sev-unknown{color:var(--info)}
.finding{border:1px solid var(--line);border-radius:12px;padding:16px;margin:12px 0;break-inside:avoid}
.finding h3{margin:0 0 6px;font-size:14.5px}
.finding .row{display:flex;flex-wrap:wrap;gap:14px;font-size:12px;color:var(--muted);margin-top:6px}
.finding p{margin:8px 0 0;font-size:13px}
ul.factors{margin:10px 0 0;padding-left:18px;font-size:12.5px;color:var(--muted)}
.note{border-left:3px solid #94a3b8;background:var(--soft);padding:12px 14px;border-radius:0 8px 8px 0;font-size:12.5px;color:var(--muted)}
.empty{color:var(--muted);font-size:13px;padding:18px 0}
footer{margin-top:44px;border-top:1px solid var(--line);padding-top:14px;font-size:11px;color:var(--muted)}
.owner{display:inline-block;margin-top:8px;font-size:11px;letter-spacing:.16em;text-transform:uppercase;color:var(--ink);font-weight:600}
@media print{body{font-size:11.5px}.wrap{max-width:none;padding:0}h2{break-after:avoid}.cards{grid-template-columns:repeat(4,1fr)}}
@media (max-width:640px){.cards{grid-template-columns:repeat(2,1fr)}.wrap{padding:24px 16px}header{flex-direction:column}.meta{text-align:left}}
"""


def _sev_class(label: str) -> str:
    return f"sev sev-{escape(label if label in {'critical', 'high', 'medium', 'low', 'info'} else 'unknown')}"


def _factor_list(factors: list[dict]) -> str:
    items = []
    for factor in factors:
        points = factor.get("points")
        suffix = f" ×{points}" if factor.get("key") == "confidence" else f" +{points}"
        items.append(f"<li><strong>{escape(str(factor.get('label')))}</strong>{escape(suffix)} — {escape(str(factor.get('reason')))}</li>")
    return "<ul class='factors'>" + "".join(items) + "</ul>" if items else ""


def render_report(scan: dict) -> str:
    findings = scan.get("findings", [])
    components = scan.get("components", [])
    counts = scan.get("severity_counts", {})
    summary = scan.get("summary", {})

    finding_html = []
    for finding in findings:
        finding_html.append(
            f"""
      <div class="finding">
        <h3>{escape(finding['summary'])}</h3>
        <span class="{_sev_class(finding['severity_label'])}">{escape(finding['severity_label'].upper())}</span>
        <div class="row">
          <span>Package: <code>{escape(finding['component_name'])} {escape(finding.get('component_version') or '(range)')}</code></span>
          <span>Advisory: <code>{escape(finding['advisory_id'])}</code></span>
          <span>Risk score: <strong>{finding['risk_score']}/100</strong></span>
          <span>Confidence: {int(round(finding['confidence'] * 100))}%</span>
        </div>
        <div class="row">
          <span>Affected: <code>{escape(finding.get('affected_range') or 'see advisory')}</code></span>
          <span>Fix: <code>{escape(finding.get('fixed_version') or 'no published fix')}</code></span>
          <span>Path: {escape(' → '.join(finding.get('dependency_path') or [])) or '—'}</span>
        </div>
        <p>{escape(finding.get('detail_snippet') or '')}</p>
        {_factor_list(finding.get('risk_factors', []))}
        <div class="row"><a href="{escape(finding.get('url') or '')}">Open advisory</a></div>
      </div>"""
        )

    component_rows = "".join(
        f"<tr><td><code>{escape(c['name'])}</code></td><td>{escape(c.get('version') or '—')}</td>"
        f"<td>{escape(c['ecosystem'])}</td><td>{escape(c.get('scope', ''))}</td><td>{c.get('depth', 1)}</td></tr>"
        for c in components[:400]
    )
    truncated_note = (
        f"<p class='note'>The component table is truncated to the first 400 of {len(components)} entries; "
        "the exported SBOM contains the full inventory.</p>"
        if len(components) > 400
        else ""
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>CHAINTRACE report — {escape(scan['project_name'])}</title>
<style>{_CSS}</style></head>
<body><div class="wrap">
  <header>
    <div class="brand">CHAINTRACE<small>{escape(settings.tagline)}</small></div>
    <div class="meta">
      Scan <strong>{escape(scan['id'][:8])}</strong><br/>
      {escape(scan.get('created_at') or '')}<br/>
      Input: {escape(scan.get('filename') or '')}
    </div>
  </header>

  <h1>{escape(scan['project_name'])}</h1>
  <p class="sub">Supply-chain risk report · {escape(scan.get('ecosystem') or '')} · {escape(scan.get('kind') or '')}</p>

  <div class="cards">
    <div class="card"><span>Dependencies</span><b>{summary.get('component_count', len(components))}</b></div>
    <div class="card"><span>Findings</span><b>{summary.get('finding_count', len(findings))}</b></div>
    <div class="card"><span>Risk score</span><b>{summary.get('risk_score', 0)}</b></div>
    <div class="card"><span>Worst severity</span><b>{escape(str(summary.get('worst_severity', 'none')).upper())}</b></div>
  </div>
  <p class="sub">Critical {counts.get('critical', 0)} · High {counts.get('high', 0)} · Medium {counts.get('medium', 0)} · Low {counts.get('low', 0)} · Info {counts.get('info', 0)}</p>

  <h2>Scope and evidence</h2>
  <table>
    <tr><th>Advisory source</th><td>{escape(str(scan.get('data_source')))} (fetched {escape(str(scan.get('source_fetched_at') or 'n/a'))})</td></tr>
    <tr><th>Components analysed</th><td>{len(components)}</td></tr>
    <tr><th>Input file</th><td>{escape(scan.get('filename') or '')}</td></tr>
    <tr><th>Scanner version</th><td>{escape(settings.app_name)} {escape(settings.version)}</td></tr>
    <tr><th>Duration</th><td>{scan.get('duration_ms') or 0} ms</td></tr>
  </table>
  <p class="note">This report describes what CHAINTRACE detected at the time above, using the listed data source.
  A clean result is not proof that a project has no vulnerabilities. Findings marked with lower confidence are
  estimates based on a declared version range rather than an installed version.</p>

  <h2>Findings ({len(findings)})</h2>
  {''.join(finding_html) if findings else "<p class='empty'>No advisories matched the analysed components.</p>"}

  <h2>Component inventory</h2>
  <table><thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Scope</th><th>Depth</th></tr></thead>
  <tbody>{component_rows}</tbody></table>
  {truncated_note}

  <footer>Generated by {escape(settings.app_name)} {escape(settings.version)} ·
  Advisory data: OSV (https://osv.dev) · Risk model documented in docs/ARCHITECTURE.md<br />
  <span class="owner">Designed &amp; built by RANA PRIKESHAT</span></footer>
</div></body></html>"""
