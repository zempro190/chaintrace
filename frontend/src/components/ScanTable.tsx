import { Link } from "react-router-dom";
import { Trash2 } from "lucide-react";
import type { ScanListItem } from "../lib/types";
import { relativeTime } from "../lib/format";
import { SeverityChip, SeverityStrip } from "./ui";

export function ScanTable({
  scans,
  onDelete,
}: {
  scans: ScanListItem[];
  onDelete?: (id: string) => void;
}) {
  return (
    <div className="table-wrap">
      <table className="data">
        <thead>
          <tr>
            <th>Project</th>
            <th>Input</th>
            <th>Dependencies</th>
            <th>Findings</th>
            <th>Worst</th>
            <th>Risk</th>
            <th>Source</th>
            <th>Scanned</th>
            <th aria-label="Actions" />
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => (
            <tr key={scan.id}>
              <td>
                <Link to={`/app/scans/${scan.id}`} className="cell-stack">
                  <strong>{scan.project_name}</strong>
                  <small className="mono">{scan.id.slice(0, 8)}</small>
                </Link>
              </td>
              <td>
                <div className="cell-stack">
                  <span className="mono">{scan.filename}</span>
                  <small>{scan.ecosystem}</small>
                </div>
              </td>
              <td className="mono">{scan.component_count}</td>
              <td>
                <div className="cell-stack" style={{ gap: 6 }}>
                  <span className="mono">{scan.finding_count}</span>
                  <SeverityStrip counts={scan.severity_counts} />
                </div>
              </td>
              <td>{scan.worst_severity === "none" ? <span className="chip">clean</span> : <SeverityChip severity={scan.worst_severity} />}</td>
              <td className="mono">{scan.risk_score.toFixed(1)}</td>
              <td>
                <span className="tag">{scan.data_source}</span>
              </td>
              <td className="nowrap muted">{relativeTime(scan.created_at)}</td>
              <td>
                <div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                  {scan.is_demo ? <span className="tag">demo</span> : null}
                  {onDelete && !scan.is_demo ? (
                    <button
                      className="icon-btn"
                      aria-label={`Delete scan of ${scan.project_name}`}
                      onClick={() => onDelete(scan.id)}
                    >
                      <Trash2 />
                    </button>
                  ) : null}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
