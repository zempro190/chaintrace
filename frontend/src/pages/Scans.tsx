import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRight, Boxes, RefreshCw, SearchX } from "lucide-react";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { plural } from "../lib/format";
import { Empty, ErrorBox, SkeletonRows } from "../components/ui";
import { ScanTable } from "../components/ScanTable";

export function Scans() {
  const { data, error, loading, reload } = useAsync(() => api.scans(), "scans");
  const [query, setQuery] = useState("");
  const [source, setSource] = useState("all");

  const scans = useMemo(() => {
    const list = data?.scans ?? [];
    const needle = query.trim().toLowerCase();
    return list.filter((scan) => {
      if (source !== "all" && scan.ecosystem !== source) return false;
      if (!needle) return true;
      return scan.project_name.toLowerCase().includes(needle) || scan.filename.toLowerCase().includes(needle);
    });
  }, [data, query, source]);

  const onDelete = async (id: string) => {
    await api.deleteScan(id);
    reload();
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">Scans</h1>
          <p className="page-sub">
            Every scan keeps its own inventory, findings and data-source timestamp. Demo scans are shared; your scans stay
            in this browser session.
          </p>
        </div>
        <div className="page-actions">
          <button className="btn" onClick={reload}>
            <RefreshCw />
            Refresh
          </button>
          <Link to="/app/scan" className="btn btn--primary">
            <Boxes />
            New scan
          </Link>
        </div>
      </div>

      <div className="filters" style={{ marginBottom: 12 }}>
        <input
          className="input"
          placeholder="Filter by project or filename"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          aria-label="Filter scans"
        />
        <select className="select" value={source} onChange={(event) => setSource(event.target.value)} aria-label="Ecosystem filter">
          <option value="all">All ecosystems</option>
          <option value="npm">npm</option>
          <option value="PyPI">PyPI</option>
        </select>
        <span className="muted" style={{ fontSize: 12 }}>
          {plural(scans.length, "scan")}
        </span>
      </div>

      {loading && !data ? (
        <div className="card card--pad">
          <SkeletonRows rows={6} />
        </div>
      ) : error ? (
        <ErrorBox>{error}</ErrorBox>
      ) : scans.length === 0 ? (
        <div className="card">
          <Empty
            title={data?.scans.length ? "No scans match the filter" : "No scans yet"}
            icon={<SearchX size={22} />}
            action={
              <Link to="/app/scan" className="btn btn--primary mt-6">
                Start a scan <ArrowRight />
              </Link>
            }
          >
            {data?.scans.length
              ? "Clear the search box to see everything in this workspace."
              : "Upload a lockfile or try a sample project to create the first record."}
          </Empty>
        </div>
      ) : (
        <div className="card">
          <ScanTable scans={scans} onDelete={onDelete} />
        </div>
      )}
    </>
  );
}
