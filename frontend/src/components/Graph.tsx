import { useMemo, useRef, useState } from "react";
import { Maximize2, Minus, Plus, Table2 } from "lucide-react";
import type { Scan, ScanComponent, Severity } from "../lib/types";
import { SEVERITY_LABEL, cx, severityRank } from "../lib/format";

type Point = { x: number; y: number };

const WIDTH = 1000;
const HEIGHT = 640;
const CENTER: Point = { x: WIDTH / 2, y: HEIGHT / 2 };
const MAX_RENDERED = 170;

const COLOR: Record<string, string> = {
  critical: "#ff5f70",
  high: "#ff9f45",
  medium: "#ffd166",
  low: "#6aa8ff",
  info: "#93a4bd",
};

export function GraphView({ scan, onSelect }: { scan: Scan; onSelect?: (node: ScanComponent) => void }) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState<Point>({ x: 0, y: 0 });
  const [selected, setSelected] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<"all" | Severity>("all");
  const [showTable, setShowTable] = useState(false);
  const dragRef = useRef<{ startX: number; startY: number; originX: number; originY: number } | null>(null);

  const { nodes, edges, truncated } = useMemo(() => {
    const all = scan.graph.nodes ?? [];
    const sorted = [...all].sort((a, b) => a.depth - b.depth || b.risk_score - a.risk_score);
    const kept = sorted.slice(0, MAX_RENDERED);
    const keptKeys = new Set(kept.map((node) => node.key));
    return {
      nodes: kept,
      edges: (scan.graph.edges ?? []).filter((edge) => keptKeys.has(edge.target)),
      truncated: all.length > kept.length,
    };
  }, [scan]);

  const positions = useMemo(() => {
    const byDepth = new Map<number, ScanComponent[]>();
    for (const node of nodes) {
      const depth = Math.max(1, Math.min(6, node.depth || 1));
      if (!byDepth.has(depth)) byDepth.set(depth, []);
      byDepth.get(depth)!.push(node);
    }
    const map = new Map<string, Point>();
    map.set("root", CENTER);

    for (const [depth, group] of [...byDepth.entries()].sort((a, b) => a[0] - b[0])) {
      const radius = Math.min(250, 92 + (depth - 1) * 74);
      const ordered = [...group].sort((a, b) => {
        const rank = severityRank(a.worst_severity) - severityRank(b.worst_severity);
        return rank !== 0 ? rank : a.name.localeCompare(b.name);
      });
      // Start each ring at a different angle so edges do not stack vertically.
      const offset = (depth - 1) * 0.55;
      ordered.forEach((node, index) => {
        const angle = (index / Math.max(1, ordered.length)) * Math.PI * 2 + offset;
        map.set(node.key, {
          x: CENTER.x + Math.cos(angle) * radius,
          y: CENTER.y + Math.sin(angle) * radius * 0.78,
        });
      });
    }
    return map;
  }, [nodes]);

  const pathToSelected = useMemo(() => {
    if (!selected) return new Set<string>();
    const parents = new Map<string, string>();
    for (const edge of edges) parents.set(edge.target, edge.source);
    const chain = new Set<string>();
    let current: string | undefined = selected;
    let guard = 0;
    while (current && guard < 40) {
      chain.add(current);
      current = parents.get(current);
      guard += 1;
    }
    return chain;
  }, [edges, selected]);

  const highlightEdges = useMemo(() => {
    const set = new Set<string>();
    for (const edge of edges) {
      if (pathToSelected.has(edge.target) && pathToSelected.has(edge.source)) {
        set.add(`${edge.source}->${edge.target}`);
      }
    }
    return set;
  }, [edges, pathToSelected]);

  const dimmed = (node: ScanComponent) => severityFilter !== "all" && node.worst_severity !== severityFilter;

  const onWheel = (event: React.WheelEvent<SVGSVGElement>) => {
    event.preventDefault();
    setZoom((value) => Math.min(2.6, Math.max(0.55, value - event.deltaY * 0.0012)));
  };

  const onPointerDown = (event: React.PointerEvent<SVGSVGElement>) => {
    if ((event.target as Element).closest(".graph-node")) return;
    dragRef.current = { startX: event.clientX, startY: event.clientY, originX: pan.x, originY: pan.y };
    (event.currentTarget as SVGSVGElement).setPointerCapture(event.pointerId);
  };

  const onPointerMove = (event: React.PointerEvent<SVGSVGElement>) => {
    const drag = dragRef.current;
    if (!drag) return;
    setPan({ x: drag.originX + (event.clientX - drag.startX), y: drag.originY + (event.clientY - drag.startY) });
  };

  const endDrag = () => {
    dragRef.current = null;
  };

  return (
    <div className="graph-wrap">
      <div className="graph-controls">
        <select
          className="select"
          value={severityFilter}
          onChange={(event) => setSeverityFilter(event.target.value as "all" | Severity)}
          aria-label="Filter by severity"
        >
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <button className="icon-btn" onClick={() => setZoom((value) => Math.min(2.6, value + 0.2))} aria-label="Zoom in">
          <Plus />
        </button>
        <button className="icon-btn" onClick={() => setZoom((value) => Math.max(0.55, value - 0.2))} aria-label="Zoom out">
          <Minus />
        </button>
        <button
          className="icon-btn"
          onClick={() => {
            setZoom(1);
            setPan({ x: 0, y: 0 });
            setSelected(null);
          }}
          aria-label="Reset view"
        >
          <Maximize2 />
        </button>
        <button className="icon-btn" onClick={() => setShowTable((value) => !value)} aria-label="Toggle table view">
          <Table2 />
        </button>
      </div>

      <svg
        className="graph-svg"
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        onWheel={onWheel}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={endDrag}
        onPointerCancel={endDrag}
        role="img"
        aria-label="Dependency graph"
      >
        <defs>
          <filter id="nodeGlow" x="-60%" y="-60%" width="220%" height="220%">
            <feGaussianBlur stdDeviation="3.4" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <radialGradient id="rootFill" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#35e3c2" stopOpacity="0.95" />
            <stop offset="100%" stopColor="#0f766e" stopOpacity="0.85" />
          </radialGradient>
        </defs>

        <g transform={`translate(${pan.x} ${pan.y}) translate(${CENTER.x} ${CENTER.y}) scale(${zoom}) translate(${-CENTER.x} ${-CENTER.y})`}>
          {[1, 2, 3, 4].map((ring) => (
            <ellipse
              key={ring}
              cx={CENTER.x}
              cy={CENTER.y}
              rx={Math.min(250, 92 + (ring - 1) * 74)}
              ry={Math.min(250, 92 + (ring - 1) * 74) * 0.78}
              fill="none"
              stroke="rgba(120,170,255,.08)"
              strokeDasharray="2 8"
            />
          ))}

          {edges.map((edge) => {
            const from = positions.get(edge.source);
            const to = positions.get(edge.target);
            if (!from || !to) return null;
            const id = `${edge.source}->${edge.target}`;
            const active = highlightEdges.has(id);
            return (
              <line
                key={id}
                className="graph-edge"
                x1={from.x}
                y1={from.y}
                x2={to.x}
                y2={to.y}
                stroke={active ? "#35e3c2" : "rgba(120,170,255,.2)"}
                strokeWidth={active ? 1.6 : 0.9}
                strokeOpacity={selected && !active ? 0.25 : 1}
              />
            );
          })}

          <g className="graph-node" onClick={() => { setSelected("root"); }}>
            <circle cx={CENTER.x} cy={CENTER.y} r={15} fill="url(#rootFill)" opacity={0.9} />
            <circle cx={CENTER.x} cy={CENTER.y} r={23} fill="none" stroke="rgba(53,227,194,.35)" strokeWidth="1" />
            <text
              x={CENTER.x}
              y={CENTER.y + 42}
              textAnchor="middle"
              fill="#d8fff8"
              fontSize="10.5"
              fontFamily="var(--font-mono)"
            >
              {scan.project_name.slice(0, 26)}
            </text>
          </g>

          {nodes.map((node) => {
            const point = positions.get(node.key);
            if (!point) return null;
            const severity = (node.worst_severity || "info") as string;
            const color = node.worst_severity ? COLOR[severity] ?? COLOR.info : "#4c6584";
            const radius = 5 + Math.min(7, node.risk_score / 16) + (node.depth === 1 ? 2 : 0);
            const isSelected = selected === node.key;
            const showLabel = node.depth <= 1 || isSelected;
            return (
              <g
                key={node.key}
                className="graph-node"
                transform={`translate(${point.x} ${point.y})`}
                opacity={dimmed(node) ? 0.16 : 1}
                onClick={(event) => {
                  event.stopPropagation();
                  setSelected(node.key);
                  onSelect?.(node);
                }}
              >
                <title>{`${node.name}${node.version ? `@${node.version}` : ""} · ${node.worst_severity ?? "no findings"}`}</title>
                {node.risk_score > 45 ? <circle r={radius + 6} fill={color} opacity={0.14} /> : null}
                <circle
                  r={radius}
                  fill={color}
                  opacity={0.9}
                  stroke={isSelected ? "#eafffb" : "rgba(5,8,13,.9)"}
                  strokeWidth={isSelected ? 1.8 : 1}
                  filter={node.risk_score > 60 ? "url(#nodeGlow)" : undefined}
                />
                {showLabel ? (
                  <text
                    y={radius + 13}
                    textAnchor="middle"
                    fill={isSelected ? "#eafffb" : "#93a4bd"}
                    fontSize="9.5"
                    fontFamily="var(--font-mono)"
                  >
                    {node.name.length > 18 ? `${node.name.slice(0, 17)}…` : node.name}
                  </text>
                ) : null}
              </g>
            );
          })}
        </g>
      </svg>

      <div className="graph-legend">
        {(["critical", "high", "medium", "low"] as Severity[]).map((severity) => (
          <span key={severity} style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <span style={{ width: 8, height: 8, borderRadius: 99, background: COLOR[severity] }} />
            {SEVERITY_LABEL[severity]}
          </span>
        ))}
        <span>Drag to pan · scroll to zoom · click a node for evidence</span>
      </div>

      {truncated ? (
        <div style={{ position: "absolute", top: 12, left: 14, fontSize: 11, color: "var(--faint)" }}>
          Showing {nodes.length} of {scan.graph.nodes.length} nodes (shallowest first)
        </div>
      ) : null}

      {showTable ? (
        <div className={cx("table-wrap")} style={{ maxHeight: 320, overflowY: "auto" }}>
          <table className="data">
            <thead>
              <tr>
                <th>Package</th>
                <th>Version</th>
                <th>Depth</th>
                <th>Scope</th>
                <th>Worst</th>
                <th>Risk</th>
              </tr>
            </thead>
            <tbody>
              {nodes.map((node) => (
                <tr key={node.key} onClick={() => setSelected(node.key)} className="is-clickable">
                  <td>
                    <strong className="mono">{node.name}</strong>
                  </td>
                  <td className="mono">{node.version ?? "—"}</td>
                  <td>{node.depth}</td>
                  <td>{node.scope}</td>
                  <td>{node.worst_severity ?? "—"}</td>
                  <td className="mono">{node.risk_score.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}
