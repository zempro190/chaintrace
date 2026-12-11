import { useId } from "react";
import type { Severity } from "../lib/types";
import { SEVERITY_LABEL, SEVERITY_ORDER, cx, riskBand } from "../lib/format";

const BAND_COLOR: Record<string, string> = {
  critical: "var(--critical)",
  high: "var(--high)",
  medium: "var(--medium)",
  low: "var(--low)",
  info: "var(--info)",
  none: "var(--teal)",
};

export function RiskRing({
  score,
  size = 128,
  stroke = 10,
  label = "Risk",
}: {
  score: number;
  size?: number;
  stroke?: number;
  label?: string;
}) {
  const gradientId = useId();
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference * (1 - clamped / 100);
  const band = score === 0 ? "none" : riskBand(score);
  const color = BAND_COLOR[band] ?? "var(--teal)";

  return (
    <div className="ring" style={{ width: size, height: size }}>
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={`${label} score ${score} of 100`}>
        <defs>
          <linearGradient id={gradientId} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.55" />
            <stop offset="100%" stopColor={color} />
          </linearGradient>
        </defs>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="rgba(150,180,235,.1)"
          strokeWidth={stroke}
        />
        <circle
          className="ring__stroke"
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={`url(#${gradientId})`}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
          style={{ filter: `drop-shadow(0 0 8px ${color}66)` }}
        />
      </svg>
      <div className="ring__value">
        <div>
          <b style={{ color }}>{score.toFixed(0)}</b>
          <span>{label}</span>
        </div>
      </div>
    </div>
  );
}

export function SeverityDonut({
  counts,
  size = 132,
  thickness = 13,
}: {
  counts: Partial<Record<Severity, number>>;
  size?: number;
  thickness?: number;
}) {
  const radius = (size - thickness) / 2;
  const circumference = 2 * Math.PI * radius;
  const total = SEVERITY_ORDER.reduce((sum, key) => sum + (counts[key] || 0), 0);
  let cursor = 0;

  return (
    <div className="donut">
      <div className="ring" style={{ width: size, height: size }}>
        <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label="Findings by severity">
          <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="rgba(150,180,235,.08)" strokeWidth={thickness} />
          {total === 0 ? (
            <circle
              cx={size / 2}
              cy={size / 2}
              r={radius}
              fill="none"
              stroke="rgba(53,227,194,.28)"
              strokeWidth={thickness}
              strokeDasharray="3 7"
            />
          ) : (
            SEVERITY_ORDER.map((severity) => {
              const value = counts[severity] || 0;
              if (!value) return null;
              const length = (value / total) * circumference;
              const dash = `${Math.max(length - 2, 1)} ${circumference - Math.max(length - 2, 1)}`;
              const rotation = (cursor / total) * 360 - 90;
              cursor += value;
              return (
                <circle
                  key={severity}
                  cx={size / 2}
                  cy={size / 2}
                  r={radius}
                  fill="none"
                  stroke={`var(--${severity})`}
                  strokeWidth={thickness}
                  strokeDasharray={dash}
                  strokeLinecap="butt"
                  transform={`rotate(${rotation} ${size / 2} ${size / 2})`}
                  opacity={0.9}
                />
              );
            })
          )}
        </svg>
        <div className="ring__value">
          <div>
            <b>{total}</b>
            <span>Findings</span>
          </div>
        </div>
      </div>

      <div className="legend">
        {SEVERITY_ORDER.map((severity) => (
          <div className="legend__item" key={severity}>
            <span className="legend__swatch" style={{ background: `var(--${severity})` }} />
            {SEVERITY_LABEL[severity]}
            <span className="legend__count">{counts[severity] || 0}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function SeverityBars({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const max = Math.max(1, ...SEVERITY_ORDER.map((severity) => counts[severity] || 0));
  return (
    <div className="bars">
      {SEVERITY_ORDER.map((severity) => {
        const value = counts[severity] || 0;
        return (
          <div className="bar" key={severity}>
            <span>{SEVERITY_LABEL[severity]}</span>
            <span className="bar__track">
              <span
                className="bar__fill"
                style={{ width: `${(value / max) * 100}%`, background: `var(--${severity})` }}
              />
            </span>
            <span className="bar__count">{value}</span>
          </div>
        );
      })}
    </div>
  );
}

export function Sparkline({
  values,
  className,
  stroke = "var(--teal)",
  height = 54,
}: {
  values: number[];
  className?: string;
  stroke?: string;
  height?: number;
}) {
  const width = 220;
  const points = values.length ? values : [0, 0];
  const max = Math.max(...points, 1);
  const min = Math.min(...points, 0);
  const span = max - min || 1;

  const coords = points.map((value, index) => {
    const x = points.length === 1 ? width / 2 : (index / (points.length - 1)) * width;
    const y = height - ((value - min) / span) * (height - 8) - 4;
    return [x, y] as const;
  });

  const line = coords.map(([x, y], index) => `${index === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const area = `${line} L${width},${height} L0,${height} Z`;
  const gradientId = useId();

  return (
    <svg className={cx("spark", className)} viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" aria-hidden="true">
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={stroke} stopOpacity="0.28" />
          <stop offset="100%" stopColor={stroke} stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={area} fill={`url(#${gradientId})`} />
      <path d={line} fill="none" stroke={stroke} strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      {coords.length ? (
        <circle cx={coords[coords.length - 1][0]} cy={coords[coords.length - 1][1]} r="2.6" fill={stroke} />
      ) : null}
    </svg>
  );
}
