import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { AlertTriangle, Check, Info, X } from "lucide-react";
import type { Severity } from "../lib/types";
import { SEVERITY_LABEL, cx, riskBand } from "../lib/format";

/* ---------- severity ------------------------------------------------------ */

export function SeverityChip({ severity, className = "" }: { severity: Severity; className?: string }) {
  const safe = SEVERITY_LABEL[severity] ? severity : "info";
  return (
    <span className={cx("sev", `sev--${safe}`, className)}>
      <span aria-hidden="true" className="sev__dot" />
      {SEVERITY_LABEL[safe] ?? "Info"}
    </span>
  );
}

export function Confidence({ value }: { value: number }) {
  const percent = Math.round(value * 100);
  return (
    <span className="confidence" title={`${percent}% evidence confidence`}>
      <span className="confidence__track">
        <span className="confidence__fill" style={{ width: `${percent}%` }} />
      </span>
      {percent}%
    </span>
  );
}

export function RiskCell({ score }: { score: number }) {
  const band = riskBand(score);
  return (
    <span className="riskcell" style={{ color: `var(--${band === "info" ? "info" : band})` }}>
      <span className="riskcell__bar">
        <span style={{ width: `${Math.min(100, score)}%` }} />
      </span>
      {score.toFixed(1)}
    </span>
  );
}

export function SeverityStrip({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const total = Object.values(counts).reduce((sum, value) => sum + (value || 0), 0) || 1;
  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  return (
    <div className="severity-strip" role="img" aria-label="Severity distribution">
      {order.map((severity) => {
        const value = counts[severity] || 0;
        if (!value) return null;
        return (
          <span
            key={severity}
            title={`${SEVERITY_LABEL[severity]}: ${value}`}
            style={{
              width: `${(value / total) * 100}%`,
              background: `var(--${severity})`,
              opacity: 0.85,
            }}
          />
        );
      })}
      {total === 1 && !Object.values(counts).some(Boolean) ? (
        <span style={{ width: "100%", background: "rgba(150,180,235,.12)" }} />
      ) : null}
    </div>
  );
}

/* ---------- layout helpers ------------------------------------------------ */

export function Stat({
  label,
  value,
  hint,
  icon,
  tone = "teal",
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: "teal" | "blue" | "violet" | "danger";
}) {
  const color = tone === "danger" ? "var(--critical)" : tone === "blue" ? "var(--blue)" : tone === "violet" ? "var(--violet)" : "var(--teal)";
  return (
    <div className="stat">
      <div className="stat__top">
        <span className="stat__label">{label}</span>
        {icon ? (
          <span className="stat__icon" style={{ color, background: `${color}1a`, borderColor: `${color}33` }}>
            {icon}
          </span>
        ) : null}
      </div>
      <div className="stat__value">{value}</div>
      {hint ? <div className="stat__hint">{hint}</div> : null}
    </div>
  );
}

export function Notice({
  children,
  tone = "info",
}: {
  children: ReactNode;
  tone?: "info" | "warn" | "danger";
}) {
  const Icon = tone === "info" ? Info : AlertTriangle;
  return (
    <div className={cx("notice", tone === "warn" && "notice--warn", tone === "danger" && "notice--danger")}>
      <Icon aria-hidden="true" />
      <div>{children}</div>
    </div>
  );
}

export function Empty({
  title,
  children,
  icon,
  action,
}: {
  title: string;
  children?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="empty">
      {icon ? <div className="empty__icon">{icon}</div> : null}
      <h3>{title}</h3>
      {children ? <p>{children}</p> : null}
      {action}
    </div>
  );
}

export function SkeletonRows({ rows = 4, height = 18 }: { rows?: number; height?: number }) {
  return (
    <div className="stack gap-10" aria-hidden="true">
      {Array.from({ length: rows }).map((_, index) => (
        <div key={index} className="skeleton" style={{ height, width: `${92 - index * 9}%` }} />
      ))}
    </div>
  );
}

export function ErrorBox({ children }: { children: ReactNode }) {
  return (
    <div className="error-box" role="alert">
      <AlertTriangle size={17} aria-hidden="true" />
      <span>{children}</span>
    </div>
  );
}

export function Drawer({
  title,
  subtitle,
  children,
  footer,
  onClose,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  onClose: () => void;
}) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = previous;
    };
  }, [onClose]);

  return (
    <div className="drawer">
      <div className="scrim" onClick={onClose} />
      <aside className="drawer__panel" role="dialog" aria-modal="true" aria-label={typeof title === "string" ? title : "Details"}>
        <div className="drawer__head">
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="drawer__title">{title}</div>
            {subtitle ? <div className="page-sub" style={{ marginTop: 6 }}>{subtitle}</div> : null}
          </div>
          <button className="icon-btn" onClick={onClose} aria-label="Close details">
            <X />
          </button>
        </div>
        <div className="drawer__body">{children}</div>
        {footer ? <div className="drawer__foot">{footer}</div> : null}
      </aside>
    </div>
  );
}

/* ---------- toasts -------------------------------------------------------- */

type Toast = { id: number; message: string; tone: "success" | "error" | "info" };
type ToastApi = { push: (message: string, tone?: Toast["tone"]) => void };

const ToastContext = createContext<ToastApi | null>(null);

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);

  const push = useCallback((message: string, tone: Toast["tone"] = "info") => {
    const id = Date.now() + Math.random();
    setToasts((current) => [...current, { id, message, tone }]);
    setTimeout(() => setToasts((current) => current.filter((item) => item.id !== id)), 5200);
  }, []);

  const api = useMemo(() => ({ push }), [push]);

  return (
    <ToastContext.Provider value={api}>
      {children}
      <div className="toast-stack" aria-live="polite">
        {toasts.map((toast) => (
          <div key={toast.id} className={cx("toast", `toast--${toast.tone === "info" ? "success" : toast.tone}`)}>
            {toast.tone === "error" ? <AlertTriangle size={16} aria-hidden="true" /> : <Check size={16} aria-hidden="true" />}
            <span>{toast.message}</span>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export function useToast(): ToastApi {
  const context = useContext(ToastContext);
  if (!context) return { push: () => undefined };
  return context;
}
