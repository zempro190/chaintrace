import { useState } from "react";
import { CheckCircle2, CircleDashed, RefreshCw, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { fullDate } from "../lib/format";
import { ErrorBox, Notice, SkeletonRows } from "../components/ui";
import { Tilt } from "../components/motion";
import type { SelfGuardCheck } from "../lib/types";

const ICONS: Record<SelfGuardCheck["status"], typeof CheckCircle2> = {
  pass: CheckCircle2,
  fail: ShieldAlert,
  warn: ShieldQuestion,
  not_run: CircleDashed,
};

const STATUS_LABEL: Record<SelfGuardCheck["status"], string> = {
  pass: "pass",
  fail: "fail",
  warn: "warn",
  not_run: "not run",
};

export function SelfGuard() {
  const { data, error, loading, reload } = useAsync(() => api.selfguard(), "selfguard");
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await api.selfguard(true);
      reload();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">SELF-GUARD</h1>
          <p className="page-sub">
            CHAINTRACE audits itself: its own dependencies, its own source for leaked credentials, its configuration,
            its test run and its CI pipeline. Every row below is a real check with a timestamp and evidence.
          </p>
        </div>
        <div className="page-actions">
          <button className="btn" onClick={refresh} disabled={refreshing || loading}>
            <RefreshCw className={refreshing ? "spin" : undefined} />
            {refreshing ? "Checking…" : "Run checks"}
          </button>
        </div>
      </div>

      {loading && !data ? (
        <div className="grid grid--2">
          {[0, 1, 2, 3].map((index) => (
            <div className="card card--pad" key={index}>
              <SkeletonRows rows={3} />
            </div>
          ))}
        </div>
      ) : error ? (
        <ErrorBox>{error}</ErrorBox>
      ) : data ? (
        <>
          <div className="grid grid--3" style={{ marginBottom: 16 }}>
            <Tilt className="card">
              <div className="stat">
                <div className="stat__top">
                  <span className="stat__label">Overall</span>
                  <span className="stat__icon" style={{ color: data.passed ? "var(--teal)" : "var(--medium)" }}>
                    {data.passed ? <ShieldCheck size={16} /> : <ShieldQuestion size={16} />}
                  </span>
                </div>
                <div className="stat__value" style={{ fontSize: 26 }}>
                  {data.passed ? "Checks passing" : "Attention needed"}
                </div>
                <div className="stat__hint">last run {fullDate(data.generated_at)}</div>
              </div>
            </Tilt>
            <Tilt className="card">
              <div className="stat">
                <div className="stat__top">
                  <span className="stat__label">Checks</span>
                </div>
                <div className="stat__value">{data.checks.length}</div>
                <div className="stat__hint">
                  {data.counts?.pass ?? 0} pass · {data.counts?.warn ?? 0} warn · {data.counts?.fail ?? 0} fail ·{" "}
                  {data.counts?.not_run ?? 0} not run
                </div>
              </div>
            </Tilt>
            <Tilt className="card">
              <div className="stat">
                <div className="stat__top">
                  <span className="stat__label">Scope</span>
                </div>
                <div className="stat__value" style={{ fontSize: 22 }}>
                  This checkout
                </div>
                <div className="stat__hint">runs against the files on disk, not a remote service</div>
              </div>
            </Tilt>
          </div>

          <div className="grid grid--2">
            {data.checks.map((check) => {
              const Icon = ICONS[check.status];
              return (
                <div className="check-card" key={check.key}>
                  <div className="check-card__head">
                    <div className="row gap-10">
                      <Icon size={17} style={{ color: check.status === "pass" ? "var(--teal)" : check.status === "fail" ? "var(--critical)" : "var(--medium)" }} />
                      <strong style={{ fontSize: 14 }}>{check.label}</strong>
                    </div>
                    <span className={`status status--${check.status}`}>{STATUS_LABEL[check.status]}</span>
                  </div>
                  <p style={{ fontSize: 13, color: "var(--text-dim)" }}>{check.detail}</p>
                  {check.evidence.length ? (
                    <div className="evidence">
                      {check.evidence.map((line, index) => (
                        <span key={`${check.key}-${index}`}>{line}</span>
                      ))}
                    </div>
                  ) : null}
                  <span className="card__sub">checked {fullDate(check.checked_at)}</span>
                </div>
              );
            })}
          </div>

          <div className="mt-16">
            <Notice tone={data.passed ? "info" : "warn"}>{data.note}</Notice>
          </div>
        </>
      ) : null}
    </>
  );
}
