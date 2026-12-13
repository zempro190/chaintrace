import { useCallback, useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ArrowRight, CheckCircle2, FileUp, Loader2, ScanLine, Sparkles, UploadCloud } from "lucide-react";
import { api } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { bytes, plural } from "../lib/format";
import { ErrorBox, Notice } from "../components/ui";
import { Tilt } from "../components/motion";
import type { Sample } from "../lib/types";

type Phase = "idle" | "running" | "done";

const STAGES = [
  "Parsing the manifest and building the dependency tree",
  "Correlating exact versions with OSV advisories",
  "Scoring findings and mapping the blast radius",
];

export function NewScan() {
  const navigate = useNavigate();
  const { data: meta } = useAsync(() => api.meta(), "meta");
  const { data: sampleData } = useAsync(() => api.samples(), "samples");

  const [tab, setTab] = useState<"upload" | "paste">("upload");
  const [file, setFile] = useState<File | null>(null);
  const [text, setText] = useState("");
  const [projectName, setProjectName] = useState("");
  const [dragOver, setDragOver] = useState(false);
  const [phase, setPhase] = useState<Phase>("idle");
  const [stage, setStage] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [elapsed, setElapsed] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const timers = useRef<number[]>([]);

  useEffect(() => {
    return () => timers.current.forEach((timer) => window.clearTimeout(timer));
  }, []);

  useEffect(() => {
    if (phase !== "running") return;
    const started = Date.now();
    const interval = window.setInterval(() => setElapsed(Math.floor((Date.now() - started) / 1000)), 250);
    return () => window.clearInterval(interval);
  }, [phase]);

  const pickFile = useCallback((next: File | null) => {
    setError(null);
    if (!next) return;
    const lower = next.name.toLowerCase();
    if (!lower.endsWith(".json") && !lower.endsWith(".txt") && !lower.endsWith(".zip")) {
      setError("Use requirements.txt, package.json, package-lock.json or a .zip of the project.");
      return;
    }
    if (meta && next.size > meta.limits.max_upload_bytes) {
      setError(`File is ${bytes(next.size)}; the limit is ${bytes(meta.limits.max_upload_bytes)}.`);
      return;
    }
    setFile(next);
  }, [meta]);

  const run = useCallback(
    async (payload: { file?: File; content?: string; filename?: string; projectName?: string }) => {
      setPhase("running");
      setStage(0);
      setError(null);
      setElapsed(0);
      timers.current.forEach((timer) => window.clearTimeout(timer));
      timers.current = [
        window.setTimeout(() => setStage(1), 700),
        window.setTimeout(() => setStage(2), 1900),
      ];

      try {
        const scan = await api.createScan(payload);
        timers.current.forEach((timer) => window.clearTimeout(timer));
        setStage(3);
        setPhase("done");
        window.setTimeout(() => navigate(`/app/scans/${scan.id}`), 420);
      } catch (cause) {
        timers.current.forEach((timer) => window.clearTimeout(timer));
        setPhase("idle");
        setStage(0);
        setError(cause instanceof Error ? cause.message : "Scan failed.");
      }
    },
    [navigate],
  );

  const submit = () => {
    if (tab === "upload") {
      if (!file) {
        setError("Choose a file first, or use the paste tab.");
        return;
      }
      void run({ file, projectName: projectName || undefined });
      return;
    }
    if (!text.trim()) {
      setError("Paste the contents of a manifest or lockfile.");
      return;
    }
    void run({ content: text, filename: projectName ? `${projectName}.txt` : "pasted.txt", projectName: projectName || undefined });
  };

  const runSample = (sample: Sample) => {
    void run({ content: sample.content, filename: sample.filename, projectName: sample.name });
  };

  const busy = phase !== "idle";

  return (
    <>
      <div className="page-head">
        <div>
          <h1 className="page-title">New scan</h1>
          <p className="page-sub">
            Upload a lockfile for exact versions, or paste a manifest. Files are read as data — nothing is installed or
            executed.
          </p>
        </div>
      </div>

      <div className="grid grid--2" style={{ alignItems: "start" }}>
        <div className="card">
          <div className="card__head">
            <div className="tabs" role="tablist" aria-label="Input method">
              <button
                className={`tab ${tab === "upload" ? "is-active" : ""}`}
                onClick={() => setTab("upload")}
                role="tab"
                aria-selected={tab === "upload"}
              >
                Upload file
              </button>
              <button
                className={`tab ${tab === "paste" ? "is-active" : ""}`}
                onClick={() => setTab("paste")}
                role="tab"
                aria-selected={tab === "paste"}
              >
                Paste contents
              </button>
            </div>
            <span className="tag">
              {meta ? `max ${bytes(meta.limits.max_upload_bytes)}` : "text manifests"}
            </span>
          </div>

          <div className="card__body stack gap-18">
            {tab === "upload" ? (
              <>
                <div
                  className={`dropzone ${dragOver ? "is-over" : ""}`}
                  onClick={() => inputRef.current?.click()}
                  onDragOver={(event) => {
                    event.preventDefault();
                    setDragOver(true);
                  }}
                  onDragLeave={() => setDragOver(false)}
                  onDrop={(event) => {
                    event.preventDefault();
                    setDragOver(false);
                    pickFile(event.dataTransfer.files?.[0] ?? null);
                  }}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(event) => {
                    if (event.key === "Enter" || event.key === " ") inputRef.current?.click();
                  }}
                  aria-label="Drop a manifest file or click to browse"
                >
                  <div className="dropzone__icon">
                    {file ? <CheckCircle2 size={22} /> : <UploadCloud size={22} />}
                  </div>
                  <h3>{file ? file.name : "Drop a lockfile, or a .zip of the whole project"}</h3>
                  <p>
                    {file
                      ? `${bytes(file.size)} · ready to scan`
                      : "Click to browse. Add a .zip to scan every manifest in the repo at once; package.json alone gives lower-confidence range matches."}
                  </p>
                  <input
                    ref={inputRef}
                    type="file"
                    accept=".json,.txt,.zip,application/json,text/plain,application/zip"
                    hidden
                    onChange={(event) => pickFile(event.target.files?.[0] ?? null)}
                  />
                </div>
                {file ? (
                  <div className="row row--between">
                    <span className="mono muted" style={{ fontSize: 12 }}>
                      {file.name}
                    </span>
                    <button
                      className="btn btn--ghost btn--sm"
                      onClick={() => {
                        setFile(null);
                        if (inputRef.current) inputRef.current.value = "";
                      }}
                    >
                      Remove
                    </button>
                  </div>
                ) : null}
              </>
            ) : (
              <div className="field">
                <label htmlFor="paste">Manifest or lockfile contents</label>
                <textarea
                  id="paste"
                  className="textarea"
                  placeholder={'{\n  "name": "my-app",\n  "dependencies": { "lodash": "4.17.15" }\n}'}
                  value={text}
                  onChange={(event) => setText(event.target.value)}
                  spellCheck={false}
                />
                <span className="card__sub">{plural(text.length, "character")} · JSON is detected automatically</span>
              </div>
            )}

            <div className="field">
              <label htmlFor="project-name">Project name (optional)</label>
              <input
                id="project-name"
                className="input"
                placeholder="e.g. payments-service"
                value={projectName}
                maxLength={120}
                onChange={(event) => setProjectName(event.target.value)}
              />
            </div>

            {error ? <ErrorBox>{error}</ErrorBox> : null}

            {phase === "idle" ? (
              <button className="btn btn--primary full" onClick={submit}>
                <ScanLine />
                Start scan
                <ArrowRight />
              </button>
            ) : (
              <div className="stack gap-10" aria-live="polite">
                <div className="progress">
                  <div
                    className="progress__bar"
                    style={{ width: `${phase === "done" ? 100 : [18, 46, 74][stage] ?? 74}%` }}
                  />
                </div>
                <div className="row row--between">
                  <span className="muted" style={{ fontSize: 12 }}>
                    {phase === "done" ? "Scan complete — opening results" : STAGES[Math.min(stage, 2)]}
                  </span>
                  <span className="mono muted" style={{ fontSize: 12 }}>
                    {phase === "done" ? <CheckCircle2 size={13} /> : <Loader2 size={13} className="spin" />} {elapsed}s
                  </span>
                </div>
                <div className="stages">
                  {STAGES.map((label, index) => (
                    <div
                      key={label}
                      className={`stage ${phase === "done" || index < stage ? "is-done" : index === stage ? "is-active" : ""}`}
                    >
                      <span className="stage__dot" />
                      {label}
                    </div>
                  ))}
                </div>
              </div>
            )}

            <Notice>
              Advisory lookups need the network. If OSV is unreachable, CHAINTRACE falls back to a dated bundled snapshot
              and says so in the result.
            </Notice>
          </div>
        </div>

        <div className="stack gap-16">
          <div className="card">
            <div className="card__head">
              <div>
                <div className="card__title">Try a sample project</div>
                <div className="card__sub">real lockfiles, shipped with the repository</div>
              </div>
              <Sparkles size={16} style={{ color: "var(--teal)" }} />
            </div>
            <div className="card__body">
              <div className="sample-grid">
                {(sampleData?.samples ?? []).map((sample) => (
                  <Tilt key={sample.id}>
                    <button className="sample full" onClick={() => runSample(sample)} disabled={busy}>
                      <div className="row row--between" style={{ marginBottom: 6 }}>
                        <h4>{sample.name}</h4>
                        <span className="tag">{sample.ecosystem}</span>
                      </div>
                      <p>{sample.description}</p>
                      <ul>
                        {sample.highlights.slice(0, 3).map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                      </ul>
                    </button>
                  </Tilt>
                ))}
                {!sampleData ? <span className="skeleton" style={{ height: 120 }} /> : null}
              </div>
            </div>
          </div>

          <div className="card card--pad">
            <div className="card__title" style={{ marginBottom: 10 }}>
              What gets accepted
            </div>
            <div className="kv">
              {(meta?.inputs ?? []).map((input) => (
                <div className="kv__row" key={input.kind}>
                  <dt className="mono">{input.files.join(", ")}</dt>
                  <dd>
                    {input.note}
                    <div style={{ marginTop: 4 }}>
                      <span className="tag">{input.ecosystem}</span>
                    </div>
                  </dd>
                </div>
              ))}
              {!meta ? <div className="skeleton" style={{ height: 90 }} /> : null}
            </div>
            <div className="source-banner mt-16">
              <FileUp size={13} />
              <span>
                {meta ? `${meta.limits.max_components} component ceiling` : "bounded parsing"} ·{" "}
                {meta ? `${meta.limits.scans_per_minute} scans/min` : "rate limited"}
              </span>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
