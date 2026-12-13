import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import {
  Activity,
  Boxes,
  ChevronRight,
  LayoutDashboard,
  Menu,
  ScanLine,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";
import { cx } from "../lib/format";

const NAV = [
  { to: "/app", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/app/scan", label: "New scan", icon: ScanLine },
  { to: "/app/scans", label: "Scans", icon: Boxes },
  { to: "/app/selfguard", label: "SELF-GUARD", icon: ShieldCheck, group: "assurance" },
  { to: "/app/about", label: "About & limits", icon: Activity },
];

const TITLES: Record<string, string> = {
  "/app": "Overview",
  "/app/scan": "New scan",
  "/app/scans": "Scan history",
  "/app/selfguard": "SELF-GUARD",
  "/app/about": "About & limits",
};

export function Shell() {
  const [open, setOpen] = useState(false);
  const location = useLocation();
  const navigate = useNavigate();

  useEffect(() => {
    setOpen(false);
  }, [location.pathname]);

  const title = TITLES[location.pathname] ?? (location.pathname.startsWith("/app/scans/") ? "Scan detail" : "Workspace");

  return (
    <div className="shell">
      {open ? <div className="scrim" onClick={() => setOpen(false)} /> : null}

      <aside className={cx("sidebar", open && "is-open")} aria-label="Main navigation">
        <div className="sidebar__head">
          <NavLink to="/" className="brand" onClick={() => setOpen(false)}>
            <span className="brand__mark" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round">
                <path d="M4 7h16M4 12h11M4 17h16" />
              </svg>
            </span>
            <span className="brand__text">
              <span className="brand__name">CHAINTRACE</span>
              <span className="brand__tag">supply-chain risk</span>
            </span>
          </NavLink>
          <button className="icon-btn mobile-toggle" onClick={() => setOpen(false)} aria-label="Close navigation">
            <X />
          </button>
        </div>

        <nav className="navlist">
          <div className="navgroup">Workspace</div>
          {NAV.slice(0, 3).map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) => cx("navitem", isActive && "is-active")}
            >
              <item.icon aria-hidden="true" />
              {item.label}
            </NavLink>
          ))}

          <div className="navgroup">Assurance</div>
          {NAV.slice(3).map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) => cx("navitem", isActive && "is-active")}
            >
              <item.icon aria-hidden="true" />
              {item.label}
            </NavLink>
          ))}

          <div className="navgroup">Reference</div>
          <a className="navitem" href="https://osv.dev" target="_blank" rel="noreferrer noopener">
            <Sparkles aria-hidden="true" />
            OSV advisories
          </a>
        </nav>

        <div className="sidebar__foot">
          <b>Evidence first</b>
          Every finding links to its advisory, its version evidence and the rule that scored it. A clean scan is not proof of safety.
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <button className="icon-btn mobile-toggle" onClick={() => setOpen(true)} aria-label="Open navigation">
            <Menu />
          </button>
          <div className="topbar__crumb">
            <span>Workspace</span>
            <ChevronRight size={13} aria-hidden="true" />
            <strong>{title}</strong>
          </div>
          <div className="topbar__spacer" />
          <span className="chip chip--dot" style={{ color: "var(--teal)" }} title="Advisory data source">
            OSV live
          </span>
          <button className="btn btn--primary btn--sm" onClick={() => navigate("/app/scan")}>
            <ScanLine />
            New scan
          </button>
        </header>

        <main className="content">
          <Outlet />
        </main>

        <footer className="site-foot" aria-label="Colophon">
          <p className="site-foot__credit">
            <span className="site-foot__label">Designed &amp; built by</span>
            <span className="owner-sign">RANA PRIKESHAT</span>
          </p>
          <p className="site-foot__meta">
            <span>CHAINTRACE v1.1.0</span>
            <span aria-hidden="true">·</span>
            <span>FastAPI · React · OSV</span>
            <span aria-hidden="true">·</span>
            <span>MIT licensed</span>
            <span aria-hidden="true">·</span>
            <span>{new Date().getFullYear()}</span>
          </p>
        </footer>
      </div>
    </div>
  );
}
