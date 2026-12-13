import { useEffect } from "react";
import { BrowserRouter, Link, Route, Routes, useLocation } from "react-router-dom";
import { Shell } from "./components/Shell";
import { ToastProvider } from "./components/ui";
import { LandingPage } from "./pages/Landing";
import { Overview } from "./pages/Overview";
import { NewScan } from "./pages/NewScan";
import { Scans } from "./pages/Scans";
import { ScanDetail } from "./pages/ScanDetail";
import { SelfGuard } from "./pages/SelfGuard";
import { About } from "./pages/About";
import { AdminPage } from "./pages/Admin";

function ScrollToTop() {
  const location = useLocation();
  useEffect(() => {
    window.scrollTo({ top: 0, behavior: "auto" });
  }, [location.pathname]);
  return null;
}

function NotFound() {
  return (
    <div className="landing" style={{ alignItems: "center", justifyContent: "center" }}>
      <div className="bg-scene" aria-hidden="true">
        <div className="orb orb--teal" />
        <div className="grid-floor" />
      </div>
      <div className="section center" style={{ maxWidth: 520 }}>
        <span className="kicker">404</span>
        <h1 className="section__title">That route left no trace</h1>
        <p className="section__lead">The page you asked for does not exist in CHAINTRACE.</p>
        <div className="row gap-10 mt-24" style={{ justifyContent: "center" }}>
          <Link to="/app" className="btn btn--primary">
            Open console
          </Link>
          <Link to="/" className="btn btn--ghost">
            Back to landing
          </Link>
        </div>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <BrowserRouter>
        <ScrollToTop />
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/app" element={<Shell />}>
            <Route index element={<Overview />} />
            <Route path="scan" element={<NewScan />} />
            <Route path="scans" element={<Scans />} />
            <Route path="scans/:id" element={<ScanDetail />} />
            <Route path="selfguard" element={<SelfGuard />} />
            <Route path="about" element={<About />} />
          </Route>
          <Route path="/admin" element={<AdminPage />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </BrowserRouter>
    </ToastProvider>
  );
}
