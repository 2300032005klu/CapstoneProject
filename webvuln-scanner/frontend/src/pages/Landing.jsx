import React from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { Icon } from "../components/UI";

const FEATURES = [
  {
    icon: "search",
    title: "Know what was checked",
    description: "See scan phases, pages, forms, and coverage as an assessment runs.",
  },
  {
    icon: "file",
    title: "Evidence you can review",
    description: "Understand each finding with observed evidence, severity, and confidence.",
  },
  {
    icon: "check",
    title: "Practical next steps",
    description: "Use clear remediation guidance to plan improvements after each scan.",
  },
];

const STEPS = [
  ["01", "Set the scope", "Choose an operator-approved target and the checks you need."],
  ["02", "Run a scan", "Follow real progress while the scanner assesses the selected scope."],
  ["03", "Review and improve", "Explore evidence and recommendations in your saved results."],
];

export default function Landing() {
  const { user } = useAuth();
  const workspacePath = user?.role === "admin" ? "/admin" : "/dashboard";

  return (
    <main className="landing-page">
      <header className="landing-nav">
        <Link className="landing-brand" to="/" aria-label="Web Vulnerability Scanner home">
          <span className="landing-brand-mark"><Icon name="shield" size={21} /></span>
          <span>WEB VULNERABILITY <strong>SCANNER</strong></span>
        </Link>
        <nav className="landing-nav-links" aria-label="Main navigation">
          <a href="#features">Features</a>
          <a href="#how-it-works">How it works</a>
          <a href="#scope">Safe by design</a>
        </nav>
        <div className="landing-nav-actions">
          {user ? (
            <Link className="landing-button landing-button-small" to={workspacePath}>Open workspace <Icon name="arrow" size={15} /></Link>
          ) : (
            <>
              <Link className="landing-signin" to="/login">Sign in</Link>
              <Link className="landing-button landing-button-small" to="/register">Get started <Icon name="arrow" size={15} /></Link>
            </>
          )}
        </div>
      </header>

      <section className="landing-hero" aria-labelledby="landing-title">
        <div className="landing-hero-copy">
          <div className="landing-kicker"><span /> BUILT FOR AUTHORISED SECURITY TESTING</div>
          <h1 id="landing-title">See risk clearly.<br /><span>Fix it confidently.</span></h1>
          <p className="landing-hero-description">
            Assess approved web applications, review evidence-backed findings, and get practical
            remediation guidance in one focused workspace.
          </p>
          <div className="landing-hero-actions">
            <Link className="landing-button" to={user ? workspacePath : "/register"}>
              {user ? "Open your workspace" : "Create your workspace"} <Icon name="arrow" size={17} />
            </Link>
            <a className="landing-secondary-link" href="#how-it-works">Explore how it works <Icon name="arrow" size={16} /></a>
          </div>
          <div className="landing-trust-line"><Icon name="lock" size={15} /> Operator-configured scope. Your scans stay controlled.</div>
        </div>

        <div className="landing-visual" aria-hidden="true">
          <div className="landing-orbit landing-orbit-one" />
          <div className="landing-orbit landing-orbit-two" />
          <div className="landing-visual-grid" />
          <div className="landing-shield">
            <svg viewBox="0 0 220 250" role="img" aria-label="Shield and lock illustration">
              <defs>
                <linearGradient id="landingShieldFill" x1="0" x2="1" y1="0" y2="1">
                  <stop offset="0" stopColor="#b8f34a" />
                  <stop offset="1" stopColor="#4a8f22" />
                </linearGradient>
              </defs>
              <path d="M110 12 194 43v72c0 59-38 98-84 123-46-25-84-64-84-123V43z" fill="#152018" stroke="#1b2b1d" strokeWidth="9" />
              <path d="M110 26 181 52v63c0 49-30 82-71 106-41-24-71-57-71-106V52z" fill="url(#landingShieldFill)" stroke="#d3ff80" strokeWidth="4" />
              <path d="M86 111V92a24 24 0 0 1 48 0v19" fill="none" stroke="#172216" strokeLinecap="round" strokeWidth="11" />
              <rect x="69" y="106" width="82" height="70" rx="18" fill="#101810" stroke="#d8ff8a" strokeWidth="4" />
              <circle cx="110" cy="137" r="8" fill="#b9f34a" />
              <path d="M110 144v13" stroke="#b9f34a" strokeLinecap="round" strokeWidth="6" />
            </svg>
          </div>
          <div className="landing-scan-card">
            <div className="landing-scan-card-top"><span className="landing-live-dot" /> SCOPE CONTROL</div>
            <strong>Authorised targets only</strong>
            <div className="landing-scope-row"><span><Icon name="check" size={14} /> Target validation</span><b>ON</b></div>
            <div className="landing-scope-row"><span><Icon name="check" size={14} /> Evidence review</span><b>READY</b></div>
          </div>
          <div className="landing-visual-caption"><span>01</span> CONTROLLED. EVIDENCE-LED. ACTIONABLE.</div>
        </div>
      </section>

      <section className="landing-feature-section" id="features" aria-labelledby="features-title">
        <div className="landing-section-heading">
          <span className="landing-kicker"><span /> A CLEARER SECURITY WORKFLOW</span>
          <h2 id="features-title">From assessment to action.</h2>
          <p>Useful security insight without the noise.</p>
        </div>
        <div className="landing-feature-grid">
          {FEATURES.map((feature, index) => (
            <article className="landing-feature-card" key={feature.title}>
              <span className="landing-feature-icon"><Icon name={feature.icon} size={20} /></span>
              <span className="landing-feature-number">0{index + 1}</span>
              <h3>{feature.title}</h3>
              <p>{feature.description}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="landing-process-section" id="how-it-works" aria-labelledby="process-title">
        <div className="landing-section-heading">
          <span className="landing-kicker"><span /> SIMPLE BY DESIGN</span>
          <h2 id="process-title">A workflow you can follow.</h2>
        </div>
        <div className="landing-steps">
          {STEPS.map(([number, title, description]) => (
            <article className="landing-step" key={number}>
              <span>{number}</span>
              <h3>{title}</h3>
              <p>{description}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="landing-scope-section" id="scope" aria-labelledby="scope-title">
        <div className="landing-scope-icon"><Icon name="shield" size={24} /></div>
        <div>
          <span className="landing-kicker"><span /> RESPONSIBLE TESTING</span>
          <h2 id="scope-title">Security starts with permission.</h2>
          <p>Scanning is restricted to authorised targets configured for your environment. Findings include evidence to help you assess and address risk responsibly.</p>
        </div>
        <Link className="landing-button" to={user ? workspacePath : "/register"}>
          {user ? "Open your workspace" : "Explore the workspace"} <Icon name="arrow" size={16} />
        </Link>
      </section>

      <footer className="landing-footer">
        <Link className="landing-brand" to="/">
          <span className="landing-brand-mark"><Icon name="shield" size={18} /></span>
          <span>WEB VULNERABILITY <strong>SCANNER</strong></span>
        </Link>
        <span>Evidence before assumptions. Authorised testing only.</span>
      </footer>
    </main>
  );
}
