import React from "react";
function Icon({ name = "shield", size = 20, ...props }) {
  const paths = {
    shield: <><path d="M12 3 4 6v6c0 5 8 9 8 9s8-4 8-9V6z" /><path d="m8 12 3 3 5-6" /></>,
    grid: <><rect x="3" y="3" width="7" height="7" rx="1.5" /><rect x="14" y="3" width="7" height="7" rx="1.5" /><rect x="3" y="14" width="7" height="7" rx="1.5" /><rect x="14" y="14" width="7" height="7" rx="1.5" /></>,
    users: <><path d="M16 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" /><circle cx="10" cy="7" r="4" /><path d="M20 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75" /></>,
    plus: <path d="M12 5v14M5 12h14" />,
    history: <><path d="M3 11a9 9 0 1 1 3 8M3 4v7h7" /><path d="M12 7v5l3 2" /></>,
    chart: <path d="M4 3v17h17M8 16v-5m5 5V6m5 10V9" />,
    settings: <><path d="M4 7h16M4 17h16" /><circle cx="9" cy="7" r="3" /><circle cx="16" cy="17" r="3" /></>,
    arrow: <path d="M5 12h14m-5-5 5 5-5 5" />,
    check: <path d="m5 12 4 4L19 6" />,
    alert: <><path d="m12 3 10 18H2zM12 9v5M12 17h.01" /></>,
    file: <path d="M14 2H5v20h14V7zM14 2v6h5M8 12h8M8 16h6" />,
    globe: <><circle cx="12" cy="12" r="9" /><ellipse cx="12" cy="12" rx="4" ry="9" /><path d="M3 12h18" /></>,
    logout: <path d="M9 4H4v16h5M9 12h12m-4-4 4 4-4 4" />,
    lock: <><rect x="5" y="10" width="14" height="11" rx="2" /><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3" /></>,
    menu: <path d="M4 6h16M4 12h16M4 18h16" />,
    close: <path d="m6 6 12 12M6 18 18 6" />,
    search: <><circle cx="10" cy="10" r="6" /><path d="m15 15 6 6" /></>,
    help: <><circle cx="12" cy="12" r="9" /><path d="M9 9a3 3 0 0 1 6 0c0 2-3 2-3 5M12 17h.01" /></>,
    moon: <path d="M20.9 13A9 9 0 0 1 11 3.1 9 9 0 1 0 20.9 13Z" />,
    sun: <><circle cx="12" cy="12" r="4" /><path d="M12 2v2m0 16v2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M2 12h2m16 0h2M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42" /></>
  };
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" {...props}>{paths[name] || paths.shield}</svg>;
}
const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"];
function PageHeader({ eyebrow = "WORKSPACE", title, description, action }) {
  return <header className="page-heading"><div><div className="eyebrow">{eyebrow}</div><h1>{title}</h1><p>{description}</p></div>{action}</header>;
}
function Notice({ children, error = false }) {
  return <div className={`notice ${error ? "notice-error" : ""}`} role={error ? "alert" : "status"}><Icon name={error ? "alert" : "shield"} size={19} /><div>{children}</div></div>;
}
function EmptyState({ title, children, icon = "search" }) {
  return <div className="empty-state"><span className="empty-icon"><Icon name={icon} size={26} /></span><h3>{title}</h3><p>{children}</p></div>;
}
function Stats({ items }) {
  return <div className="stats-grid">{items.map(([label, value, icon]) => <div className="stat-card" key={label}><span className="stat-icon"><Icon name={icon || "chart"} /></span><span className="stat-label">{label}</span><strong>{value ?? "\u2014"}</strong></div>)}</div>;
}
function SeveritySummary({ counts }) {
  return <div className="severity-grid">{SEVERITIES.map((s) => <div className={`severity-tile sev-${s.toLowerCase()}`} key={s}><span><i />{s}</span><strong>{counts[s] || 0}</strong></div>)}</div>;
}
export {
  EmptyState,
  Icon,
  Notice,
  PageHeader,
  SEVERITIES,
  SeveritySummary,
  Stats
};
