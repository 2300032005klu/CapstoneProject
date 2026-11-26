import React from "react";
import DashboardLayout from "../layouts/DashboardLayout";
import { useAuth } from "../context/AuthContext";
import { PageHeader, Notice, Icon } from "../components/UI";
import { formatDate } from "../services/presentation";
function Settings() {
  const { user } = useAuth();
  return <DashboardLayout><PageHeader eyebrow="WORKSPACE PREFERENCES" title="Settings" description="Your account and testing environment." /><div className="overview-grid"><section className="card"><div className="card-header"><h2>Your account</h2><Icon name="shield" /></div><div className="form-grid">{[["Full name", user?.name], ["Email", user?.email], ["Member since", formatDate(user?.created_at)]].map(([label, value]) => <section className="detail-section" key={label}><h3>{label}</h3><p>{value}</p></section>)}</div></section><section className="card"><h2>About Web Vulnerability Scanner</h2><p className="section-copy mt">A workspace for controlled security assessments, clear evidence and practical remediation.</p><div className="spaced mt"><span className="pill">XSS</span><span className="pill">Injection</span><span className="pill">Access control</span></div></section></div><Notice>Only authorised isolated test targets are permitted. Target scope and session profiles are managed by your lab operator and cannot be overridden here.</Notice><section className="card"><h2>Understanding your results</h2><p className="section-copy mt">Findings include evidence, severity, confidence, and remediation. A completed scan covers only its selected checks. No findings does not mean an application is secure. Failed or cancelled scans have incomplete coverage; any saved findings remain available in scan history.</p></section></DashboardLayout>;
}
export {
  Settings as default
};
