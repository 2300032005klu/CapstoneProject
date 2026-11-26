import React, { useState, useEffect } from "react";
import { Link, useNavigate } from "react-router-dom";
import DashboardLayout from "../layouts/DashboardLayout";
import { Icon, PageHeader, Notice } from "../components/UI";
import { createScan, startScan, getTargetProfiles } from "../services/scanService";
import { errorMessage } from "../services/presentation";
const MODULES = [["xss", "Cross-site scripting", "Check reflected input in HTML contexts."], ["sqli", "SQL injection", "Validate reproducible database errors."], ["access", "Access control", "Compare fixed resources across two accounts."], ["headers", "Security headers", "Review browser protection headers."], ["ssl", "TLS certificates", "Check certificate trust and validity."], ["cookies", "Cookie security", "Review session cookie attributes."], ["info", "Information disclosure", "Check for exposed application details."], ["dirs", "Directory exposure", "Check a small set of sensitive paths."]];
function NewScan() {
  const navigate = useNavigate(), [form, setForm] = useState({ name: "", target_url: "", target_profile: "", max_depth: 2, request_timeout: 8, max_pages: 50, modules: MODULES.filter((m) => m[0] !== "access").map((m) => m[0]) }), [profiles, setProfiles] = useState([]), [error, setError] = useState(""), [submitting, setSubmitting] = useState(false), [createdId, setCreatedId] = useState(null);
  useEffect(() => {
    getTargetProfiles().then((r) => setProfiles(r.data)).catch((e) => setError(errorMessage(e)));
  }, []);
  const field = (key, value) => setForm((f) => ({ ...f, [key]: value }));
  const submit = async (e) => {
    e.preventDefault();
    setError("");
    if (!form.modules.length) {
      setError("Select at least one check.");
      return;
    }
    if (form.modules.includes("access") && !form.target_profile) {
      setError("Access-control checks need an operator-configured target profile.");
      return;
    }
    setSubmitting(true);
    let id = createdId;
    try {
      if (!id) {
        const r = await createScan({ ...form, target_profile: form.target_profile || null });
        id = r.data.id;
        setCreatedId(id);
      }
      await startScan(id);
      navigate(`/scans/${id}`);
    } catch (e2) {
      setError(errorMessage(e2));
    } finally {
      setSubmitting(false);
    }
  };
  return <DashboardLayout><PageHeader eyebrow="START AN ASSESSMENT" title="New scan" description="Choose your target and the checks you want to run." /><Notice>Only authorised isolated test targets are permitted.</Notice>{error && <Notice error>{error}{createdId && <> Scan #{createdId} was saved. <Link className="text-link" to={`/scans/${createdId}`}>Open saved scan</Link></>}</Notice>}<form className="scan-form-layout" onSubmit={submit}><div><section className="card form-section"><div className="card-header"><h2><span className="section-number">01</span>Your target</h2><Icon name="globe" size={19} /></div><div className="form-grid"><div><label className="label" htmlFor="scan-name">Scan name</label><input id="scan-name" className="input-field" required maxLength={200} disabled={!!createdId} value={form.name} onChange={(e) => field("name", e.target.value)} placeholder="e.g. Local application assessment" /></div><div><label className="label" htmlFor="target">Target URL</label><input id="target" className="input-field" type="url" required disabled={!!createdId} value={form.target_url} onChange={(e) => field("target_url", e.target.value)} placeholder="http://127.0.0.1:5010" /><Link className="text-link target-help" to="/demo">How does this work?</Link></div><div><label className="label" htmlFor="profile">Target session</label><select id="profile" className="input-field" value={form.target_profile} disabled={!!createdId} onChange={(e) => field("target_profile", e.target.value)}><option value="">Unauthenticated scan</option>{profiles.map((p) => <option key={p.name} value={p.name}>{p.name} · {p.origin}</option>)}</select><p className="help-text">Profiles are configured by your lab operator. Credentials stay on the server.</p></div></div></section><section className="card form-section"><div className="card-header"><div><h2><span className="section-number">02</span>Choose your checks</h2><p>Select the checks relevant to your assessment.</p></div><span className="pill">{form.modules.length} selected</span></div><div className="module-grid">{MODULES.map(([key, label, desc]) => <label key={key} className={`module-option ${form.modules.includes(key) ? "selected" : ""}`}><input type="checkbox" disabled={!!createdId} checked={form.modules.includes(key)} onChange={() => field("modules", form.modules.includes(key) ? form.modules.filter((m) => m !== key) : [...form.modules, key])} /><div><strong>{label}</strong><p>{desc}</p>{key === "access" && <p>Requires a two-account profile.</p>}</div></label>)}</div></section><details className="card form-section"><summary><strong className="text-sm">Crawl settings</strong><span className="help-text"> · sensible defaults are already selected</span></summary><div className="form-grid mt">{[["max_depth", "Maximum depth", 0, 5, 1], ["max_pages", "Maximum pages", 1, 200, 1], ["request_timeout", "Request timeout (seconds)", 1, 30, 0.5]].map(([key, label, min, max, step]) => <div key={key}><label className="label" htmlFor={key}>{label}</label><input id={key} required className="input-field" type="number" min={min} max={max} step={step} disabled={!!createdId} value={form[key]} onChange={(e) => field(key, Number(e.target.value))} /></div>)}</div></details></div><aside className="card summary-aside"><div className="eyebrow">READY WHEN YOU ARE</div><h3>Scan overview</h3><dl><dt>Target</dt><dd>{form.target_url || "Add your target URL"}</dd><dt>Session</dt><dd>{form.target_profile || "Unauthenticated"}</dd><dt>Selected checks</dt><dd>{form.modules.length} of {MODULES.length}</dd><dt>Crawl limit</dt><dd>{form.max_pages} pages · {form.max_depth} levels</dd></dl><hr style={{ borderColor: "var(--line)" }} /><ol className="step-list"><li><span>1</span>Validate target scope</li><li><span>2</span>Discover pages and run checks</li><li><span>3</span>Review findings and remediation</li></ol><button disabled={submitting} className="btn-primary"><Icon name="shield" size={17} />{submitting ? "Starting scan\u2026" : createdId ? "Start saved scan" : "Start scan"}</button><p className="help-text">You can follow progress and cancel from the next screen.</p></aside></form></DashboardLayout>;
}
export {
  NewScan as default
};
