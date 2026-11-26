import React, { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import DashboardLayout from "../layouts/DashboardLayout";
import StatusBadge from "../components/StatusBadge";
import SeverityBadge from "../components/SeverityBadge";
import { Icon, PageHeader, Notice, EmptyState, Stats, SeveritySummary, SEVERITIES } from "../components/UI";
import { cancelScan, startScan, getScan, getScanLogs, listVulnerabilities, getReport } from "../services/scanService";
import { errorMessage, formatDate, redact, filterFindings } from "../services/presentation";
import { pdfDownload, saveDownload } from "../services/reportDownload";
import { useTheme } from "../context/ThemeContext";
function FindingDialog({ finding, onClose }) {
  const ref = useRef(null);
  useEffect(() => {
    // Removing the dialog from the DOM closes it. Avoid a synthetic close event
    // during React StrictMode's effect replay, which would dismiss the new modal.
    if (!ref.current.open) ref.current.showModal();
  }, []);
  return <dialog ref={ref} className="dialog" aria-labelledby="finding-title" onClose={onClose} onClick={(e) => {
    if (e.target === ref.current) ref.current.close();
  }}><div className="dialog-header"><div><div className="eyebrow">FINDING DETAILS</div><h2 id="finding-title">{finding.title}</h2></div><button autoFocus className="icon-button" aria-label="Close finding" onClick={() => ref.current.close()}><Icon name="close" /></button></div><div className="spaced"><SeverityBadge severity={finding.severity} /><span className="pill">{finding.confidence} confidence</span><span className="pill">{finding.status}</span></div><section className="detail-section"><h3>AFFECTED URL</h3><p className="mono">{redact(finding.url)}</p></section><div className="form-grid">{[["Method", finding.method], ["Parameter / resource", finding.parameter || "URL resource"], ["Scanner module", finding.scanner_module], ["Vulnerability type", finding.type]].map(([label, value]) => <section className="detail-section" key={label}><h3>{label.toUpperCase()}</h3><p>{redact(value || "\u2014")}</p></section>)}</div>{["description", "impact", "evidence", "remediation"].map((key) => <section key={key} className={`detail-section ${key === "remediation" ? "remediation" : ""}`}><h3>{{ description: "DESCRIPTION", impact: "POTENTIAL IMPACT", evidence: "OBSERVED EVIDENCE", remediation: "HOW TO REMEDIATE" }[key]}</h3>{key === "evidence" ? <pre className="detail-evidence">{redact(finding[key])}</pre> : <p>{redact(finding[key])}</p>}</section>)}{finding.references && <section className="detail-section"><h3>REFERENCES</h3><p>{redact(finding.references)}</p></section>}</dialog>;
}
function ScanDetails() {
  const { theme } = useTheme();
  const { id } = useParams(), [scan, setScan] = useState(null), [findings, setFindings] = useState([]), [logs, setLogs] = useState([]), [error, setError] = useState(""), [busy, setBusy] = useState(""), [selected, setSelected] = useState(null), [severity, setSeverity] = useState("All"), [type, setType] = useState("All"), [retry, setRetry] = useState(0), [reportHtml, setReportHtml] = useState("");
  useEffect(() => {
    let stopped = false, timer;
    setScan(null);
    setError("");
    const poll = async () => {
      try {
        const [s, f, l] = await Promise.all([getScan(id), listVulnerabilities(id), getScanLogs(id)]);
        if (stopped) return;
        setScan(s.data);
        setFindings(f.data);
        setLogs(l.data);
        if (["QUEUED", "RUNNING"].includes(s.data.status)) timer = setTimeout(poll, 2e3);
      } catch (e) {
        if (!stopped) setError(errorMessage(e));
      }
    };
    poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [id, retry]);
  useEffect(() => {
    setReportHtml("");
    setSelected(null);
  }, [id]);
  const reportRequest = useRef(0);
  useEffect(() => () => { reportRequest.current += 1; }, [id]);
  const action = async (name) => {
    setBusy(name);
    setError("");
    try {
      if (name === "cancel") await cancelScan(id);
      else await startScan(id);
      setRetry((n) => n + 1);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy("");
    }
  };
  const report = async (format) => {
    const requestId = ++reportRequest.current;
    setBusy(format);
    setError("");
    try {
      const response = await getReport(id, format, theme);
      if (requestId !== reportRequest.current) return;
      if (format === "html") setReportHtml(await response.data.text());
      else {
        const download = await pdfDownload(response, id);
        if (requestId !== reportRequest.current) { URL.revokeObjectURL(download.url); return; }
        saveDownload(download);
      }
    } catch (e) {
      if (e.response?.data instanceof Blob) {
        try {
          e.response.data = JSON.parse(await e.response.data.text());
        } catch {
        }
      }
      setError(errorMessage(e, "Could not retrieve report. Please retry."));
    } finally {
      setBusy("");
    }
  };
  const counts = findings.reduce((a, f) => ({ ...a, [f.severity]: (a[f.severity] || 0) + 1 }), {}), filtered = filterFindings(findings, severity, type);
  const scanProgress = Math.min(100, Math.max(0, scan?.progress_percent ?? 0));
  return <DashboardLayout>{error && <Notice error>{error} <button className="text-link" onClick={() => setRetry((n) => n + 1)}>Refresh</button></Notice>}{!scan ? !error && <div className="loading">Loading scan…</div> : <><Link className="text-link mb" to="/scans">← Scan history</Link><PageHeader eyebrow={`ASSESSMENT / SCAN #${scan.id}`} title={scan.name} description={redact(scan.target_url)} action={<div className="spaced">{["QUEUED", "RUNNING"].includes(scan.status) && <button className="btn-secondary" disabled={!!busy} onClick={() => action("cancel")}>Cancel scan</button>}{scan.status === "QUEUED" && <button className="btn-primary" disabled={!!busy} onClick={() => action("start")}>Start scan</button>}{scan.status === "COMPLETED" && <><button className="btn-secondary" disabled={!!busy} onClick={() => report("html")}><Icon name="file" size={16} />{busy === "html" ? "Loading\u2026" : "View HTML"}</button><button className="btn-primary" disabled={!!busy} onClick={() => report("pdf")}><Icon name="file" size={16} />{busy === "pdf" ? "Preparing\u2026" : "Download PDF"}</button></>}</div>} /><div className="scan-meta"><StatusBadge status={scan.status} /><span>Started <strong>{formatDate(scan.started_at)}</strong></span><span>Finished <strong>{scan.finished_at ? formatDate(scan.finished_at) : "\u2014"}</strong></span><span>Profile <strong>{scan.target_profile || "Unauthenticated"}</strong></span></div>{scan.error_message && <Notice error>{redact(scan.error_message)}</Notice>}{scan.status === "CANCELLED" && <Notice>Scan cancelled. Any saved findings are shown below; coverage is incomplete.</Notice>}{scan.status === "RUNNING" && <section className="card scan-progress-card" aria-label="Scan progress"><div className="scan-progress-heading"><div><span className="eyebrow">SCAN IN PROGRESS</span><h2>{scan.phase}</h2><p>Hi! I'm checking your authorised target. Hang tight while I work.</p></div><StatusBadge status="RUNNING" /></div><div className="scan-animation" aria-hidden="true"><div className="scan-speech">Working on it!</div><div className="scan-runway"><span className="scan-bot-runner"><svg className="scan-bot" viewBox="0 0 56 64"><path d="M28 12V7m0 0a2 2 0 1 0 0-4 2 2 0 0 0 0 4Z" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" /><rect x="11" y="13" width="34" height="27" rx="10" fill="var(--color-accent-soft)" stroke="currentColor" strokeWidth="2" /><circle cx="21" cy="25" r="2" fill="currentColor" /><circle cx="35" cy="25" r="2" fill="currentColor" /><path d="M22 33h12M15 44l-6 5m32-5 6-7m-26 7-4 10m17-10 7 9" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" /><rect x="17" y="39" width="22" height="13" rx="5" fill="var(--color-card)" stroke="currentColor" strokeWidth="2" /></svg></span></div></div><div className="scan-progress-meta"><span>Overall progress</span><strong>{scanProgress}%</strong></div><div className="scan-progress-meter" role="progressbar" aria-label="Overall scan progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={scanProgress}><span style={{ width: `${scanProgress}%` }} /></div><p className="scan-progress-footnote">The animation loops every 7 seconds. Your scan continues until all selected checks are complete.</p></section>}{/* Existing scan details and findings continue below. */}<Stats items={[["Pages discovered", scan.pages_discovered, "globe"], ["Forms discovered", scan.forms_discovered, "grid"], ["Requests performed", scan.requests_sent, "history"], ["Findings", scan.findings_count, "shield"]]} /><SeveritySummary counts={counts} /><section className="card mb"><div className="card-header"><div><h2>Findings</h2><p>Review the evidence and recommended fixes for each finding.</p></div><span className="pill">{filtered.length} of {findings.length}</span></div><div className="toolbar"><label>Severity<select className="input-field" value={severity} onChange={(e) => setSeverity(e.target.value)}>{["All", ...SEVERITIES].map((s) => <option key={s}>{s}</option>)}</select></label><label>Vulnerability type<select className="input-field" value={type} onChange={(e) => setType(e.target.value)}>{["All", ...new Set(findings.map((f) => f.type))].map((t) => <option key={t}>{t}</option>)}</select></label></div>{filtered.length ? <div className="table-scroll"><table><thead><tr><th>Vulnerability / URL</th><th>Parameter / resource</th><th>Method</th><th>Severity</th><th>Validation</th><th>Action</th></tr></thead><tbody>{filtered.map((f) => <tr key={f.id}><td><span className="table-title">{f.title}</span><span className="table-sub" title={redact(f.url)}>{redact(f.url)}</span></td><td>{redact(f.parameter || "URL resource")}</td><td className="mono">{f.method || "\u2014"}</td><td><SeverityBadge severity={f.severity} /></td><td>{f.confidence}<span className="table-sub">{f.status}</span></td><td><button className="text-link" onClick={() => setSelected(f)}>Details <Icon name="arrow" size={14} /></button></td></tr>)}</tbody></table></div> : <EmptyState title={findings.length ? "No matching findings" : scan.status === "COMPLETED" ? "No findings in the executed checks" : "No findings saved yet"}>{findings.length ? "Try a different filter." : scan.status === "COMPLETED" ? "This does not guarantee the application is free of vulnerabilities." : "The scan may still be running, queued, or incomplete."}</EmptyState>}</section>{reportHtml && <section className="card mb"><div className="card-header"><h2>HTML report</h2><button className="btn-secondary" onClick={() => setReportHtml("")}>Close preview</button></div><iframe title="HTML scan report" sandbox="" srcDoc={reportHtml} style={{ width: "100%", height: 620, border: "1px solid var(--line)", borderRadius: 8 }} /></section>}<details className="card"><summary><strong className="text-sm">Activity log</strong><span className="help-text"> · {logs.length} entries</span></summary><div className="scan-log mt">{logs.length ? logs.map((l, i) => <div key={i}><time>{formatDate(l.created_at)}</time>[{l.level}] {redact(l.message)}</div>) : "No activity recorded yet."}</div></details>{selected && <FindingDialog finding={selected} onClose={() => setSelected(null)} />}</>}</DashboardLayout>;
}
export {
  ScanDetails as default
};
