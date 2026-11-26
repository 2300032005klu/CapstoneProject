import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import DashboardLayout from "../layouts/DashboardLayout";
import StatusBadge from "../components/StatusBadge";
import { Icon, PageHeader, Notice, EmptyState } from "../components/UI";
import { listScans, deleteScan } from "../services/scanService";
import { formatDate, errorMessage, redact } from "../services/presentation";
function ScanHistory({ reportsOnly = false }) {
  const [scans, setScans] = useState([]), [loading, setLoading] = useState(true), [error, setError] = useState(""), [status, setStatus] = useState("All"), [query, setQuery] = useState(""), [busy, setBusy] = useState(null);
  const load = () => {
    setError("");
    setLoading(true);
    listScans().then((r) => setScans(r.data)).catch((e) => setError(errorMessage(e))).finally(() => setLoading(false));
  };
  useEffect(load, []);
  const remove = async (s) => {
    if (!window.confirm(`Delete \u201C${s.name}\u201D and its saved findings? This cannot be undone.`)) return;
    setBusy(s.id);
    try {
      await deleteScan(s.id);
      load();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(null);
    }
  };
  const filtered = scans.filter((s) => (reportsOnly ? s.status === "COMPLETED" : status === "All" || s.status === status) && `${s.name} ${s.target_url} ${s.id}`.toLowerCase().includes(query.toLowerCase()));
  return <DashboardLayout><PageHeader eyebrow="YOUR ASSESSMENTS" title={reportsOnly ? "Reports" : "Scan history"} description={reportsOnly ? "Choose a completed scan to open its HTML report or download a PDF." : "Revisit results, compare findings, and access your reports."} action={<Link className="btn-primary" to="/scans/new"><Icon name="plus" size={17} />New scan</Link>} />{error && <Notice error>{error} <button className="text-link" onClick={load}>Retry</button></Notice>}<section className="card"><div className="toolbar"><label><Icon name="search" size={16} /><input aria-label="Search scans" className="input-field" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search name, target, or ID" /></label>{!reportsOnly && <label>Status<select className="input-field" value={status} onChange={(e) => setStatus(e.target.value)}>{["All", "QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLED"].map((s) => <option key={s} value={s}>{s === "All" ? "All statuses" : s[0] + s.slice(1).toLowerCase()}</option>)}</select></label>}</div>{loading ? <div className="loading">Loading scans…</div> : !filtered.length ? <EmptyState title={reportsOnly ? "No completed scans match" : scans.length ? "No matching scans" : "No scans yet"}>{reportsOnly ? "Reports become available when an authorised scan completes." : "Start an authorised assessment to build your history."}</EmptyState> : <div className="table-scroll"><table><thead><tr><th>Scan / target</th><th>Created</th><th>Status</th><th>Findings</th><th>High / critical</th><th>Actions</th></tr></thead><tbody>{filtered.map((s) => <tr key={s.id}><td><Link className="table-title" to={`/scans/${s.id}`}>{s.name}</Link><span className="table-sub">#{s.id} · {redact(s.target_url)}</span></td><td>{formatDate(s.created_at)}</td><td><StatusBadge status={s.status} /></td><td>{s.findings_count}</td><td>{s.high_critical_count}</td><td><div className="spaced"><Link className="text-link" to={`/scans/${s.id}`}>{reportsOnly ? "Open results & reports" : "View results"}</Link>{!reportsOnly && <button className="icon-button" aria-label={`Delete ${s.name}`} disabled={s.status === "RUNNING" || busy === s.id} onClick={() => remove(s)}><Icon name="close" size={15} /></button>}</div></td></tr>)}</tbody></table></div>}<div className="table-end"><span>{filtered.length} scans shown</span><span>{reportsOnly ? "Only your completed scans are shown" : "Failed scans include interrupted assessments"}</span></div></section></DashboardLayout>;
}
export {
  ScanHistory as default
};
