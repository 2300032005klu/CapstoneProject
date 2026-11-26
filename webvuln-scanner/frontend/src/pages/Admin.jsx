import React, { useEffect, useState } from "react";
import AdminLayout from "../layouts/AdminLayout";
import { Icon, Notice, PageHeader, Stats, EmptyState } from "../components/UI";
import StatusBadge from "../components/StatusBadge";
import { errorMessage, formatDate } from "../services/presentation";
import { useTheme } from "../context/ThemeContext";
import {
  getAdminSummary,
  listAdminUsers,
  createAdminUser,
  updateAdminUser,
  deleteAdminUser,
  listAdminScans,
  cancelAdminScan,
  deleteAdminScan,
  getAdminScanDetails,
  getAdminReport,
  getAdminAnalytics,
  getAdminHealth,
  getAdminTargetProfiles,
  listAdminTargetRejections,
  listAdminContactRequests,
  replyToContactRequest,
} from "../services/scanService";

export default function Admin() {
  const { theme } = useTheme();
  const [tab, setTab] = useState("overview");
  const [summary, setSummary] = useState(null);
  const [users, setUsers] = useState([]);
  const [usersLoading, setUsersLoading] = useState(false);
  const [scans, setScans] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [health, setHealth] = useState(null);
  const [targetProfiles, setTargetProfiles] = useState(null);
  const [rejections, setRejections] = useState([]);
  const [contactRequests, setContactRequests] = useState([]);
  const [replyDrafts, setReplyDrafts] = useState({});
  const [selectedScan, setSelectedScan] = useState(null);
  const [scanFilters, setScanFilters] = useState({ username: "", target: "", status: "", date: "", severity: "" });
  const [search, setSearch] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState("");
  const [creating, setCreating] = useState(false);
  const [form, setForm] = useState({ name: "", email: "", password: "", role: "user", is_active: true });

  const load = async () => {
    setError("");
    try {
      const [summaryResponse, scansResponse] = await Promise.all([
        getAdminSummary(),
        listAdminScans(Object.fromEntries(Object.entries(scanFilters).filter(([, value]) => value))),
      ]);
      setSummary(summaryResponse.data);
      setScans(scansResponse.data);
    } catch (exception) {
      setError(errorMessage(exception, "Could not load the administration workspace."));
    }
  };

  useEffect(() => {
    load();
  }, []);

  const loadUsers = async (term = search) => {
    setUsersLoading(true);
    try {
      const response = await listAdminUsers(term);
      setUsers(response.data);
    } catch (exception) {
      setError(errorMessage(exception, "Could not load registered users."));
    } finally {
      setUsersLoading(false);
    }
  };

  useEffect(() => {
    const timer = setTimeout(() => {
      loadUsers(search);
    }, 250);
    return () => clearTimeout(timer);
  }, [search]);

  useEffect(() => {
    const timer = setTimeout(() => {
      listAdminScans(Object.fromEntries(Object.entries(scanFilters).filter(([, value]) => value)))
        .then((response) => setScans(response.data))
        .catch((exception) => setError(errorMessage(exception, "Could not load scan monitoring data.")));
    }, 250);
    return () => clearTimeout(timer);
  }, [scanFilters]);

  useEffect(() => {
    if (tab === "analytics" && !analytics) {
      getAdminAnalytics().then((response) => setAnalytics(response.data)).catch((exception) => setError(errorMessage(exception)));
    }
    if (tab === "health" && !health) {
      getAdminHealth().then((response) => setHealth(response.data)).catch((exception) => setError(errorMessage(exception)));
    }
    if (tab === "targets" && !targetProfiles) {
      Promise.all([getAdminTargetProfiles(), listAdminTargetRejections()])
        .then(([profilesResponse, rejectionsResponse]) => {
          setTargetProfiles(profilesResponse.data);
          setRejections(rejectionsResponse.data);
        })
        .catch((exception) => setError(errorMessage(exception)));
    }
    if (tab === "contact") {
      listAdminContactRequests()
        .then((response) => setContactRequests(response.data))
        .catch((exception) => setError(errorMessage(exception, "Could not load contact requests.")));
    }
  }, [tab, analytics, health, targetProfiles]);

  const createUser = async (event) => {
    event.preventDefault();
    setBusy("create");
    setError("");
    try {
      await createAdminUser(form);
      setCreating(false);
      setForm({ name: "", email: "", password: "", role: "user", is_active: true });
      await Promise.all([load(), loadUsers()]);
    } catch (exception) {
      setError(errorMessage(exception, "Could not create the user."));
    } finally {
      setBusy("");
    }
  };

  const toggleUser = async (user) => {
    setBusy(`user-${user.id}`);
    setError("");
    try {
      await updateAdminUser(user.id, { is_active: !user.is_active });
      await Promise.all([load(), loadUsers()]);
    } catch (exception) {
      setError(errorMessage(exception));
    } finally {
      setBusy("");
    }
  };

  const changeRole = async (user, role) => {
    setBusy(`user-${user.id}`);
    setError("");
    try {
      await updateAdminUser(user.id, { role });
      await Promise.all([load(), loadUsers()]);
    } catch (exception) {
      setError(errorMessage(exception));
    } finally {
      setBusy("");
    }
  };

  const resetPassword = async (user) => {
    const password = window.prompt(`Enter a new password for ${user.email}`);
    if (!password) return;
    setBusy(`user-${user.id}`);
    setError("");
    try {
      await updateAdminUser(user.id, { password });
      setError("");
      window.alert("Password updated.");
      await Promise.all([load(), loadUsers()]);
    } catch (exception) {
      setError(errorMessage(exception, "Could not reset the password."));
    } finally {
      setBusy("");
    }
  };

  const removeUser = async (user) => {
    if (!window.confirm(`Delete ${user.email} and all of their scans?`)) return;
    setBusy(`user-${user.id}`);
    setError("");
    try {
      await deleteAdminUser(user.id);
      await Promise.all([load(), loadUsers()]);
    } catch (exception) {
      setError(errorMessage(exception));
    } finally {
      setBusy("");
    }
  };

  const cancelScan = async (scan) => {
    setBusy(`scan-${scan.id}`);
    setError("");
    try {
      await cancelAdminScan(scan.id);
      await load();
    } catch (exception) {
      setError(errorMessage(exception));
    } finally {
      setBusy("");
    }
  };

  const removeScan = async (scan) => {
    if (!window.confirm(`Delete scan #${scan.id}?`)) return;
    setBusy(`scan-${scan.id}`);
    setError("");
    try {
      await deleteAdminScan(scan.id);
      await load();
    } catch (exception) {
      setError(errorMessage(exception));
    } finally {
      setBusy("");
    }
  };

  const inspectScan = async (scan) => {
    setBusy(`details-${scan.id}`);
    setError("");
    try {
      const response = await getAdminScanDetails(scan.id);
      setSelectedScan(response.data);
    } catch (exception) {
      setError(errorMessage(exception, "Could not load scan details."));
    } finally {
      setBusy("");
    }
  };

  const openAdminReport = async (format) => {
    if (!selectedScan) return;
    setBusy(`report-${format}`);
    setError("");
    let objectUrl;
    try {
      const response = await getAdminReport(selectedScan.id, format, theme);
      const blob = format === "pdf" ? response.data : new Blob([response.data], { type: "text/html" });
      objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = `vulnerability-scan-${selectedScan.id}.${format}`;
      link.click();
    } catch (exception) {
      setError(errorMessage(exception, `Could not retrieve the ${format.toUpperCase()} report.`));
    } finally {
      if (objectUrl) window.setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
      setBusy("");
    }
  };

  const refreshHealth = async () => {
    setBusy("health");
    try {
      const response = await getAdminHealth();
      setHealth(response.data);
    } catch (exception) {
      setError(errorMessage(exception));
    } finally {
      setBusy("");
    }
  };

  const refreshTargets = async () => {
    setBusy("targets");
    try {
      const [profilesResponse, rejectionsResponse] = await Promise.all([
        getAdminTargetProfiles(),
        listAdminTargetRejections(),
      ]);
      setTargetProfiles(profilesResponse.data);
      setRejections(rejectionsResponse.data);
    } catch (exception) {
      setError(errorMessage(exception));
    } finally {
      setBusy("");
    }
  };

  const sendContactReply = async (request) => {
    setBusy(`contact-${request.id}`);
    setError("");
    try {
      const response = await replyToContactRequest(request.id, replyDrafts[request.id] ?? request.reply ?? "");
      setContactRequests((current) => current.map((item) => item.id === request.id ? response.data : item));
      setReplyDrafts((current) => ({ ...current, [request.id]: response.data.reply }));
    } catch (exception) {
      setError(errorMessage(exception, "Could not send the reply."));
    } finally {
      setBusy("");
    }
  };

  return (
    <AdminLayout activeSection={tab} onNavigate={setTab} userCount={users.length}>
      <PageHeader eyebrow="SYSTEM MANAGEMENT" title="Administration" description="Manage users and monitor scans, security findings, scanner health, and authorized lab scope." />
      {error && <Notice error>{error}</Notice>}
      {tab === "contact" && (
        <section className="card">
          <div className="card-header">
            <div><h2>Contact requests ({contactRequests.length})</h2><p>Review user queries and respond from the administration workspace.</p></div>
            <button className="btn-secondary" onClick={() => listAdminContactRequests().then((response) => setContactRequests(response.data)).catch((exception) => setError(errorMessage(exception)))}>Refresh</button>
          </div>
          {contactRequests.length === 0 ? <EmptyState title="No contact requests" /> : (
            <div className="contact-request-list">
              {contactRequests.map((request) => (
                <article className="contact-request" key={request.id}>
                  <div className="contact-request-heading">
                    <div><h3>{request.subject}</h3><time>{request.user_name} · {request.user_email} · {formatDate(request.created_at)}</time></div>
                    <span className={`pill ${request.status === "replied" ? "active-pill" : ""}`}>{request.status === "replied" ? "Replied" : "Open"}</span>
                  </div>
                  <p className="contact-request-message">{request.message}</p>
                  {request.reply && <div className="contact-reply"><strong>Current reply · {formatDate(request.replied_at)}</strong><p>{request.reply}</p></div>}
                  <label className="contact-reply-label">{request.reply ? "Update reply" : "Reply to user"}
                    <textarea className="input-field contact-message-input" rows={4} maxLength={5000} value={replyDrafts[request.id] ?? request.reply ?? ""} onChange={(event) => setReplyDrafts({ ...replyDrafts, [request.id]: event.target.value })} />
                  </label>
                  <button className="btn-primary" disabled={busy === `contact-${request.id}` || !(replyDrafts[request.id] ?? request.reply ?? "").trim()} onClick={() => sendContactReply(request)}>{busy === `contact-${request.id}` ? "Sending…" : request.reply ? "Update reply" : "Send reply"}</button>
                </article>
              ))}
            </div>
          )}
        </section>
      )}
      {tab === "overview" && summary && (
        <>
          <Stats items={[
            ["Total scans", summary.total_scans, "history"],
            ["Successful scans", summary.completed_scans, "shield"],
            ["Total vulnerabilities", summary.total_findings, "search"],
            ["Success rate", summary.success_rate == null ? "—" : `${(summary.success_rate * 100).toFixed(1)}%`, "chart"],
          ]} />
          <div className="overview-grid mt">
            <section className="card"><div className="card-header"><h2>Scan status</h2><Icon name="history" /></div><div className="admin-stat-grid">
              <div><strong>{summary.completed_scans}</strong><span>Successful</span></div>
              <div><strong>{summary.running_scans}</strong><span>Running</span></div>
              <div><strong>{summary.pending_scans}</strong><span>Pending</span></div>
              <div><strong>{summary.failed_scans}</strong><span>Failed</span></div>
              <div><strong>{summary.cancelled_scans}</strong><span>Cancelled / incomplete</span></div>
            </div></section>
            <section className="card"><div className="card-header"><h2>Finding severity</h2><Icon name="search" /></div><div className="admin-stat-grid">
              {["Critical", "High", "Medium", "Low"].map((severity) => <div key={severity}><strong>{summary.severity_distribution[severity]}</strong><span>{severity}</span></div>)}
            </div></section>
          </div>
          <section className="card mt">
            <div className="card-header"><div><h2>Recent scanning activity</h2><p>Latest scans across all accounts.</p></div><button className="btn-secondary" onClick={load}>Refresh</button></div>
            {summary.recent_activity.length === 0 ? <EmptyState title="No scan activity yet" /> : <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>Scan</th><th>Owner</th><th>Target</th><th>Status</th><th>Findings</th><th>Created</th></tr></thead><tbody>
              {summary.recent_activity.map((scan) => <tr key={scan.id}><td><button className="text-link" onClick={() => { setTab("scans"); inspectScan(scan); }}>#{scan.id} {scan.name}</button></td><td>{scan.owner_name || scan.owner_email}</td><td className="mono admin-target">{scan.target_url}</td><td><StatusBadge status={scan.status} /></td><td>{scan.findings_count}</td><td>{formatDate(scan.created_at)}</td></tr>)}
            </tbody></table></div>}
          </section>
        </>
      )}

      {tab === "users" && (
        <section className="card">
          <div className="card-header">
            <div><h2>All registered users ({users.length})</h2><p>Manage accounts registered in the scanner database.</p></div>
            <button className="btn-secondary" disabled={usersLoading} onClick={() => loadUsers()}>{usersLoading ? "Loading…" : "Refresh users"}</button>
            <button className="btn-primary" onClick={() => setCreating(!creating)}><Icon name="plus" size={16} />{creating ? "Close" : "Create user"}</button>
          </div>
          {creating && (
            <form className="admin-create-form" onSubmit={createUser}>
              <input className="input-field" required maxLength={120} placeholder="Full name" value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} />
              <input className="input-field" required type="email" placeholder="Email" value={form.email} onChange={(event) => setForm({ ...form, email: event.target.value })} />
              <input className="input-field" required type="password" minLength={8} placeholder="Temporary password" value={form.password} onChange={(event) => setForm({ ...form, password: event.target.value })} />
              <select className="input-field" value="user" disabled><option value="user">User</option></select>
              <label className="admin-active-check"><input type="checkbox" checked={form.is_active} onChange={(event) => setForm({ ...form, is_active: event.target.checked })} /> Active</label>
              <button className="btn-primary" disabled={busy === "create"}>{busy === "create" ? "Creating…" : "Create account"}</button>
            </form>
          )}
          <div className="toolbar"><label>Search users<input className="input-field" value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Name or email" /></label></div>
          {usersLoading && users.length === 0 ? <div className="loading">Loading registered users…</div> : users.length === 0 ? <EmptyState title={search ? "No matching users" : "No registered users found"} /> : (
            <div className="admin-table-wrap"><table className="admin-table">
              <thead><tr><th>User</th><th>Role</th><th>Status</th><th>Scans</th><th>Created</th><th>Actions</th></tr></thead>
              <tbody>{users.map((user) => (
                <tr key={user.id}>
                  <td><strong>{user.name}</strong><small>{user.email}</small></td>
                  <td><span className="pill">{user.role === "admin" ? "Administrator" : "User"}</span></td>
                  <td><span className={`pill ${user.is_active ? "active-pill" : ""}`}>{user.is_active ? "Active" : "Inactive"}</span></td>
                  <td>{user.scan_count}</td>
                  <td>{formatDate(user.created_at)}</td>
                  <td><div className="admin-actions">
                    {user.role === "admin" ? <span className="pill">Environment-managed</span> : <>
                    <button className="text-link" disabled={busy === `user-${user.id}`} onClick={() => toggleUser(user)}>{user.is_active ? "Deactivate" : "Activate"}</button>
                    <button className="text-link" disabled={busy === `user-${user.id}`} onClick={() => resetPassword(user)}>Reset password</button>
                    <button className="text-link danger-link" disabled={busy === `user-${user.id}`} onClick={() => removeUser(user)}>Delete</button>
                    </>}
                  </div></td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </section>
      )}

      {tab === "analytics" && (
        analytics ? <div className="admin-analytics">
          <Stats items={[
            ["Findings", analytics.total_findings, "search"],
            ["XSS", analytics.category_distribution["XSS"] || 0, "shield"],
            ["Injection", analytics.category_distribution["Injection"] || 0, "grid"],
            ["Access control", analytics.category_distribution["Access Control"] || 0, "lock"],
          ]} />
          <div className="overview-grid mt">
            <section className="card"><h2>Severity distribution</h2><div className="admin-stat-grid">{["Critical", "High", "Medium", "Low", "Informational"].map((item) => <div key={item}><strong>{analytics.severity_distribution[item] || 0}</strong><span>{item}</span></div>)}</div></section>
            <section className="card"><h2>Most frequent finding types</h2>{analytics.most_common_categories.length ? <ol className="admin-ranked-list">{analytics.most_common_categories.map((item) => <li key={item.category}><span>{item.category}</span><strong>{item.count}</strong></li>)}</ol> : <p className="muted mt">No findings are available.</p>}</section>
          </div>
          <section className="card mt"><div className="card-header"><div><h2>Finding trend</h2><p>Daily persisted findings for the last 30 days.</p></div><button className="btn-secondary" onClick={() => getAdminAnalytics().then((response) => setAnalytics(response.data)).catch((exception) => setError(errorMessage(exception)))}>Refresh</button></div>
            <div className="admin-trend-list">{analytics.finding_trend.map((item) => <div key={item.date}><time>{item.date}</time><div className="admin-bar"><i style={{ width: `${analytics.total_findings ? Math.min(100, (item.findings / Math.max(...analytics.finding_trend.map((entry) => entry.findings), 1)) * 100) : 0}%` }} /></div><strong>{item.findings}</strong></div>)}</div>
          </section>
          <section className="card mt"><h2>Targets with most findings</h2>
            {analytics.top_targets.length ? <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>Target</th><th>Findings</th><th>Scans</th><th>Recent scan comparison</th></tr></thead><tbody>{analytics.top_targets.map((target) => <tr key={target.target_url}><td className="mono admin-target">{target.target_url}</td><td>{target.findings}</td><td>{target.scans}</td><td>{target.comparisons?.map((scan) => `#${scan.id}: ${scan.findings} findings (${scan.status}; High ${scan.severity_distribution.High}, Critical ${scan.severity_distribution.Critical})`).join(" · ") || "No scan history"}</td></tr>)}</tbody></table></div> : <p className="muted mt">No finding history is available.</p>}
          </section>
        </div> : <div className="loading">Loading security analytics…</div>
      )}

      {tab === "health" && (
        health ? <div className="admin-health">
          <div className="card-header"><div><h2>Scanner health</h2><p>Operational indicators backed by API checks and persisted scan records.</p></div><button className="btn-secondary" disabled={busy === "health"} onClick={refreshHealth}>{busy === "health" ? "Checking…" : "Run checks"}</button></div>
          <div className="admin-health-grid">
            <div className="card"><span>Backend / API</span><strong className="health-ok">{health.api_status}</strong></div>
            <div className="card"><span>Database</span><strong className="health-ok">{health.database_status}</strong></div>
            <div className="card"><span>Pending jobs</span><strong>{health.pending_scans}</strong></div>
            <div className="card"><span>Running jobs</span><strong>{health.running_scans}</strong></div>
            <div className="card"><span>Failed scans</span><strong>{health.failed_scans}</strong></div>
            <div className="card"><span>Worker heartbeat</span><strong>Not available</strong><small>{health.worker_status_note}</small></div>
          </div>
          <section className="card mt"><h2>Recent recorded scan errors</h2><p className="section-copy mt">This view includes persisted scan-log errors, not transient server logs.</p>{health.recent_errors.length ? <div className="admin-log-list">{health.recent_errors.map((item, index) => <p key={`${item.scan_id}-${item.created_at}-${index}`}><time>{formatDate(item.created_at)}</time><span className="pill danger-pill">ERROR</span> Scan #{item.scan_id} · {item.owner_email}: {item.message}</p>)}</div> : <p className="muted mt">No recorded scan errors.</p>}</section>
        </div> : <div className="loading">Checking scanner health…</div>
      )}

      {tab === "targets" && (
        <div className="admin-targets">
          <section className="card"><div className="card-header"><div><h2>Operator-configured target profiles</h2><p>Profiles are shared lab configuration, not user-owned registrations. No credentials are displayed.</p></div><button className="btn-secondary" disabled={busy === "targets"} onClick={refreshTargets}>{busy === "targets" ? "Refreshing…" : "Refresh"}</button></div>
            {!targetProfiles?.configured ? <Notice>Target profiles are not configured. Configure them through the lab operator settings; public URL scanning remains blocked.</Notice> : targetProfiles.profiles.length ? targetProfiles.profiles.map((profile) => <article className="admin-profile-card" key={profile.name}>
              <div className="card-header"><div><h3>{profile.name}</h3><p className="mono">{profile.target_url}</p></div><span className="pill">{profile.access_checks} access checks</span></div>
              <p className="muted">{profile.scope} · {profile.scan_count} associated scans</p>
              <p className="admin-profile-users"><strong>Users with scan history:</strong> {profile.users.length ? profile.users.map((user) => `${user.username} (${user.email})`).join(", ") : "No users yet"}</p>
              {profile.recent_scans.length > 0 && <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>Scan</th><th>Target</th><th>Owner</th><th>Status</th><th>Created</th></tr></thead><tbody>{profile.recent_scans.map((scan) => <tr key={scan.id}><td>#{scan.id}</td><td className="mono">{scan.target_url}</td><td>{scan.owner_email}</td><td><StatusBadge status={scan.status} /></td><td>{formatDate(scan.created_at)}</td></tr>)}</tbody></table></div>}
            </article>) : <EmptyState title="No operator-configured profiles" />}</section>
          <section className="card mt"><div className="card-header"><div><h2>Rejected target validations</h2><p>New denied requests are recorded with query strings and fragments removed. Previous attempts were not stored.</p></div></div>
            {rejections.length ? <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>Owner</th><th>Rejected target (sanitized)</th><th>Reason</th><th>Time</th></tr></thead><tbody>{rejections.map((item) => <tr key={item.id}><td>{item.owner_email}</td><td className="mono admin-target">{item.target_url}</td><td>{item.reason}</td><td>{formatDate(item.created_at)}</td></tr>)}</tbody></table></div> : <p className="muted mt">No rejected target attempts have been recorded.</p>}
          </section>
        </div>
      )}

      {tab === "scans" && (
        <section className="card">
          <div className="card-header"><div><h2>Global scan monitoring</h2><p>Inspect scans, results, errors, and reports across all registered users.</p></div><button className="btn-secondary" onClick={load}>Refresh</button></div>
          <div className="admin-filter-grid">
            <label>Username or email<input className="input-field" value={scanFilters.username} onChange={(event) => setScanFilters({ ...scanFilters, username: event.target.value })} /></label>
            <label>Target URL<input className="input-field" value={scanFilters.target} onChange={(event) => setScanFilters({ ...scanFilters, target: event.target.value })} /></label>
            <label>Status<select className="input-field" value={scanFilters.status} onChange={(event) => setScanFilters({ ...scanFilters, status: event.target.value })}><option value="">All statuses</option>{["QUEUED", "RUNNING", "COMPLETED", "FAILED", "CANCELLED"].map((item) => <option key={item}>{item}</option>)}</select></label>
            <label>Date<input className="input-field" type="date" value={scanFilters.date} onChange={(event) => setScanFilters({ ...scanFilters, date: event.target.value })} /></label>
            <label>Finding severity<select className="input-field" value={scanFilters.severity} onChange={(event) => setScanFilters({ ...scanFilters, severity: event.target.value })}><option value="">Any severity</option>{["Critical", "High", "Medium", "Low", "Informational"].map((item) => <option key={item}>{item}</option>)}</select></label>
          </div>
          {scans.length === 0 ? <EmptyState title="No scans found" /> : (
            <div className="admin-table-wrap"><table className="admin-table">
              <thead><tr><th>Scan</th><th>Owner</th><th>Target</th><th>Status / coverage</th><th>Findings</th><th>Actions</th></tr></thead>
              <tbody>{scans.map((scan) => (
                <tr key={scan.id}>
                  <td><strong>#{scan.id} {scan.name}</strong><small>{formatDate(scan.created_at)}</small></td>
                  <td>{scan.owner_email || `User #${scan.owner_id}`}</td>
                  <td className="mono admin-target">{scan.target_url}</td>
                  <td><StatusBadge status={scan.status} />{["RUNNING", "FAILED", "CANCELLED"].includes(scan.status) && <small>{scan.status === "RUNNING" ? `${scan.progress_percent}% · ${scan.phase}` : "Coverage may be incomplete"}</small>}</td>
                  <td>{scan.findings_count}</td>
                  <td><div className="admin-actions">
                    <button className="text-link" disabled={busy === `details-${scan.id}`} onClick={() => inspectScan(scan)}>Details</button>
                    {["QUEUED", "RUNNING"].includes(scan.status) && <button className="text-link" disabled={busy === `scan-${scan.id}`} onClick={() => cancelScan(scan)}>Cancel</button>}
                    {scan.status !== "RUNNING" && <button className="text-link danger-link" disabled={busy === `scan-${scan.id}`} onClick={() => removeScan(scan)}>Delete</button>}
                  </div></td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
          {selectedScan && <section className="admin-scan-details">
            <div className="card-header">
              <div><h2>Scan #{selectedScan.id}: {selectedScan.name}</h2><p>{selectedScan.owner?.name} · {selectedScan.owner?.email}</p></div>
              <div className="admin-actions">
                {selectedScan.status === "COMPLETED" && <><button className="btn-secondary" disabled={!!busy} onClick={() => openAdminReport("html")}>{busy === "report-html" ? "Opening…" : "View HTML report"}</button><button className="btn-secondary" disabled={!!busy} onClick={() => openAdminReport("pdf")}>{busy === "report-pdf" ? "Preparing…" : "Download PDF"}</button></>}
                <button className="btn-secondary" onClick={() => setSelectedScan(null)}>Close</button>
              </div>
            </div>
            <div className="admin-detail-grid">
              {[["Target", selectedScan.target_url], ["Status", selectedScan.status], ["Phase", selectedScan.phase], ["Modules", selectedScan.modules.join(", ")], ["Started", formatDate(selectedScan.started_at)], ["Finished", formatDate(selectedScan.finished_at)], ["Pages / forms", `${selectedScan.pages_discovered} / ${selectedScan.forms_discovered}`], ["Requests", selectedScan.requests_sent]].map(([label, value]) => <div key={label}><span>{label}</span><strong>{value || "—"}</strong></div>)}
            </div>
            {selectedScan.error_message && <Notice error>{selectedScan.error_message}</Notice>}
            <h3 className="admin-subheading">Detected vulnerabilities ({selectedScan.findings.length})</h3>
            {selectedScan.findings.length === 0 ? <p className="muted">No findings were stored for this scan.</p> : selectedScan.findings.map((finding) => <article className="admin-finding" key={finding.id}>
              <div className="card-header"><div><h3>{finding.title}</h3><p>{finding.type} · {finding.scanner_module} · {finding.severity} severity · {finding.confidence} confidence</p></div><span className="pill">{finding.status}</span></div>
              <p className="mono">{finding.method} {finding.url}{finding.parameter ? ` · ${finding.parameter}` : ""}</p>
              <p><strong>Evidence:</strong></p><pre className="detail-evidence">{finding.evidence}</pre>
              <p><strong>Remediation:</strong> {finding.remediation}</p>
            </article>)}
            <h3 className="admin-subheading">Discovered pages ({selectedScan.pages.length})</h3>
            {selectedScan.pages.length ? <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>Page URL</th><th>Depth</th><th>Method</th><th>HTTP status</th><th>Content type</th></tr></thead><tbody>{selectedScan.pages.map((page) => <tr key={page.id}><td className="mono">{page.url}</td><td>{page.depth}</td><td>{page.method}</td><td>{page.status_code ?? "—"}</td><td>{page.content_type || "—"}</td></tr>)}</tbody></table></div> : <p className="muted">No pages were recorded.</p>}
            <h3 className="admin-subheading">Discovered forms ({selectedScan.forms.length})</h3>
            {selectedScan.forms.length ? <div className="admin-table-wrap"><table className="admin-table"><thead><tr><th>Action</th><th>Method</th><th>Parameters</th></tr></thead><tbody>{selectedScan.forms.map((form) => <tr key={form.id}><td className="mono">{form.action}</td><td>{form.method}</td><td>{form.parameters.map((parameter) => `${parameter.name} (${parameter.input_type})`).join(", ") || "—"}</td></tr>)}</tbody></table></div> : <p className="muted">No forms were recorded.</p>}
            <h3 className="admin-subheading">Scan log</h3>
            {selectedScan.logs.length === 0 ? <p className="muted">No scan log entries.</p> : <div className="admin-log-list">{selectedScan.logs.map((log, index) => <p key={`${log.created_at}-${index}`}><time>{formatDate(log.created_at)}</time><span className={`pill ${log.level === "ERROR" ? "danger-pill" : ""}`}>{log.level}</span> {log.message}</p>)}</div>}
          </section>}
        </section>
      )}
    </AdminLayout>
  );
}
