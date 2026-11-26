import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import DashboardLayout from "../layouts/DashboardLayout";
import StatusBadge from "../components/StatusBadge";
import { Icon, Notice, EmptyState, Stats, SEVERITIES } from "../components/UI";
import { getDashboardSummary } from "../services/scanService";
import { formatDate, errorMessage, redact } from "../services/presentation";
import { useAuth } from "../context/AuthContext";

function Dashboard() {
  const { user } = useAuth();
  const [summary, setSummary] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const load = () => {
    setLoading(true);
    setError("");
    getDashboardSummary()
      .then((response) => setSummary(response.data))
      .catch((requestError) => setError(errorMessage(requestError)))
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  const firstName = user?.name?.trim().split(/\s+/)[0] || "there";
  const severityDistribution = summary?.severity_distribution || {};
  const highCriticalCount = (severityDistribution.Critical || 0) + (severityDistribution.High || 0);
  const totalScans = summary?.total_scans || 0;
  const scanStatuses = [
    { label: "Completed", count: summary?.completed_scans || 0, tone: "completed" },
    { label: "Running", count: summary?.running_scans || 0, tone: "running" },
    { label: "Failed / interrupted", count: summary?.failed_scans || 0, tone: "failed" },
  ];

  return (
    <DashboardLayout>
      <header className="dashboard-heading">
        <div>
          <div className="eyebrow">YOUR SECURITY AT A GLANCE</div>
          <h1>Hello, <span>{firstName}</span></h1>
          <p>Monitor your assessments, understand findings, and decide what to review next.</p>
        </div>
        <Link to="/scans/new" className="btn-primary">
          <Icon name="plus" size={17} /> New scan
        </Link>
      </header>

      {error && <Notice error>{error} <button onClick={load} className="text-link">Retry</button></Notice>}
      {loading ? (
        <div className="loading">Loading your workspace…</div>
      ) : summary && (
        <>
          <div className="dashboard-stats">
            <Stats
              items={[
                ["Total scans", summary.total_scans, "globe"],
                ["Total findings", summary.total_vulnerabilities, "shield"],
                ["High / critical", highCriticalCount, "alert"],
                ["Running now", summary.running_scans, "chart"],
              ]}
            />
          </div>

          <div className="dashboard-insights-grid">
            <section className="card dashboard-panel">
              <div className="card-header">
                <div>
                  <div className="eyebrow">FINDINGS OVERVIEW</div>
                  <h2>Findings by severity</h2>
                  <p>Prioritise the issues that need the closest review.</p>
                </div>
                <span className="dashboard-total">{summary.total_vulnerabilities} total</span>
              </div>
              <div className="dashboard-severity-list">
                {SEVERITIES.map((severity) => {
                  const count = severityDistribution[severity] || 0;
                  const width = summary.total_vulnerabilities
                    ? (100 * count) / summary.total_vulnerabilities
                    : 0;
                  return (
                    <div className={`dashboard-severity-row sev-${severity.toLowerCase()}`} key={severity}>
                      <span className="dashboard-severity-label"><i />{severity}</span>
                      <div
                        className="dashboard-severity-track"
                        role="progressbar"
                        aria-label={`${severity} findings`}
                        aria-valuemin={0}
                        aria-valuemax={summary.total_vulnerabilities || 0}
                        aria-valuenow={count}
                      >
                        <i style={{ width: `${width}%` }} />
                      </div>
                      <strong>{count}</strong>
                    </div>
                  );
                })}
              </div>
              <div className="dashboard-panel-foot">
                <Icon name="lock" size={14} />
                Findings are grouped from your saved scan results.
              </div>
            </section>

            <section className="card dashboard-panel">
              <div className="card-header">
                <div>
                  <div className="eyebrow">ASSESSMENT ACTIVITY</div>
                  <h2>Scan status</h2>
                  <p>A current view of your saved assessments.</p>
                </div>
                <Link to="/scans" className="icon-button" aria-label="View scan history">
                  <Icon name="arrow" size={17} />
                </Link>
              </div>
              <div
                className="dashboard-status-bar"
                role="img"
                aria-label={`${summary.completed_scans} completed, ${summary.running_scans} running, ${summary.failed_scans} failed or interrupted out of ${totalScans} scans`}
              >
                {scanStatuses.map(({ label, count, tone }) => (
                  <i
                    key={tone}
                    className={`dashboard-status-segment is-${tone}`}
                    style={{ width: totalScans ? `${(count / totalScans) * 100}%` : "0%" }}
                    title={`${label}: ${count}`}
                  />
                ))}
              </div>
              <div className="dashboard-status-list">
                {scanStatuses.map(({ label, count, tone }) => (
                  <div className="dashboard-status-row" key={tone}>
                    <span><i className={`status-key is-${tone}`} />{label}</span>
                    <strong>{count}</strong>
                  </div>
                ))}
              </div>
              <div className="dashboard-panel-foot">
                <Icon name="history" size={14} />
                {totalScans} {totalScans === 1 ? "assessment" : "assessments"} in your workspace
              </div>
            </section>
          </div>

          <section className="card dashboard-recent-scans">
            <div className="card-header">
              <div>
                <div className="eyebrow">LATEST ACTIVITY</div>
                <h2>Recent scans</h2>
                <p>Open a result to inspect evidence and remediation guidance.</p>
              </div>
              <Link to="/scans" className="text-link">View scan history <Icon name="arrow" size={15} /></Link>
            </div>
            {!summary.recent_scans.length ? (
              <EmptyState title="Your first scan starts here" icon="shield">
                Choose an authorised target to begin. <Link to="/scans/new" className="text-link">Create a scan</Link>
              </EmptyState>
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr><th>Scan / target</th><th>Created</th><th>Status</th><th>Findings</th><th><span className="sr-only">Action</span></th></tr>
                  </thead>
                  <tbody>
                    {summary.recent_scans.map((scan) => (
                      <tr key={scan.id}>
                        <td>
                          <Link className="table-title" to={`/scans/${scan.id}`}>{scan.name}</Link>
                          <span className="table-sub">{redact(scan.target_url)}</span>
                        </td>
                        <td>{formatDate(scan.created_at)}</td>
                        <td><StatusBadge status={scan.status} /></td>
                        <td>{scan.findings_count}</td>
                        <td>
                          <Link to={`/scans/${scan.id}`} className="text-link" aria-label={`View ${scan.name}`}>
                            <Icon name="arrow" size={16} />
                          </Link>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <div className="table-end">
              <span>{summary.running_scans} running · {summary.completed_scans} completed</span>
              <span>Only your scans are shown</span>
            </div>
          </section>
        </>
      )}
    </DashboardLayout>
  );
}

export default Dashboard;
