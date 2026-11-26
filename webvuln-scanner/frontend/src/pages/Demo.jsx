import React from 'react'
import { Link } from 'react-router-dom'
import DashboardLayout from '../layouts/DashboardLayout'
import { Icon, PageHeader } from '../components/UI'
import SeverityBadge from '../components/SeverityBadge'

function Flow({ items, vertical = false }) {
  return <ol className={`demo-flow ${vertical ? 'demo-flow-vertical' : ''}`}>
    {items.map((item, i) => <li key={item}><span>{item}</span>{i < items.length - 1 && <span className="flow-arrow" aria-hidden="true">{vertical ? '↓' : '→'}</span>}</li>)}
  </ol>
}

export default function Demo() {
  return <DashboardLayout>
    <div className="demo-page">
      <PageHeader eyebrow="A QUICK GUIDED TOUR" title="How the Web Vulnerability Scanner Works"
        description="From your first target URL to a useful security report. Follow these six steps at your own pace." />
      <p className="demo-intro"><Icon name="help" size={18} />This walkthrough explains the process. It does not run a scan.</p>
      <ol className="demo-steps">
        <li className="card demo-step">
          <div className="demo-step-heading"><span className="demo-number" aria-hidden="true">1</span><h2>Configure Target</h2><Icon name="globe" /></div>
          <p>Enter the URL of a test web application you own or have permission to assess. Only authorised and isolated test targets should be scanned.</p>
          <div className="demo-example"><label className="label" htmlFor="demo-target">Example target URL</label><input id="demo-target" className="input-field" value="http://localhost:3000" readOnly /><p className="help-text">Illustration only. Use the address of your authorised application in New Scan.</p></div>
        </li>
        <li className="card demo-step">
          <div className="demo-step-heading"><span className="demo-number" aria-hidden="true">2</span><h2>Start Scan</h2><Icon name="arrow" /></div>
          <p>Choose your checks and click <strong>Start Scan</strong>. The application first validates the target, then begins exploring the authorised website.</p>
          <Flow vertical items={['Target Validation', 'Scan Started']} />
          <p className="help-text">If the target is outside the allowed scope, the scan is blocked.</p>
        </li>
        <li className="card demo-step">
          <div className="demo-step-heading"><span className="demo-number" aria-hidden="true">3</span><h2>Website Discovery</h2><Icon name="search" /></div>
          <p>The crawler explores the website by following allowed links. It discovers places where the application receives input.</p>
          <ul className="demo-tags">{['Pages', 'Links', 'Forms', 'Parameters', 'Endpoints'].map(x => <li className="pill" key={x}>{x}</li>)}</ul>
          <p>Parameters are values sent with a request; endpoints are addresses the application responds to. Discovered inputs are passed to the testing modules.</p>
        </li>
        <li className="card demo-step">
          <div className="demo-step-heading"><span className="demo-number" aria-hidden="true">4</span><h2>Vulnerability Testing</h2><Icon name="shield" /></div>
          <p>The selected modules check for Cross-Site Scripting (XSS), Injection, Access Control issues and selected passive security checks.</p>
          <Flow vertical items={['Discovered Inputs', 'Security Checks', 'Response Analysis', 'Validated Findings']} />
          <p className="help-text">Access Control checks require a configured two-account target session. Findings reflect the evidence available to the supported checks.</p>
        </li>
        <li className="card demo-step">
          <div className="demo-step-heading"><span className="demo-number" aria-hidden="true">5</span><h2>Review Findings</h2><Icon name="alert" /></div>
          <p>During or after a scan, open a finding to see its name, affected URL, parameter or resource, severity, confidence, evidence and remediation guidance.</p>
          <p>Severity helps you prioritise. Confidence describes the strength of the evidence. Remediation explains how to address the issue.</p>
          <section className="demo-example" aria-labelledby="example-finding-title">
            <div className="eyebrow" id="example-finding-title">Example Finding</div>
            <h3>Cross-Site Scripting</h3>
            <div className="spaced"><span>Severity:</span><SeverityBadge severity="High" /></div>
            <p><strong>Affected URL:</strong> <code>/search</code></p>
            <p><strong>Remediation:</strong> Apply appropriate output encoding and safe input handling.</p>
            <p className="help-text">Educational UI example only. This is not a scan result and is never saved to your history.</p>
          </section>
        </li>
        <li className="card demo-step">
          <div className="demo-step-heading"><span className="demo-number" aria-hidden="true">6</span><h2>Generate Report</h2><Icon name="file" /></div>
          <p>After a scan completes, review its summary, findings and remediation. Open the HTML report or download the PDF from the scan details page.</p>
          <p>Use <strong>Scan History</strong> to revisit previous assessments, or <strong>Reports</strong> to find completed scans. Choose <strong>Download PDF</strong>, then <strong>Save PDF</strong>.</p>
          <div className="demo-actions" aria-label="Illustrative report actions">
            {['View Findings', 'View Report', 'Download PDF'].map(x => <span className="demo-action" key={x}><Icon name="file" size={15} />{x}</span>)}
          </div>
          <p className="help-text">Action examples only. Real report controls appear on your completed scan.</p>
        </li>
      </ol>
      <section className="card demo-overview" aria-labelledby="workflow-title">
        <h2 id="workflow-title">The complete workflow</h2>
        <Flow items={['Authorised Target', 'Validate', 'Crawl', 'Test', 'Analyse', 'Severity', 'Remediation', 'Report']} />
      </section>
      <p className="demo-limit">A scan reports vulnerabilities detected within the scanner's supported checks and tested scope. No findings does not guarantee that an application is completely secure.</p>
      <section className="card demo-cta"><div><h2>Ready to test an authorised application?</h2><p>Configure your target and choose the checks you need.</p></div><Link className="btn-primary" to="/scans/new">Start a Scan <Icon name="arrow" size={18} /></Link></section>
    </div>
  </DashboardLayout>
}
