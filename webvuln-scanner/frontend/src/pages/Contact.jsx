import React, { useEffect, useState } from "react";
import DashboardLayout from "../layouts/DashboardLayout";
import { EmptyState, Notice, PageHeader } from "../components/UI";
import { errorMessage, formatDate } from "../services/presentation";
import { createContactRequest, listMyContactRequests } from "../services/scanService";

export default function Contact() {
  const [requests, setRequests] = useState([]);
  const [form, setForm] = useState({ subject: "", message: "" });
  const [loading, setLoading] = useState(true);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadRequests = async () => {
    setError("");
    try {
      const response = await listMyContactRequests();
      setRequests(response.data);
    } catch (exception) {
      setError(errorMessage(exception, "Could not load your contact requests."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadRequests();
  }, []);

  const submitRequest = async (event) => {
    event.preventDefault();
    setSending(true);
    setError("");
    setNotice("");
    try {
      await createContactRequest(form);
      setForm({ subject: "", message: "" });
      setNotice("Your query has been sent to the support team.");
      await loadRequests();
    } catch (exception) {
      setError(errorMessage(exception, "Could not send your query."));
    } finally {
      setSending(false);
    }
  };

  return (
    <DashboardLayout>
      <PageHeader eyebrow="SUPPORT" title="Contact us" description="Send a query to the support team and check replies here." />
      {error && <Notice error>{error}</Notice>}
      {notice && <Notice>{notice}</Notice>}
      <section className="card contact-form-card">
        <h2>Raise a query</h2>
        <form className="contact-form" onSubmit={submitRequest}>
          <label>Subject
            <input className="input-field" required maxLength={160} value={form.subject} onChange={(event) => setForm({ ...form, subject: event.target.value })} />
          </label>
          <label>Message
            <textarea className="input-field contact-message-input" required maxLength={5000} rows={5} value={form.message} onChange={(event) => setForm({ ...form, message: event.target.value })} />
          </label>
          <div className="contact-form-footer">
            <span className="muted">Please do not include passwords or other sensitive information.</span>
            <button className="btn-primary" disabled={sending}>{sending ? "Sending…" : "Send query"}</button>
          </div>
        </form>
      </section>
      <section className="card mt">
        <div className="card-header">
          <div><h2>Your queries</h2><p>Replies from the administrator will appear below each query.</p></div>
          <button className="btn-secondary" disabled={loading} onClick={loadRequests}>{loading ? "Loading…" : "Refresh"}</button>
        </div>
        {loading ? <div className="loading">Loading your queries…</div> : requests.length === 0 ? <EmptyState title="No queries yet" /> : (
          <div className="contact-request-list">
            {requests.map((request) => (
              <article className="contact-request" key={request.id}>
                <div className="contact-request-heading">
                  <div><h3>{request.subject}</h3><time>{formatDate(request.created_at)}</time></div>
                  <span className={`pill ${request.status === "replied" ? "active-pill" : ""}`}>{request.status === "replied" ? "Replied" : "Awaiting reply"}</span>
                </div>
                <p className="contact-request-message">{request.message}</p>
                {request.reply && <div className="contact-reply"><strong>Administrator reply · {formatDate(request.replied_at)}</strong><p>{request.reply}</p></div>}
              </article>
            ))}
          </div>
        )}
      </section>
    </DashboardLayout>
  );
}
