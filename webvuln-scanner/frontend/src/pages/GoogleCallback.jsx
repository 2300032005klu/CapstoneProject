import React, { useEffect, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { errorMessage } from "../services/presentation";

export default function GoogleCallback() {
  const { loginWithGoogle } = useAuth();
  const navigate = useNavigate();
  const started = useRef(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (started.current) return;
    started.current = true;

    const params = new URLSearchParams(window.location.search);
    const googleError = params.get("google_error");
    if (googleError) {
      navigate(`/login?google_error=${encodeURIComponent(googleError)}`, { replace: true });
      return;
    }

    const token = new URLSearchParams(window.location.hash.slice(1)).get("access_token");
    window.history.replaceState(null, "", window.location.pathname);
    if (!token) {
      setError("Google sign-in did not return an application token. Please try again.");
      return;
    }

    loginWithGoogle(token)
      .then((user) => navigate(user.role === "admin" ? "/admin" : "/dashboard", { replace: true }))
      .catch((exception) => setError(errorMessage(exception, "Google sign-in could not be completed. Please try again.")));
  }, [loginWithGoogle, navigate]);

  return (
    <main className="auth-callback-wrap">
      <section className="auth-callback card" aria-live="polite">
        <div className="eyebrow">GOOGLE SIGN-IN</div>
        <h1>{error ? "Sign-in unsuccessful" : "Verifying your account"}</h1>
        <p>{error || "Finishing secure sign-in to your Web Vulnerability Scanner workspace…"}</p>
        {error && <Link className="btn-primary" to="/login">Return to sign in</Link>}
      </section>
    </main>
  );
}
