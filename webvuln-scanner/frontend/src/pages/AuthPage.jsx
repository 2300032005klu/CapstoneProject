import React, { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { Icon, Notice } from "../components/UI";
import { errorMessage } from "../services/presentation";
import ThemeToggle from "../components/ThemeToggle";

function LoginGuide() {
  return (
    <aside className="login-guide" aria-label="Friendly sign-in guide">
      <div className="login-guide-message">
        <span className="login-guide-kicker"><i /> YOUR SIGN-IN GUIDE</span>
        <p><strong>Hi, friend!</strong> Enter your email and password below to unlock your workspace.</p>
      </div>
      <div className="login-guide-character" aria-hidden="true">
        <svg viewBox="0 0 110 120" focusable="false">
          <ellipse className="login-bot-shadow" cx="56" cy="112" rx="26" ry="5" />
          <g className="login-bot-leg login-bot-leg-left">
            <path d="M47 81 42 98" />
            <path d="M42 96q-11 0-13 8 9 5 18-1l2-6" />
          </g>
          <g className="login-bot-leg login-bot-leg-right">
            <path d="m66 81 5 17" />
            <path d="M71 96q11 0 13 8-9 5-18-1l-2-6" />
          </g>
          <g className="login-bot-point-arm">
            <path d="M37 60 25 69 17 81" />
            <path d="m17 81-2 12m2-11 8 4" />
          </g>
          <g className="login-bot-wave-arm">
            <path d="m77 59 11-7 4-9" />
            <path d="m92 43 1-7m-1 7 6-4m-6 4 5 4" />
          </g>
          <g className="login-bot-body">
            <rect x="34" y="52" width="46" height="34" rx="13" />
            <path d="m57 60 7 3v6c0 5-7 9-7 9s-7-4-7-9v-6z" />
            <path d="m54 68 2 2 4-5" />
          </g>
          <g className="login-bot-head">
            <rect x="27" y="14" width="60" height="43" rx="16" />
            <rect x="34" y="21" width="46" height="29" rx="10" />
            <circle cx="47" cy="33" r="3" />
            <circle cx="66" cy="33" r="3" />
            <path d="M48 41q9 8 18 0" />
          </g>
          <g className="login-bot-hat">
            <path d="M34 20Q36 3 53 5q17-1 21 15z" />
            <path d="M33 19q23-4 51 3-5 7-30 5-17-1-21-8z" />
            <path d="m49 10 5-2 5 2v3c0 3-5 5-5 5s-5-2-5-5z" />
          </g>
        </svg>
      </div>
    </aside>
  );
}

function AuthPage({ registerMode = false }) {
  const { login, register } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const googleErrorMessages = {
    access_denied: "Google sign-in was cancelled.",
    invalid_state: "Google sign-in expired or could not be verified. Please try again.",
    invalid_response: "Google could not verify this sign-in. Please try again.",
    unverified_email: "Your Google account email must be verified before signing in.",
    account_not_allowed: "This account cannot sign in with Google. Use the administrator or account's existing sign-in method.",
    not_configured: "Google sign-in is not configured on this server yet.",
    authentication_failed: "Google sign-in could not be completed. Please try again.",
  };
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(() => googleErrorMessages[searchParams.get("google_error")] || "");
  const [loading, setLoading] = useState(false);
  const [googleLoading, setGoogleLoading] = useState(false);
  const [visible, setVisible] = useState(false);

  const submit = async (event) => {
    event.preventDefault();
    setError("");
    setLoading(true);
    try {
      const user = registerMode
        ? await register(name, email, password)
        : await login(email, password);
      navigate(registerMode ? "/dashboard" : (user.role === "admin" ? "/admin" : "/dashboard"));
    } catch (submitError) {
      setError(errorMessage(submitError, "Unable to sign in. Check your email and password."));
    } finally {
      setLoading(false);
    }
  };

  const startGoogleLogin = () => {
    setError("");
    setGoogleLoading(true);
    const googleLoginUrl = new URL("/api/auth/google", window.location.origin);
    if (googleLoginUrl.hostname === "127.0.0.1") {
      googleLoginUrl.hostname = "localhost";
    }
    window.location.assign(googleLoginUrl.toString());
  };

  return (
    <div className="auth-shell">
      <section className="auth-story">
        <Link to="/" className="brand">
          <span className="brand-mark"><Icon size={25} /></span>
          <span className="brand-name">Web Vulnerability<br />Scanner</span>
        </Link>
        <div className="auth-visual" aria-hidden="true"><Icon /></div>
        <h1>
          <span className="auth-story-line">Better visibility.</span><br />
          <span className="auth-story-line auth-story-line-delayed">More secure applications.</span>
        </h1>
        <p>Your workspace for controlled vulnerability assessment, clear evidence, and actionable remediation.</p>
        <footer>AUTHORISED TESTING ONLY</footer>
      </section>

      <section className="auth-form-wrap">
        <div className="auth-theme-toggle"><ThemeToggle /></div>
        <div className="auth-form">
          <div className="eyebrow">WELCOME TO YOUR SECURITY WORKSPACE</div>
          <h1>{registerMode ? "Create your account" : "Welcome back"}</h1>
          <p>{registerMode ? "Set up your workspace to start assessing." : "Sign in to continue your assessments."}</p>
          {!registerMode && <LoginGuide />}
          {error && <Notice error>{error}</Notice>}

          <form onSubmit={submit}>
            {registerMode && (
              <div>
                <label htmlFor="name" className="label">Full name</label>
                <input
                  id="name"
                  autoComplete="name"
                  required
                  maxLength={100}
                  className="input-field"
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  placeholder="Your name"
                />
              </div>
            )}
            <div>
              <label htmlFor="email" className="label">Email address</label>
              <input
                id="email"
                type="email"
                autoComplete="username"
                required
                className="input-field"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="you@example.com"
              />
            </div>
            <div>
              <label htmlFor="password" className="label">Password</label>
              <input
                id="password"
                type={visible ? "text" : "password"}
                autoComplete={registerMode ? "new-password" : "current-password"}
                minLength={registerMode ? 8 : undefined}
                required
                className="input-field"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder={registerMode ? "At least 8 characters" : "Enter your password"}
              />
              <button
                type="button"
                className="text-link mt-2"
                aria-pressed={visible}
                onClick={() => setVisible(!visible)}
              >
                {visible ? "Hide password" : "Show password"}
              </button>
            </div>
            <button className="btn-primary" disabled={loading || googleLoading}>
              {loading ? "Please wait…" : registerMode ? "Create account" : "Sign in"}
              <Icon name="arrow" size={17} />
            </button>
          </form>

          <div className="auth-divider"><span>OR</span></div>
          <button
            type="button"
            className="google-button"
            onClick={startGoogleLogin}
            disabled={loading || googleLoading}
          >
            <svg className="google-mark" viewBox="0 0 24 24" aria-hidden="true">
              <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.27-4.74 3.27-8.1Z" />
              <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.65l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.28-1.93-6.15-4.53H2.16v2.85A11 11 0 0 0 12 23Z" />
              <path fill="#FBBC05" d="M5.85 14.11a6.6 6.6 0 0 1 0-4.22V7.04H2.16a11 11 0 0 0 0 9.92l3.69-2.85Z" />
              <path fill="#EA4335" d="M12 4.36c1.62 0 3.07.56 4.21 1.67l3.15-3.15C17.45 1.09 14.97 0 12 0a11 11 0 0 0-9.84 7.04l3.69 2.85c.87-2.6 3.29-4.53 6.15-4.53Z" />
            </svg>
            {googleLoading ? "Connecting to Google…" : "Continue with Google"}
          </button>
          <div className="auth-switch">
            {registerMode ? "Already have an account?" : "New here?"}{" "}
            <Link className="text-link" to={registerMode ? "/login" : "/register"}>
              {registerMode ? "Sign in" : "Create an account"}
            </Link>
          </div>
          <div className="auth-legal">
            <Icon name="lock" size={13} style={{ display: "inline", marginRight: 5 }} />
            Only authorised isolated test targets are permitted.
          </div>
        </div>
      </section>
    </div>
  );
}

export default AuthPage;
