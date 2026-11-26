"""Independent vulnerable/corrected application implementations for local validation.

Factory credentials and signing keys are supplied/generated at runtime. The oracle
is a separate versioned file; this application never calls or imports detectors.
"""
from contextlib import closing
from html import escape
import secrets
import sqlite3

from flask import Flask, jsonify, redirect, request, session


def create_fixture_app(credentials, *, expanded=False):
    """credentials: {identity_id: {username: ..., password: ...}} for two lab users."""
    app = Flask(__name__)
    app.secret_key = secrets.token_urlsafe(48)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
    app.extensions["fixture_requests"] = []  # Method/path only, no credentials or probe values.

    def csrf(path):
        token = secrets.token_urlsafe(24)
        session["csrf:" + path] = token
        return token

    def valid_csrf():
        expected = session.pop("csrf:" + request.path, None)
        return bool(expected) and secrets.compare_digest(expected, request.form.get("csrf_token", ""))

    @app.before_request
    def gate():
        app.extensions["fixture_requests"].append((request.method, request.path))
        if request.path.startswith(("/xss/", "/inj/", "/ac/")) and "user_id" not in session:
            return redirect("/session/login")

    @app.get("/")
    def home():
        paths = [
            "/xss/vulnerable", "/xss/safe", "/inj/vulnerable", "/inj/safe",
        ]
        if expanded:
            paths += ["/xss/" + variant for variant in ("inert", "attribute", "plain", "nested")]
            paths += ["/inj/" + variant for variant in ("generic", "response", "like", "baseline")]
        return '<html><body>' + ''.join(f'<a href="{path}">{path}</a>' for path in paths) + '</body></html>'

    @app.route("/session/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return f'''<form action="/session/login" method="POST">
                <input type="hidden" name="csrf_token" value="{csrf(request.path)}">
                <input name="username"><input type="password" name="password"></form>'''
        if not valid_csrf():
            return "CSRF denied", 403
        for identity, credential in credentials.items():
            if (secrets.compare_digest(request.form.get("username", ""), credential["username"])
                    and secrets.compare_digest(request.form.get("password", ""), credential["password"])):
                session.clear()
                session["user_id"] = identity
                return jsonify(user_id=identity)
        session.clear()
        return "Authentication denied", 401

    @app.get("/session/me")
    def me():
        if "user_id" not in session:
            return jsonify(error="unauthenticated"), 401
        return jsonify(user_id=session["user_id"])

    @app.get("/xss/<variant>")
    def xss(variant):
        if variant not in ({"vulnerable", "safe", "inert", "attribute", "plain", "nested"} if expanded else {"vulnerable", "safe"}):
            return "Not found", 404
        value = request.args.get("q", "")
        # INTENTIONAL unsafe output only in the vulnerable variant.
        rendered = value if variant == "vulnerable" else escape(value, quote=True)
        if variant == "inert":
            rendered = '<textarea>' + escape(value, quote=False) + '</textarea>'
        elif variant == "attribute":
            rendered = '<input readonly value="' + escape(value, quote=True) + '">'
        elif variant == "plain":
            rendered = escape(value.replace('<', '').replace('>', ''), quote=True)
        elif variant == "nested":
            rendered = '<section><div>' + value + '</div></section>'  # intentional raw HTML
        return f'<html><body><form method="GET"><input name="q"></form><p>{rendered}</p></body></html>'

    @app.route("/inj/<variant>", methods=["GET", "POST"])
    def injection(variant):
        if variant not in ({"vulnerable", "safe", "generic", "response", "like", "baseline"} if expanded else {"vulnerable", "safe"}):
            return "Not found", 404
        if request.method == "GET":
            return f'''<form method="POST"><input name="q" value="book">
                <input type="hidden" name="tenant" value="lab-tenant">
                <input type="hidden" name="csrf_token" value="{csrf(request.path)}"></form>'''
        if not valid_csrf() or request.form.get("tenant") != "lab-tenant":
            return "CSRF or required hidden field denied", 403
        value = request.form.get("q", "")
        if variant == "generic":
            return ("Application database error; please retry", 500) if "'" in value else ("No matches", 200)
        if variant == "response":
            return jsonify(message="No matches" if len(value) > 4 else "Search accepted", length=len(value))
        if variant == "baseline":
            return "sqlite3.OperationalError: maintenance error", 500
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("CREATE TABLE products (title TEXT)")
            db.execute("INSERT INTO products VALUES (?)", ("book",))
            try:
                if variant == "like":
                    rows = db.execute(f"SELECT title FROM products WHERE title LIKE '%{value}%'").fetchall()
                elif variant == "vulnerable":
                    # INTENTIONAL SQL concatenation for the local ground-truth pair.
                    rows = db.execute(f"SELECT title FROM products WHERE title = '{value}'").fetchall()
                else:
                    rows = db.execute("SELECT title FROM products WHERE title = ?", (value,)).fetchall()
            except sqlite3.OperationalError as exc:
                return f"sqlite3.OperationalError: {escape(str(exc))}", 500
        return jsonify(matches=len(rows))

    @app.get("/ac/<variant>/<resource_id>")
    def resource(variant, resource_id):
        allowed = {"vulnerable", "safe", "redirect", "redacted", "details", "notfound"} if expanded else {"vulnerable", "safe"}
        if variant not in allowed or resource_id not in {"1", "2"}:
            return jsonify(error="not found"), 404
        # INTENTIONAL absence of ownership enforcement in the vulnerable variant.
        if variant == "safe" and session["user_id"] != resource_id:
            return jsonify(error="access denied"), 403
        if session["user_id"] != resource_id:
            if variant == "redirect":
                return redirect("/session/login")
            if variant == "notfound":
                return jsonify(error="not found"), 404
            if variant == "redacted":
                return jsonify(resource_id=resource_id, public_label="Shared catalogue entry")
        return jsonify(owner_id=resource_id, resource_id=resource_id,
                       private_marker="LAB_PRIVATE_RESOURCE_" + resource_id)

    return app
