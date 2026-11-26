"""
DELIBERATELY VULNERABLE test application -- FOR LOCAL SECURITY TESTING
EDUCATION ONLY. Never deploy this outside an isolated local/dev
environment. It intentionally contains a SQL injection, a reflected XSS,
missing security headers, an insecure cookie, and an exposed backup file,
so the scanner's detectors have real, known-good targets to validate
against.
"""
from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

from flask import Flask, request, make_response

app = Flask(__name__)
DB_PATH = str(Path(tempfile.gettempdir()) / "test_vuln_app.db")


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)")
    conn.execute("DELETE FROM users")
    conn.execute("INSERT INTO users (username, password) VALUES ('admin', 'admin123')")
    conn.commit()
    conn.close()


@app.route("/")
def home():
    return """
    <html><body>
    <h1>Test Vulnerable App</h1>
    <a href="/login">Login</a> | <a href="/search">Search</a> | <a href="/contact">Contact</a>
    </body></html>
    """


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return """
        <form action="/login" method="POST">
          <input type="text" name="username">
          <input type="password" name="password">
          <button type="submit">Login</button>
        </form>
        """
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # INTENTIONALLY VULNERABLE: raw string concatenation into SQL (for
    # educational scanner testing only -- never do this in real code).
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    try:
        cur.execute(query)
        row = cur.fetchone()
    except sqlite3.OperationalError as e:
        conn.close()
        return f"<html><body>Login failed. sqlite3.OperationalError: {e}</body></html>", 500
    conn.close()

    resp = make_response("Login successful" if row else "Invalid credentials")
    # INTENTIONALLY VULNERABLE: cookie without Secure/HttpOnly/SameSite
    resp.set_cookie("sessionid", "abc123insecure")
    return resp


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # INTENTIONALLY VULNERABLE: reflected XSS, no output encoding
    return f"""
    <html><body>
    <form action="/search" method="GET">
      <input type="text" name="q" value="{q}">
      <button type="submit">Search</button>
    </form>
    <p>Results for: {q}</p>
    </body></html>
    """


@app.route("/contact", methods=["GET", "POST"])
def contact():
    return """
    <form action="/contact" method="POST">
      <input type="text" name="name">
      <textarea name="message"></textarea>
      <button type="submit">Send</button>
    </form>
    """


@app.route("/backup")
def backup():
    # INTENTIONALLY VULNERABLE: exposed backup path
    return "id,username,password\n1,admin,admin123\n", 200, {"Content-Type": "text/plain"}


@app.route("/robots.txt")
def robots():
    return "User-agent: *\nDisallow: /backup\nDisallow: /admin\n", 200, {"Content-Type": "text/plain"}


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001, debug=False)
