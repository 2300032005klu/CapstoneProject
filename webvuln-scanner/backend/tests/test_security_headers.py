from app.scanners.security_headers import check_headers


def test_detects_all_missing_headers_http():
    findings = check_headers("http://localhost:3000/", {})
    titles = {f.title for f in findings}
    assert "Missing Content-Security-Policy" in titles
    assert "Missing X-Frame-Options" in titles
    # HSTS should NOT be flagged over plain HTTP
    assert "Missing Strict-Transport-Security" not in titles


def test_detects_missing_hsts_over_https():
    findings = check_headers("https://localhost:3000/", {})
    titles = {f.title for f in findings}
    assert "Missing Strict-Transport-Security" in titles


def test_no_findings_when_all_headers_present():
    headers = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
        "Strict-Transport-Security": "max-age=31536000",
    }
    findings = check_headers("https://localhost:3000/", headers)
    assert findings == []
