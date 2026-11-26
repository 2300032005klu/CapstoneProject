"""
Very limited, safe directory/path exposure checker. Only checks a small,
configurable list of common paths -- NOT large-scale brute forcing.
Also parses robots.txt for informational disclosure of interesting paths.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin
from dataclasses import dataclass
from app.schemas.finding import Finding

from app.utils.http_client import SafeHttpClient
from app.utils.url_utils import normalize_url

# Small, fixed, well-known path list. Intentionally short.
COMMON_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/admin",
    "/administrator",
    "/uploads",
    "/backup",
    "/backups",
    "/.env",
    "/.git/HEAD",
    "/config.php.bak",
    "/wp-admin",
    "/server-status",
]

DIRECTORY_LISTING_MARKERS = [
    re.compile(r"Index of /", re.I),
    re.compile(r"<title>Directory listing for", re.I),
    re.compile(r"Parent Directory</a>", re.I),
]

SENSITIVE_PATH_STATUS_OK = {200}


@dataclass
class DirFinding:
    title: str
    url: str
    evidence: str


def check_common_paths(client: SafeHttpClient, base_url: str) -> tuple[list[Finding], list[str]]:
    """Returns (findings, checked_urls)."""
    findings: list[DirFinding] = []
    checked: list[str] = []

    for path in COMMON_PATHS:
        url = normalize_url(urljoin(base_url, path))
        checked.append(url)
        resp, err = client.get(url)
        if err or resp is None:
            continue

        if resp.status_code in SENSITIVE_PATH_STATUS_OK and path not in ("/robots.txt", "/sitemap.xml"):
            is_listing = any(p.search(resp.text) for p in DIRECTORY_LISTING_MARKERS)
            if is_listing:
                findings.append(
                    DirFinding(
                        title="Directory Listing Enabled",
                        url=url,
                        evidence=f"Requesting {url} returned HTTP {resp.status_code} with directory-listing markup present.",
                    )
                )
            elif normalize_url(resp.url) == url and (
                (path == "/.git/HEAD" and re.match(r"^ref: refs/heads/", resp.text))
                or (path == "/.env" and re.search(r"(?m)^(?:DB_HOST|DB_PASSWORD|SECRET_KEY|APP_KEY)=", resp.text))
                or (path in {"/backup", "/backups", "/config.php.bak"} and re.search(r"(?im)^(?:CREATE TABLE |INSERT INTO |id,username,password|<\?php)", resp.text))
            ):
                findings.append(
                    DirFinding(
                        title="Exposed Sensitive Path",
                        url=url,
                        evidence=f"Requesting {url} returned HTTP 200 with a recognizable backup/configuration signature. Content values are omitted.",
                    )
                )

    return [Finding.from_detection("dirs", finding) for finding in findings], checked


def check_robots_txt(client: SafeHttpClient, base_url: str) -> list[Finding]:
    url = normalize_url(urljoin(base_url, "/robots.txt"))
    resp, err = client.get(url)
    if err or resp is None or resp.status_code != 200:
        return []

    disallowed = re.findall(r"(?im)^Disallow:\s*(\S+)", resp.text)
    interesting = [p for p in disallowed if p not in ("", "/")]
    if not interesting:
        return []

    return [
        Finding.create(module="dirs",
            title="Robots.txt Discloses Sensitive Paths",
            url=url,
            evidence=f"robots.txt at {url} lists {len(interesting)} disallowed path(s), e.g.: {', '.join(interesting[:10])}",
        )
    ]
