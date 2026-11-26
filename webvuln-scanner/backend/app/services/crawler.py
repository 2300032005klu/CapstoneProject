"""
Real breadth-first web crawler, scoped strictly to the authorized target
hostname, respecting max depth / max page limits.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from bs4 import BeautifulSoup

from app.config import settings
from app.utils.http_client import SafeHttpClient, SafeResponse
from app.utils.logging import get_logger
from app.utils.url_utils import get_hostname, normalize_url, resolve_link, same_origin

logger = get_logger(__name__)


@dataclass
class CrawledPage:
    url: str
    parent_url: str | None
    depth: int
    method: str
    status_code: int | None
    content_type: str | None
    response_time_ms: float | None
    html: str = ""
    error: str | None = None
    response: SafeResponse | None = None


@dataclass
class CrawlResult:
    pages: list[CrawledPage] = field(default_factory=list)


def crawl(
    start_url: str,
    max_depth: int,
    max_pages: int,
    client: SafeHttpClient,
    on_page=None,
) -> CrawlResult:
    """Breadth-first crawl starting at start_url, confined to its hostname.

    `on_page` is an optional callback(CrawledPage) invoked as each page is
    fetched, useful for live progress updates.
    """
    result = CrawlResult()
    target_host = get_hostname(start_url)
    if not target_host:
        return result

    start_url = normalize_url(start_url)
    max_depth = min(max_depth, settings.MAX_CRAWL_DEPTH_LIMIT)
    max_pages = min(max_pages, settings.MAX_PAGES_LIMIT)
    visited: set[str] = set()
    scheduled = {start_url}
    queue: deque[tuple[str, str | None, int]] = deque([(start_url, None, 0)])

    while queue and len(result.pages) < max_pages:
        url, parent, depth = queue.popleft()
        if url in visited:
            continue
        visited.add(url)

        resp, error = client.get(url)
        if error or resp is None:
            page = CrawledPage(
                url=url, parent_url=parent, depth=depth, method="GET",
                status_code=None, content_type=None, response_time_ms=None, error=error,
            )
            result.pages.append(page)
            if on_page:
                on_page(page)
            logger.warning(f"Crawl error on {url}: {error}")
            continue

        final_url = normalize_url(resp.url)
        if not same_origin(final_url, start_url):
            continue
        if final_url != url and final_url in visited:
            continue
        visited.add(final_url)
        page = CrawledPage(
            url=resp.url,
            parent_url=parent,
            depth=depth,
            method="GET",
            status_code=resp.status_code,
            content_type=resp.content_type,
            response_time_ms=resp.elapsed_ms,
            html=resp.text if "html" in (resp.content_type or "") else "",
            response=resp,
        )
        result.pages.append(page)
        if on_page:
            on_page(page)

        if depth >= max_depth or not page.html:
            continue

        try:
            soup = BeautifulSoup(page.html, "html.parser")
        except Exception:  # noqa: BLE001
            continue

        for a in soup.find_all("a", href=True):
            link = resolve_link(page.url, a["href"])
            if not link or link in visited or link in scheduled:
                continue
            if not same_origin(link, start_url):
                continue
            if len(scheduled) >= max_pages:
                break
            queue.append((link, page.url, depth + 1))
            scheduled.add(link)

    return result
