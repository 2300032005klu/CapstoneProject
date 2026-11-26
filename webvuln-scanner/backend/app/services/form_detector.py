"""
Parses <form> elements (and their <input>/<textarea>/<select> children)
out of a page's HTML, plus discovers GET parameters from the URL's own
query string.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

from bs4 import BeautifulSoup

from app.utils.url_utils import resolve_link, same_origin


@dataclass
class DetectedParameter:
    name: str
    input_type: str = "text"
    default_value: str | None = None


@dataclass
class DetectedForm:
    action: str
    method: str
    parameters: list[DetectedParameter] = field(default_factory=list)


def extract_forms(page_url: str, html: str) -> list[DetectedForm]:
    if not html:
        return []
    try:
        soup = BeautifulSoup(html, "html.parser")
    except Exception:  # noqa: BLE001
        return []

    forms: list[DetectedForm] = []
    seen = set()
    for form_tag in soup.find_all("form"):
        raw_action = form_tag.get("action") or page_url
        action = resolve_link(page_url, raw_action)
        if not action or not same_origin(action, page_url):
            continue
        method = (form_tag.get("method") or "GET").upper()
        if method not in ("GET", "POST"):
            method = "GET"

        params: list[DetectedParameter] = []

        for inp in form_tag.find_all("input"):
            name = inp.get("name")
            if not name or inp.has_attr("disabled"):
                continue
            input_type = (inp.get("type") or "text").lower()
            if input_type in {"submit", "button", "reset", "file", "image"}:
                continue
            if input_type in {"checkbox", "radio"} and not inp.has_attr("checked"):
                continue
            params.append(
                DetectedParameter(
                    name=name,
                    input_type=(inp.get("type") or "text").lower(),
                    default_value=inp.get("value"),
                )
            )

        for ta in form_tag.find_all("textarea"):
            name = ta.get("name")
            if not name or ta.has_attr("disabled"):
                continue
            params.append(DetectedParameter(name=name, input_type="textarea", default_value=ta.text))

        for sel in form_tag.find_all("select"):
            name = sel.get("name")
            if not name or sel.has_attr("disabled"):
                continue
            selected_opt = sel.find("option", selected=True) or sel.find("option")
            default_val = selected_opt.get("value", selected_opt.text) if selected_opt else None
            params.append(DetectedParameter(name=name, input_type="select", default_value=default_val))

        key = (action, method, tuple((p.name, p.input_type, p.default_value) for p in params))
        if params and key not in seen:
            forms.append(DetectedForm(action=action, method=method, parameters=params))
            seen.add(key)

    return forms


def extract_get_parameters(url: str) -> list[DetectedParameter]:
    """Treat a URL's own query string as an implicit GET 'form'."""
    qs = urlparse(url).query
    if not qs:
        return []
    parsed = parse_qs(qs, keep_blank_values=True)
    return [DetectedParameter(name=name, input_type="query", default_value=(values[0] if values else ""))
            for name, values in parsed.items()]
