from app.utils.url_utils import normalize_url, resolve_link, same_scope, get_hostname


def test_normalize_removes_fragment():
    assert normalize_url("http://localhost:3000/page#section") == "http://localhost:3000/page"


def test_normalize_strips_default_port_http():
    assert normalize_url("http://localhost:80/x") == "http://localhost/x"


def test_normalize_strips_default_port_https():
    assert normalize_url("https://localhost:443/x") == "https://localhost/x"


def test_resolve_link_relative():
    result = resolve_link("http://localhost:3000/a/b", "../c")
    assert result == "http://localhost:3000/a/c" or result == "http://localhost:3000/c"


def test_resolve_link_rejects_javascript_scheme():
    assert resolve_link("http://localhost:3000/", "javascript:alert(1)") is None


def test_resolve_link_rejects_mailto():
    assert resolve_link("http://localhost:3000/", "mailto:test@example.com") is None


def test_same_scope():
    assert same_scope("http://localhost:3000/a", "localhost") is True
    assert same_scope("http://evil.example.com/a", "localhost") is False


def test_get_hostname():
    assert get_hostname("http://localhost:3000/x") == "localhost"
