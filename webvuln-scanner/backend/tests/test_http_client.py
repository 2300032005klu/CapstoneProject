import httpx
import pytest

from app.config import settings
from app.utils import validation
from app.utils.http_client import PinnedTransport, SafeHttpClient, ScanStopped


@pytest.fixture(autouse=True)
def lab_policy(monkeypatch):
    monkeypatch.setattr(settings, "AUTHORIZED_TARGETS", "localhost,127.0.0.1,::1,lab.test")
    monkeypatch.setattr(validation, "_resolve_all", lambda host: ["127.0.0.1"])


def test_redirect_cannot_escape_port_or_host():
    for destination in ["http://example.com/", "http://localhost:9000/", "https://localhost/"]:
        requests = []
        def handler(request):
            requests.append(request)
            return httpx.Response(302, headers={"location": destination})
        client = SafeHttpClient(target_url="http://localhost/", requests_per_second=0, transport=httpx.MockTransport(handler))
        response, error = client.get("http://localhost/")
        assert response is None and "origin" in error
        assert len(requests) == client.request_count == 1
        client.close()


def test_same_origin_redirect_and_query_preservation():
    seen = []
    def handler(request):
        seen.append(request)
        if request.url.path == "/":
            assert request.url.params["fixed"] == "1"
            return httpx.Response(302, headers={"location": "/done"})
        return httpx.Response(200, text="ok")
    client = SafeHttpClient(requests_per_second=0, transport=httpx.MockTransport(handler))
    response, error = client.get("http://localhost/?fixed=1", params={"q": "test"})
    assert error is None and response.url == "http://localhost/done"
    assert client.request_count == 2
    client.close()


def test_request_budget_counts_network_failures():
    def handler(request):
        raise httpx.ConnectError("offline", request=request)
    client = SafeHttpClient(max_requests=1, requests_per_second=0, transport=httpx.MockTransport(handler))
    assert client.get("http://localhost/")[1]
    with pytest.raises(ScanStopped, match="request limit"):
        client.get("http://localhost/")
    assert client.request_count == 1
    client.close()


def test_response_stream_is_closed_at_limit(monkeypatch):
    monkeypatch.setattr(settings, "MAX_RESPONSE_BYTES", 8192)
    class Stream(httpx.SyncByteStream):
        count = 0
        closed = False
        def __iter__(self):
            for _ in range(100):
                self.count += 1
                yield b"x" * 8192
        def close(self):
            self.closed = True
    stream = Stream()
    client = SafeHttpClient(requests_per_second=0, transport=httpx.MockTransport(lambda r: httpx.Response(200, stream=stream)))
    response, error = client.get("http://localhost/")
    assert not error and response.truncated and len(response.text) == 8192
    assert stream.count == 1 and stream.closed
    client.close()


def test_cancel_sends_no_request():
    client = SafeHttpClient(should_cancel=lambda: True)
    with pytest.raises(ScanStopped, match="cancelled"):
        client.get("http://localhost/")
    assert client.request_count == 0
    client.close()


def test_pinned_transport_retains_host_and_tls_sni(monkeypatch):
    seen = []
    def handle(self, request):
        seen.append(request)
        return httpx.Response(200)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", handle)
    transport = PinnedTransport()
    transport.handle_request(httpx.Request("GET", "https://lab.test:8443/", extensions={"validated_ip": "127.0.0.1"}))
    assert seen[0].url.host == "127.0.0.1"
    assert seen[0].url.port == 8443
    assert seen[0].headers["host"] == "lab.test:8443"
    assert seen[0].extensions["sni_hostname"] == "lab.test"
    transport.close()


def test_changed_dns_is_rejected_before_transport(monkeypatch):
    monkeypatch.setattr(validation, "_resolve_all", lambda host: ["8.8.8.8"])
    client = SafeHttpClient(requests_per_second=0, transport=httpx.MockTransport(lambda r: pytest.fail("Must not connect")))
    assert "blocked" in client.get("http://lab.test/")[1]
    assert client.request_count == 0
    client.close()
