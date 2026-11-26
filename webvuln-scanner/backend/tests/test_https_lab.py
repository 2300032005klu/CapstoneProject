import secrets
import threading

from werkzeug.serving import WSGIRequestHandler, make_server

from app.utils.http_client import SafeHttpClient
from lab.fixtures import create_fixture_app
from lab.https import create_lab_certificate


class QuietHandler(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass


def test_https_requires_explicit_lab_ca_and_preserves_verification(tmp_path):
    ca, cert, key = create_lab_certificate(tmp_path)
    fixture = create_fixture_app({"1": {"username": secrets.token_hex(4), "password": secrets.token_urlsafe(20)}})
    server = make_server("127.0.0.1", 0, fixture, ssl_context=(str(cert), str(key)), request_handler=QuietHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"https://127.0.0.1:{server.server_port}/"
    default = SafeHttpClient(target_url=url, requests_per_second=0)
    trusted = SafeHttpClient(target_url=url, requests_per_second=0, ca_file=str(ca))
    try:
        response, error = default.get(url)
        assert response is None and error == "TLS certificate verification failed."
        response, error = trusted.get(url)
        assert error is None and response.status_code == 200 and response.tls_certificate
        assert response.url == url
    finally:
        default.close()
        trusted.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
