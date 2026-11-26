"""Simple form login and identity verification for operator-configured local labs."""
import json
import os
from urllib.parse import urljoin

from app.services.form_detector import extract_forms
from app.utils.url_utils import normalize_url, same_origin


class TargetSessionError(RuntimeError):
    pass


def scoped_path(profile, path):
    url = urljoin(profile.origin + "/", path)
    if not same_origin(url, profile.origin):
        raise TargetSessionError("Configured lab endpoint is outside the approved origin.")
    return url


def _secret(env_name):
    value = os.environ.get(env_name)
    if not value or "\r" in value or "\n" in value:
        raise TargetSessionError("Required lab credential/header environment value is missing or invalid.")
    return value


def response_json(response, error, expected_url):
    if error or response is None or response.status_code != 200 or response.truncated:
        raise TargetSessionError("Lab identity/resource verification failed; response is incomplete or denied.")
    if normalize_url(response.url) != normalize_url(expected_url):
        raise TargetSessionError("Lab identity/resource redirected unexpectedly.")
    if response.content_type.split(";", 1)[0].strip().lower() != "application/json":
        raise TargetSessionError("Lab identity/resource must return the configured JSON representation.")
    try:
        data = json.loads(response.text)
    except ValueError:
        raise TargetSessionError("Invalid lab JSON response.") from None
    if not isinstance(data, dict):
        raise TargetSessionError("Invalid lab identity/resource object.")
    return data


def verify_identity(client, profile, name):
    url = scoped_path(profile, profile.identity_path)
    data = response_json(*client.get(url), expected_url=url)
    if str(data.get(profile.identity_field)) != profile.identities[name].identity_id:
        raise TargetSessionError("Target session identity does not match the configured lab user.")


def authenticate(client, profile, name):
    identity = profile.identities[name]
    client.client.cookies.clear()
    for header, env_name in identity.headers_env.items():
        client.client.headers[header] = _secret(env_name)
    url = scoped_path(profile, profile.login_path)
    page, error = client.get(url)
    if error or page is None or page.status_code != 200 or page.truncated:
        raise TargetSessionError("Lab login form could not be loaded.")
    forms = [form for form in extract_forms(url, page.text) if form.method == "POST" and form.action == url
             and {profile.username_field, profile.password_field} <= {p.name for p in form.parameters}]
    if len(forms) != 1:
        raise TargetSessionError("Expected one configured lab login form.")
    values = {p.name: p.default_value or "" for p in forms[0].parameters}
    values[profile.username_field] = _secret(identity.username_env)
    values[profile.password_field] = _secret(identity.password_env)
    response, error = client.post(url, data=values)
    if error or response is None or not 200 <= response.status_code < 300 or response.truncated:
        raise TargetSessionError("Target authentication failed; scan was not continued anonymously.")
    verify_identity(client, profile, name)


class TargetSessions:
    def __init__(self, profile, primary_client, client_factory):
        self.profile = profile
        self.client_factory = client_factory
        self.clients = {profile.primary_identity: primary_client}
        authenticate(primary_client, profile, profile.primary_identity)

    def get(self, name):
        if name not in self.clients:
            client = self.client_factory()
            self.clients[name] = client  # cleanup includes failed authentication
            authenticate(client, self.profile, name)
        verify_identity(self.clients[name], self.profile, name)
        return self.clients[name]

    def close(self):
        for client in self.clients.values():
            client.close()
