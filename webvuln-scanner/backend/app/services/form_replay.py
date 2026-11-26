"""Preserve ordinary hidden fields; refresh recognizable CSRF fields before each probe."""
from app.services.form_detector import extract_forms


def is_csrf_field(name):
    name = name.lower().replace("-", "_")
    return "csrf" in name or name in {"_token", "authenticity_token", "__requestverificationtoken"}


class FormReplayError(RuntimeError):
    pass


class FormReplayClient:
    def __init__(self, client, page_url, form):
        self.client, self.page_url, self.form = client, page_url, form
        self.csrf_names = {p.name for p in form.parameters if is_csrf_field(p.name)}

    def _values(self, values):
        values = dict(values or {})
        if not self.csrf_names:
            return values
        response, error = self.client.get(self.page_url)
        if error or response is None or response.status_code != 200 or response.truncated:
            raise FormReplayError("CSRF form refresh failed; probe was not submitted.")
        matches = [form for form in extract_forms(self.page_url, response.text)
                   if form.action == self.form.action and form.method == self.form.method
                   and {p.name for p in form.parameters} == {p.name for p in self.form.parameters}]
        if len(matches) != 1:
            raise FormReplayError("CSRF form could not be matched unambiguously.")
        fresh = {p.name: p.default_value for p in matches[0].parameters
                 if p.input_type == "hidden" or p.name in self.csrf_names}
        if any(not fresh.get(name) for name in self.csrf_names):
            raise FormReplayError("Required CSRF field is missing; probe was not submitted.")
        values.update(fresh)
        return values

    def get(self, url, params=None):
        return self._check_result(self.client.get(url, params=self._values(params)))

    def post(self, url, data=None):
        return self._check_result(self.client.post(url, data=self._values(data)))

    def _check_result(self, result):
        response, error = result
        if self.csrf_names and response is not None and response.status_code in {401, 403, 419}:
            raise FormReplayError("Protected form replay was denied; detection coverage is incomplete.")
        return result
