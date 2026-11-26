from app.services.form_detector import extract_forms, extract_get_parameters


LOGIN_HTML = """
<html><body>
<form action="/login" method="POST">
  <input type="text" name="username" value="">
  <input type="password" name="password" value="">
  <button type="submit">Login</button>
</form>
</body></html>
"""


def test_extract_forms_finds_login_form():
    forms = extract_forms("http://localhost:3000/login", LOGIN_HTML)
    assert len(forms) == 1
    form = forms[0]
    assert form.method == "POST"
    assert form.action.endswith("/login")
    names = {p.name for p in form.parameters}
    assert names == {"username", "password"}


def test_extract_get_parameters_from_query_string():
    params = extract_get_parameters("http://localhost:3000/search?q=test&category=books")
    names = {p.name for p in params}
    assert names == {"q", "category"}


def test_extract_forms_empty_html():
    assert extract_forms("http://localhost:3000/", "") == []
