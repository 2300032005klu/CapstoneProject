from app.utils.validation import validate_target_url


def test_allows_localhost():
    result = validate_target_url("http://localhost:3000/")
    assert result.allowed is True


def test_allows_127_0_0_1():
    result = validate_target_url("http://127.0.0.1:8080/")
    assert result.allowed is True


def test_rejects_javascript_scheme():
    result = validate_target_url("javascript:alert(1)")
    assert result.allowed is False


def test_rejects_file_scheme():
    result = validate_target_url("file:///etc/passwd")
    assert result.allowed is False


def test_rejects_cloud_metadata_endpoint():
    result = validate_target_url("http://169.254.169.254/latest/meta-data/")
    assert result.allowed is False


def test_rejects_arbitrary_public_domain():
    # example.com resolves publicly and is not in the allowlist -- must be rejected
    result = validate_target_url("http://example.com/")
    assert result.allowed is False
