from app.services.severity import get_baseline, severity_rank
from app.models.vulnerability import Severity, Confidence


def test_sql_injection_baseline_is_high():
    sev, conf = get_baseline("SQL Injection")
    assert sev == Severity.HIGH


def test_unknown_type_defaults_to_informational():
    sev, conf = get_baseline("Something Made Up")
    assert sev == Severity.INFO
    assert conf == Confidence.LOW


def test_severity_rank_ordering():
    assert severity_rank(Severity.CRITICAL) > severity_rank(Severity.HIGH)
    assert severity_rank(Severity.HIGH) > severity_rank(Severity.MEDIUM)
    assert severity_rank(Severity.MEDIUM) > severity_rank(Severity.LOW)
    assert severity_rank(Severity.LOW) > severity_rank(Severity.INFO)
