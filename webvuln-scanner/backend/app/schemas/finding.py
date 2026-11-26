"""Common validated finding contract at the module-to-storage boundary."""
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field

from app.models.vulnerability import Confidence, Severity
from app.services.remediation import get_remediation
from app.services.severity import get_baseline


class Finding(BaseModel):
    type: str = Field(min_length=1)
    title: str = Field(min_length=1)
    url: str = Field(min_length=1)
    method: Literal["GET", "POST"] = "GET"
    parameter: str | None = None
    evidence: str = Field(min_length=1)
    scanner_module: str = Field(min_length=1)
    status: Literal["Potential", "Observed"] = "Potential"
    severity: Severity
    confidence: Confidence
    description: str
    impact: str
    remediation: str = Field(min_length=1)
    references: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @classmethod
    def create(cls, *, module, url, evidence, title, vuln_type=None, method="GET", parameter=None, status=None):
        kind = vuln_type or title
        severity, confidence = get_baseline(kind)
        guidance = get_remediation(kind)
        return cls(type=kind, title=title, url=url, evidence=evidence, method=method,
                   parameter=parameter, scanner_module=module, severity=severity, confidence=confidence,
                   status=status or ("Potential" if module in {"sqli", "xss", "dirs"} else "Observed"),
                   description=guidance.description, impact=guidance.impact,
                   remediation=guidance.remediation, references=guidance.references)

    @property
    def cookie_name(self):
        """Compatibility for callers of the original cookie detector."""
        return self.parameter

    @classmethod
    def from_detection(cls, module, detection, *, url=None, method="GET", vuln_type=None, title=None):
        if isinstance(detection, cls):
            updates = {}
            if url:
                updates["url"] = url
            if module == "cookies":
                updates["method"] = method
            return detection.model_copy(update=updates)
        kind = vuln_type or detection.title
        return cls.create(
            module=module, vuln_type=kind, title=title or getattr(detection, "title", kind),
            url=url or detection.url, method=getattr(detection, "method", method),
            parameter=getattr(detection, "parameter", getattr(detection, "cookie_name", None)),
            evidence=detection.evidence,
        )
