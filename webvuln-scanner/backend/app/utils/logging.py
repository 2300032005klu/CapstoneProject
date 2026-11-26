"""
Centralized logging configuration. Includes a filter that masks obvious
secrets (passwords, tokens, cookies, API keys) so they never end up in
log files, even accidentally.
"""
from __future__ import annotations

import logging
import re
import sys

_SECRET_PATTERNS = [
    re.compile(r"(password\s*[=:]\s*)([^\s,&\"']+)", re.IGNORECASE),
    re.compile(r"(passwd\s*[=:]\s*)([^\s,&\"']+)", re.IGNORECASE),
    re.compile(r"(authorization:\s*bearer\s+)([^\s]+)", re.IGNORECASE),
    re.compile(r"(api[_-]?key\s*[=:]\s*)([^\s,&\"']+)", re.IGNORECASE),
    re.compile(r"((?:oauth_)?(?:code|state|nonce|code_verifier|id_token|access_token|refresh_token|client_secret)\s*[=:]\s*)([^\s,&\"']+)", re.IGNORECASE),
    re.compile(r"(set-cookie:\s*[^=]+=)([^;]+)", re.IGNORECASE),
    re.compile(r"(cookie:\s*[^=]+=)([^;]+)", re.IGNORECASE),
]


class SecretMaskingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        masked = mask_secrets(msg)
        record.msg = masked
        record.args = ()
        return True


def mask_secrets(message: str) -> str:
    for pattern in _SECRET_PATTERNS:
        message = pattern.sub(lambda m: f"{m.group(1)}***MASKED***", message)
    return message


def configure_logging(level: int = logging.INFO) -> None:
    root = logging.getLogger()
    if not root.handlers:
        root.setLevel(level)
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s - %(message)s", "%Y-%m-%d %H:%M:%S"))
        root.addHandler(handler)
    for logger in (root, logging.getLogger("uvicorn.access")):
        for handler in logger.handlers:
            if not any(isinstance(item, SecretMaskingFilter) for item in handler.filters):
                handler.addFilter(SecretMaskingFilter())


def get_logger(name: str) -> logging.Logger:
    configure_logging()
    return logging.getLogger(name)


def mask_cookie_value(value: str) -> str:
    """Mask a cookie's value for safe storage in evidence/reports, keeping
    just enough to show a value was present."""
    if not value:
        return ""
    if len(value) <= 6:
        return "*" * len(value)
    return value[:3] + "***MASKED***" + value[-3:]
