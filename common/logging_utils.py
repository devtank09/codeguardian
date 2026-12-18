"""Structured logging with a correlation id (scan_id) that follows a request across services."""
from __future__ import annotations

import contextvars
import json
import logging
import os
import sys
import time

correlation_id: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="-")


# service (cloud role) name; docker-compose sets SERVICE_NAME per container (§7.4 log schema)
_SERVICE = os.environ.get("SERVICE_NAME", "codeguardian")


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        from opentelemetry import trace  # api only; ids are present once common.tracing is set up

        ctx = trace.get_current_span().get_span_context()
        data = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)),
            "level": record.levelname,
            "service": _SERVICE,
            "logger": record.name,
            "scan_id": correlation_id.get(),
            "correlation_id": correlation_id.get(),
            "event": record.getMessage(),
            "trace_id": format(ctx.trace_id, "032x") if ctx.is_valid else None,
            "span_id": format(ctx.span_id, "016x") if ctx.is_valid else None,
        }
        if record.exc_info:
            data["exc"] = self.formatException(record.exc_info)
        return json.dumps(data)


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        h = logging.StreamHandler(sys.stderr)
        h.setFormatter(_JsonFormatter())
        logger.addHandler(h)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


_SECRET_PATTERNS = None


def mask_secret(text: str) -> str:
    """Mask the middle of anything that looks like a credential value."""
    import re

    global _SECRET_PATTERNS
    if _SECRET_PATTERNS is None:
        _SECRET_PATTERNS = re.compile(
            r"""((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\s*[:=]\s*['"])([^'"]{4,})(['"])""",
            re.IGNORECASE,
        )

    def _m(m):
        v = m.group(2)
        return f"{m.group(1)}{v[:2]}{'*' * max(4, len(v) - 4)}{v[-2:]}{m.group(3)}"

    text = _SECRET_PATTERNS.sub(_m, text)
    text = re.sub(r"(AKIA[0-9A-Z]{4})[0-9A-Z]{12}", r"\1************", text)
    text = re.sub(r"(gh[pousr]_[A-Za-z0-9]{4})[A-Za-z0-9]{20,}", r"\1****************", text)
    return text
