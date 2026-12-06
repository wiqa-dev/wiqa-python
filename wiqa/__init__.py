"""Wiqa (وِقاء): in-app protection for FastAPI, Starlette, Flask and Django against NoSQL and SQL injection, ReDoS and XSS."""
from .context import WiqaBlocked
from .detect import Finding, regex_risk, scan_form, scan_json, scan_query, xss_risk
from .messages import explain
from .middleware import WiqaMiddleware, install_guards
from .wsgi import WiqaWSGIMiddleware

__all__ = [
    "Finding", "WiqaBlocked", "WiqaMiddleware", "WiqaWSGIMiddleware", "explain", "install_guards",
    "regex_risk", "scan_form", "scan_json", "scan_query", "xss_risk",
]
__version__ = "0.4.0"
