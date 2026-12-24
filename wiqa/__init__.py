"""Wiqa (وِقاء): in-app protection for FastAPI, Starlette, Flask and Django against NoSQL and SQL injection, ReDoS and XSS."""
from . import driver_guard
from .context import WiqaBlocked
from .detect import Finding, regex_risk, scan_form, scan_json, scan_query, xss_risk
from .idor import owned_by, set_user
from .messages import explain
from .middleware import WiqaMiddleware, install_guards
from .wsgi import WiqaWSGIMiddleware

__all__ = [
    "Finding", "WiqaBlocked", "WiqaMiddleware", "WiqaWSGIMiddleware", "explain", "install_guards", "owned_by", "set_user",
    "regex_risk", "scan_form", "scan_json", "scan_query", "xss_risk",
]
__version__ = "0.12.1"

driver_guard.install_connects()
