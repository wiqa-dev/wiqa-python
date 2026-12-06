"""Wiqa (وِقاء): in-app protection against MongoDB injection for FastAPI / Starlette."""
from .detect import Finding, regex_risk, scan_json, scan_query
from .messages import explain
from .middleware import WiqaMiddleware

__all__ = ["Finding", "WiqaMiddleware", "explain", "regex_risk", "scan_json", "scan_query"]
__version__ = "0.1.0"
