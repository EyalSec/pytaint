"""pytaint: dynamic taint tracking for Python, by EyalSec.

Mark untrusted input with :func:`taint`, call :func:`install`, and pytaint
stops (or reports) the moment that input reaches a SQL query, a shell
command, eval/exec, pickle.loads, a file path or an outbound request host.
"""

from ._core import (
    TaintedBytes,
    TaintedStr,
    is_tainted,
    join,
    register_sanitizer,
    sanitize,
    scope,
    sources_of,
    taint,
    untaint,
)
from ._report import TaintViolation, Violation, capture, on_violation
from ._sinks import SINKS, install, installed, uninstall

__version__ = "0.1.2"

TaintViolation.__module__ = "pytaint"
Violation.__module__ = "pytaint"
TaintedStr.__module__ = "pytaint"
TaintedBytes.__module__ = "pytaint"

__all__ = [
    "SINKS",
    "TaintViolation",
    "TaintedBytes",
    "TaintedStr",
    "Violation",
    "capture",
    "install",
    "installed",
    "is_tainted",
    "join",
    "on_violation",
    "register_sanitizer",
    "sanitize",
    "scope",
    "sources_of",
    "taint",
    "uninstall",
    "untaint",
]
