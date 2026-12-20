"""What happens when tainted data reaches a sink."""

import logging
import os
import sysconfig
import threading
import traceback
from contextlib import contextmanager

from ._core import TaintedBytes, TaintedStr, _plain, registry

logger = logging.getLogger("pytaint")

_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
_STDLIB_DIRS = tuple(
    {os.path.realpath(p) for p in (sysconfig.get_paths().get("stdlib"), sysconfig.get_paths().get("platstdlib")) if p}
)


class Violation:
    """One tainted value reaching one sink."""

    def __init__(self, kind, sink, value, sources, via, stack):
        self.kind = kind          # "sql", "shell", "code", "deserialization", "path", "ssrf"
        self.sink = sink          # e.g. "sqlite3.Cursor.execute"
        self.value = value        # the value that reached the sink (plain copy)
        self.sources = tuple(sorted(sources))
        self.via = via            # "type": the value itself is tainted; "match": tainted text found inside it
        self.stack = stack        # list of traceback.FrameSummary, outermost first
        frame = _pick_frame(stack)
        self.filename = frame.filename if frame else None
        self.lineno = frame.lineno if frame else None
        self.function = frame.name if frame else None
        self.line = frame.line if frame else None

    @property
    def location(self):
        if self.filename is None:
            return "<unknown>"
        return "%s:%s" % (self.filename, self.lineno)

    def __str__(self):
        shown = repr(self.value)
        if len(shown) > 200:
            shown = shown[:197] + "..."
        return "tainted data from %s reached %s (%s) at %s in %s(): %s" % (
            ", ".join(self.sources) or "an untrusted source",
            self.sink,
            self.kind,
            self.location,
            self.function,
            shown,
        )

    def __repr__(self):
        return "<Violation %s %s from %s at %s>" % (self.kind, self.sink, list(self.sources), self.location)

    def as_dict(self):
        return {
            "kind": self.kind,
            "sink": self.sink,
            "value": self.value if isinstance(self.value, str) else repr(self.value),
            "sources": list(self.sources),
            "via": self.via,
            "filename": self.filename,
            "lineno": self.lineno,
            "function": self.function,
            "line": self.line,
        }


class TaintViolation(Exception):
    """Raised in ``mode="raise"`` when tainted data reaches a sink."""

    def __init__(self, violation):
        super().__init__(str(violation))
        self.violation = violation


def _is_internal(filename):
    path = os.path.realpath(filename)
    return path.startswith(_PKG_DIR + os.sep) or path == _PKG_DIR


def _is_library(filename):
    path = os.path.realpath(filename)
    if "site-packages" in path or "dist-packages" in path:
        return True
    return any(path.startswith(d + os.sep) for d in _STDLIB_DIRS)


def _pick_frame(stack):
    frames = [f for f in stack if not _is_internal(f.filename)]
    for f in reversed(frames):
        if not _is_library(f.filename) and not f.filename.startswith("<"):
            return f
    for f in reversed(frames):
        if not f.filename.startswith("<"):
            return f
    return frames[-1] if frames else None


# --------------------------------------------------------------------------
# Configuration and dispatch
# --------------------------------------------------------------------------

class _Config:
    mode = "raise"
    callbacks = []
    captures = []


config = _Config()
_local = threading.local()


def on_violation(callback):
    """Register ``callback(violation)`` to run on every violation. Returns the callback."""
    config.callbacks.append(callback)
    return callback


@contextmanager
def capture():
    """Collect violations in a list instead of raising, for tests::

        with pytaint.capture() as found:
            run_the_code()
        assert found[0].kind == "sql"
    """
    found = []
    config.captures.append(found)
    try:
        yield found
    finally:
        config.captures.remove(found)


@contextmanager
def in_sink():
    """Mark that a sink is running, so nested sinks (os.popen -> subprocess) report once."""
    depth = getattr(_local, "depth", 0)
    _local.depth = depth + 1
    try:
        yield depth == 0
    finally:
        _local.depth = depth


def nested():
    return getattr(_local, "depth", 0) > 0


def find_taint(value, kind):
    """Return (sources, via, spans) when ``value`` carries taint for ``kind``, else None.

    ``spans`` lists (start, end) character ranges known to be tainted, or None
    when the whole value is tainted except a known clean prefix.
    """
    if isinstance(value, (TaintedStr, TaintedBytes)):
        if value._pt_sources and kind not in value._pt_safe:
            return set(value._pt_sources), "type", [(value._pt_prefix, len(value))]
        return None
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError:
            return None
    if isinstance(value, str):
        hits = registry.find(value, kind)
        if hits:
            sources = set()
            for _s, _e, src in hits:
                sources |= src
            return sources, "match", [(s, e) for s, e, _src in hits]
    return None


def report(kind, sink, value, sources, via):
    """Build the Violation and either raise it or hand it to the reporters."""
    stack = traceback.extract_stack()[:-1]
    violation = Violation(kind, sink, _plain(value), sources, via, stack)
    for found in list(config.captures):
        found.append(violation)
    for cb in list(config.callbacks):
        try:
            cb(violation)
        except Exception:  # a broken callback must not break the application
            logger.exception("pytaint violation callback failed")
    if config.captures:
        return violation
    if config.mode == "raise":
        raise TaintViolation(violation)
    logger.warning("%s\n%s", violation, "".join(traceback.format_list(stack[-8:])).rstrip())
    return violation


def check(kind, sink, value):
    """Report ``value`` if it is tainted for sink kind ``kind``."""
    found = find_taint(value, kind)
    if found:
        sources, via, _spans = found
        report(kind, sink, value, sources, via)
        return True
    return False
