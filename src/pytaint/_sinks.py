"""Sink checks installed by :func:`pytaint.install`."""

import __future__
import builtins
import functools
import io
import os
import sys
import threading
from urllib.parse import urlsplit

from . import _report
from ._core import _plain, register_sanitizer, registry
from ._report import check, find_taint, in_sink, report

SINKS = ("sqlite3", "subprocess", "os", "eval", "pickle", "open", "http")

_lock = threading.Lock()
_patches = []  # (owner, attribute name, original)
_installed = set()

_FUTURE_MASK = 0
for _feature in __future__.all_feature_names:
    _FUTURE_MASK |= getattr(__future__, _feature).compiler_flag


def _patch(owner, name, replacement):
    original = getattr(owner, name)
    functools.update_wrapper(replacement, original, updated=())
    replacement.__pytaint_original__ = original
    setattr(owner, name, replacement)
    _patches.append((owner, name, original))
    return original


# --------------------------------------------------------------------------
# sqlite3
# --------------------------------------------------------------------------

_sqlite_classes = {}


def _checked_cursor_class(base):
    import sqlite3

    if base in _sqlite_classes:
        return _sqlite_classes[base]

    class CheckedCursor(base):
        def execute(self, sql, *args, **kwargs):
            with in_sink() as outer:
                if outer:
                    check("sql", "sqlite3.Cursor.execute", sql)
                return super().execute(sql, *args, **kwargs)

        def executemany(self, sql, *args, **kwargs):
            with in_sink() as outer:
                if outer:
                    check("sql", "sqlite3.Cursor.executemany", sql)
                return super().executemany(sql, *args, **kwargs)

        def executescript(self, script, *args, **kwargs):
            with in_sink() as outer:
                if outer:
                    check("sql", "sqlite3.Cursor.executescript", script)
                return super().executescript(script, *args, **kwargs)

    CheckedCursor.__name__ = CheckedCursor.__qualname__ = base.__name__
    CheckedCursor.__module__ = base.__module__ if base is not sqlite3.Cursor else "sqlite3"
    _sqlite_classes[base] = CheckedCursor
    return CheckedCursor


def _checked_connection_class(base):
    import sqlite3

    if base in _sqlite_classes:
        return _sqlite_classes[base]

    class CheckedConnection(base):
        def cursor(self, factory=None, *args, **kwargs):
            factory = _checked_cursor_class(factory or sqlite3.Cursor)
            return super().cursor(factory, *args, **kwargs)

        def execute(self, sql, *args, **kwargs):
            with in_sink() as outer:
                if outer:
                    check("sql", "sqlite3.Connection.execute", sql)
                return super().execute(sql, *args, **kwargs)

        def executemany(self, sql, *args, **kwargs):
            with in_sink() as outer:
                if outer:
                    check("sql", "sqlite3.Connection.executemany", sql)
                return super().executemany(sql, *args, **kwargs)

        def executescript(self, script, *args, **kwargs):
            with in_sink() as outer:
                if outer:
                    check("sql", "sqlite3.Connection.executescript", script)
                return super().executescript(script, *args, **kwargs)

    CheckedConnection.__name__ = CheckedConnection.__qualname__ = base.__name__
    CheckedConnection.__module__ = base.__module__ if base is not sqlite3.Connection else "sqlite3"
    _sqlite_classes[base] = CheckedConnection
    return CheckedConnection


def _install_sqlite3():
    import sqlite3
    import sqlite3.dbapi2

    original = sqlite3.connect

    def connect(*args, **kwargs):
        if len(args) > 5:
            args = list(args)
            args[5] = _checked_connection_class(args[5])
        else:
            kwargs["factory"] = _checked_connection_class(kwargs.get("factory") or sqlite3.Connection)
        return original(*args, **kwargs)

    _patch(sqlite3, "connect", connect)
    if sqlite3.dbapi2.connect is original:
        _patch(sqlite3.dbapi2, "connect", connect)


# --------------------------------------------------------------------------
# subprocess, os.system, os.popen
# --------------------------------------------------------------------------

def _install_subprocess():
    import subprocess

    original_init = subprocess.Popen.__init__

    def __init__(self, args, *rest, **kwargs):
        with in_sink() as outer:
            if outer:
                shell = kwargs.get("shell", rest[7] if len(rest) > 7 else False)
                executable = kwargs.get("executable", rest[1] if len(rest) > 1 else None)
                if isinstance(args, (str, bytes)):
                    first = args
                else:
                    try:
                        first = args[0]
                    except (TypeError, IndexError, KeyError):
                        first = None
                if shell:
                    check("shell", "subprocess.Popen(shell=True)", first)
                else:
                    check("shell", "subprocess.Popen argv[0]", first)
                if executable is not None:
                    check("shell", "subprocess.Popen executable", executable)
            original_init(self, args, *rest, **kwargs)

    _patch(subprocess.Popen, "__init__", __init__)


def _install_os():
    original_system = os.system
    original_popen = os.popen

    def system(command):
        with in_sink() as outer:
            if outer:
                check("shell", "os.system", command)
            return original_system(command)

    def popen(cmd, *args, **kwargs):
        with in_sink() as outer:
            if outer:
                check("shell", "os.popen", cmd)
            return original_popen(cmd, *args, **kwargs)

    _patch(os, "system", system)
    _patch(os, "popen", popen)


# --------------------------------------------------------------------------
# eval / exec / compile
# --------------------------------------------------------------------------

def _caller_flags(frame):
    return frame.f_code.co_flags & _FUTURE_MASK


def _install_eval():
    original_eval = builtins.eval
    original_exec = builtins.exec
    original_compile = builtins.compile

    def _run(original, name, mode, source, args, kwargs):
        with in_sink() as outer:
            if outer:
                check("code", name, source)
        frame = sys._getframe(2)
        if not args and "globals" not in kwargs:
            local_ns = frame.f_locals
            if frame.f_code.co_flags & 0x1 and not isinstance(local_ns, dict):
                local_ns = dict(local_ns)  # function scope: eval/exec see a snapshot
            args = (frame.f_globals, local_ns)
        flags = _caller_flags(frame)
        if flags and isinstance(source, (str, bytes)):
            source = original_compile(source, "<string>", mode, flags, True)
        return original(source, *args, **kwargs)

    def eval(source, *args, **kwargs):
        return _run(original_eval, "eval", "eval", source, args, kwargs)

    def exec(source, *args, **kwargs):
        return _run(original_exec, "exec", "exec", source, args, kwargs)

    def compile(source, filename, mode, flags=0, dont_inherit=False, *args, **kwargs):
        with in_sink() as outer:
            if outer:
                check("code", "compile", source)
        if not dont_inherit:
            flags |= _caller_flags(sys._getframe(1))
        return original_compile(source, filename, mode, flags, True, *args, **kwargs)

    _patch(builtins, "eval", eval)
    _patch(builtins, "exec", exec)
    _patch(builtins, "compile", compile)


# --------------------------------------------------------------------------
# pickle
# --------------------------------------------------------------------------

def _install_pickle():
    import pickle

    original_loads = pickle.loads

    def loads(data, *args, **kwargs):
        with in_sink() as outer:
            if outer:
                check("deserialization", "pickle.loads", data)
            return original_loads(data, *args, **kwargs)

    _patch(pickle, "loads", loads)


# --------------------------------------------------------------------------
# open() with a tainted path that walks out of its directory
# --------------------------------------------------------------------------

def _has_dotdot(text, start=0, end=None):
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    segment = text[start:end].replace("\\", "/")
    return ".." in segment.split("/")


def _check_path(sink, path):
    if not isinstance(path, (str, bytes)):
        return
    found = find_taint(path, "path")
    if not found:
        return
    sources, via, spans = found
    if via == "type":
        if _has_dotdot(path):
            report("path", sink, path, sources, via)
    elif any(_has_dotdot(path, s, e) for s, e in spans):
        report("path", sink, path, sources, via)


def _install_open():
    original_open = builtins.open
    io_patched = io.open is original_open

    def open(file, *args, **kwargs):
        with in_sink() as outer:
            if outer:
                _check_path("open", file)
            return original_open(file, *args, **kwargs)

    _patch(builtins, "open", open)
    if io_patched:
        _patch(io, "open", open)


# --------------------------------------------------------------------------
# Outbound requests whose host is tainted
# --------------------------------------------------------------------------

def _netloc_end(text):
    """Index just past the host:port part of a URL (0 when there is none)."""
    parts = urlsplit(text)
    if not parts.netloc:
        return 0
    start = text.find("//")
    return start + 2 + len(parts.netloc) if start != -1 else len(parts.netloc)


def _check_url(sink, url):
    if not isinstance(url, str):
        return
    found = find_taint(url, "ssrf")
    if not found:
        return
    sources, via, spans = found
    end = _netloc_end(_plain(url))
    if end == 0:
        end = len(url)  # no "//host" part: the tainted text decides where the request goes
    if any(start < end for start, _stop in spans):
        report("ssrf", sink, url, sources, via)


def _install_http():
    import http.client
    import urllib.request

    original_init = http.client.HTTPConnection.__init__

    def __init__(self, host, *args, **kwargs):
        with in_sink() as outer:
            if outer:
                check("ssrf", "http.client.HTTPConnection host", host)
            original_init(self, host, *args, **kwargs)

    original_open = urllib.request.OpenerDirector.open

    def open(self, fullurl, *args, **kwargs):
        with in_sink() as outer:
            if outer:
                url = fullurl if isinstance(fullurl, str) else getattr(fullurl, "_pytaint_url", None)
                if url is None and not isinstance(fullurl, str):
                    url = getattr(fullurl, "full_url", None)
                _check_url("urllib.request.urlopen", url)
            return original_open(self, fullurl, *args, **kwargs)

    original_request_init = urllib.request.Request.__init__

    def request_init(self, url, *args, **kwargs):
        # Request parses the URL with regular expressions, which hands back
        # plain strings; keep the URL exactly as the caller built it.
        self._pytaint_url = url
        original_request_init(self, url, *args, **kwargs)

    _patch(http.client.HTTPConnection, "__init__", __init__)
    _patch(urllib.request.OpenerDirector, "open", open)
    _patch(urllib.request.Request, "__init__", request_init)


_INSTALLERS = {
    "sqlite3": _install_sqlite3,
    "subprocess": _install_subprocess,
    "os": _install_os,
    "eval": _install_eval,
    "pickle": _install_pickle,
    "open": _install_open,
    "http": _install_http,
}


def install(mode="raise", on_violation=None, sinks=None, interpolation=True, shlex_quote=True):
    """Start checking sinks.

    mode
        ``"raise"`` (default) raises :class:`TaintViolation` at the sink, before
        the operation runs. ``"report"`` logs a warning on the ``pytaint``
        logger with the value, its sources and the stack, and lets the
        operation run.
    on_violation
        Optional ``callback(violation)`` run on every hit, in both modes.
    sinks
        Which sink groups to check; default all of ``pytaint.SINKS``:
        ``sqlite3``, ``subprocess``, ``os``, ``eval``, ``pickle``, ``open``, ``http``.
    interpolation
        Recognise tainted text inside plain strings built by f-strings,
        ``str.format`` and ``%``-formatting (see the README). Default on.
    shlex_quote
        Treat ``shlex.quote()`` output as safe for shell sinks. Default on.

    Calling ``install()`` again changes the mode and callback; sink groups
    already installed stay installed.
    """
    if mode not in ("raise", "report"):
        raise ValueError("mode must be 'raise' or 'report'")
    selected = SINKS if sinks is None else tuple(sinks)
    unknown = set(selected) - set(SINKS)
    if unknown:
        raise ValueError("unknown sinks: %s (choose from %s)" % (", ".join(sorted(unknown)), ", ".join(SINKS)))
    with _lock:
        _report.config.mode = mode
        if on_violation is not None and on_violation not in _report.config.callbacks:
            _report.config.callbacks.append(on_violation)
        registry.enabled = bool(interpolation)
        for name in selected:
            if name not in _installed:
                _INSTALLERS[name]()
                _installed.add(name)
        if shlex_quote and "shlex" not in _installed:
            import shlex

            _patch(shlex, "quote", register_sanitizer(shlex.quote, sinks={"shell"}))
            _installed.add("shlex")


def uninstall():
    """Remove every sink check and restore the original functions."""
    with _lock:
        while _patches:
            owner, name, original = _patches.pop()
            setattr(owner, name, original)
        _installed.clear()
        _report.config.callbacks.clear()
        _report.config.mode = "raise"
        registry.enabled = True


def installed():
    """The sink groups currently installed."""
    return sorted(_installed - {"shlex"})
