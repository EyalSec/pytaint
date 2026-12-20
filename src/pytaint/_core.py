"""Tainted string types, propagation and sanitizers."""

import threading
from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar

__all__ = [
    "TaintedStr",
    "TaintedBytes",
    "taint",
    "is_tainted",
    "sources_of",
    "sanitize",
    "untaint",
    "register_sanitizer",
    "join",
]

_EMPTY = frozenset()


def _plain(value):
    """Return an exact str/bytes copy of ``value`` with no taint attached."""
    if isinstance(value, str):
        return str.__str__(value) if type(value) is not str else value
    if isinstance(value, bytes):
        return bytes.__getitem__(value, slice(None)) if type(value) is not bytes else value
    return value


def _meta(objs):
    """Union of sources, intersection of sink kinds the values are safe for."""
    sources = set()
    safe = None
    for o in objs:
        if isinstance(o, (TaintedStr, TaintedBytes)):
            sources |= o._pt_sources
            safe = set(o._pt_safe) if safe is None else (safe & o._pt_safe)
    return frozenset(sources), frozenset(safe or ())


def _make(result, sources, safe, prefix=0):
    """Wrap a str/bytes result as tainted (or leave it plain when nothing is tainted)."""
    if not sources:
        return result
    if isinstance(result, str):
        cls = TaintedStr
    elif isinstance(result, bytes):
        cls = TaintedBytes
    elif isinstance(result, list):
        return [_make(r, sources, safe, prefix if i == 0 else 0) for i, r in enumerate(result)]
    elif isinstance(result, tuple):
        return tuple(_make(r, sources, safe, prefix if i == 0 else 0) for i, r in enumerate(result))
    else:
        return result
    if prefix >= len(result):
        # Every character lies in the known-untainted prefix.
        return result
    obj = cls.__new__(cls, result)
    obj._pt_sources = sources
    obj._pt_safe = safe
    obj._pt_prefix = prefix
    return obj


# --------------------------------------------------------------------------
# Interpolation registry.
#
# f-strings, str.format() on a plain template and %-formatting with a tuple
# build a plain str, but to do so they ask the tainted value for its text
# through __format__ / __str__. The text handed out that way is remembered
# here (bounded), so a sink can still recognise it inside the plain result.
# --------------------------------------------------------------------------

class _Fragments:
    """One bounded set of remembered tainted fragments."""

    def __init__(self):
        self.items = OrderedDict()
        self.lock = threading.Lock()


class _Registry:
    """Remembered tainted text, scoped per request when a contrib helper is used.

    Outside :func:`pytaint.scope` (which the contrib middlewares open for every
    request) one process-wide set is used.
    """

    def __init__(self, maxsize=4096, min_length=3):
        self.maxsize = maxsize
        self.min_length = min_length
        self.enabled = True
        self._global = _Fragments()
        self._current = ContextVar("pytaint_fragments", default=None)

    def _frags(self):
        return self._current.get() or self._global

    @contextmanager
    def scope(self):
        token = self._current.set(_Fragments())
        try:
            yield
        finally:
            self._current.reset(token)

    def add(self, text, sources, safe=_EMPTY):
        if not self.enabled or len(text) < self.min_length:
            return
        frags = self._frags()
        with frags.lock:
            old = frags.items.pop(text, None)
            if old is not None:
                sources = sources | old[0]
                safe = safe & old[1]
            frags.items[text] = (sources, safe)
            while len(frags.items) > self.maxsize:
                frags.items.popitem(last=False)

    def forget(self, text):
        frags = self._frags()
        with frags.lock:
            frags.items.pop(text, None)

    def clear(self):
        frags = self._frags()
        with frags.lock:
            frags.items.clear()

    def find(self, text, kind):
        """Return [(start, end, sources)] for remembered fragments inside ``text``."""
        if not self.enabled:
            return []
        frags = self._frags()
        with frags.lock:
            items = list(frags.items.items())
        hits = []
        for frag, (sources, safe) in items:
            if kind in safe:
                continue
            start = text.find(frag)
            while start != -1:
                hits.append((start, start + len(frag), sources))
                start = text.find(frag, start + 1)
        return hits


registry = _Registry()
scope = registry.scope


def _fwd(name, keep_prefix=False, same_length_prefix=False):
    """Build a method that calls the base str/bytes method and taints the result."""

    def method(self, *args, **kwargs):
        base = str if isinstance(self, str) else bytes
        result = getattr(base, name)(self, *args, **kwargs)
        sources, safe = _meta((self,) + args + tuple(kwargs.values()))
        prefix = 0
        if keep_prefix or (same_length_prefix and len(result) == len(self)):
            prefix = self._pt_prefix
        return _make(result, sources, safe, prefix)

    method.__name__ = name
    return method


def _items_of(obj):
    if isinstance(obj, tuple):
        return obj
    if isinstance(obj, dict):
        return tuple(obj.values())
    return (obj,)


class _TaintMixin:
    """Methods shared by TaintedStr and TaintedBytes."""

    _pt_sources = _EMPTY
    _pt_safe = _EMPTY
    _pt_prefix = 0

    # -- concatenation ----------------------------------------------------
    def __add__(self, other):
        base = self._pt_base
        if not isinstance(other, base):
            return NotImplemented
        sources, safe = _meta((self, other))
        return _make(base.__add__(self, other), sources, safe, self._pt_prefix)

    def __radd__(self, other):
        base = self._pt_base
        if not isinstance(other, base):
            return NotImplemented
        sources, safe = _meta((self, other))
        if isinstance(other, _TaintMixin):
            prefix = other._pt_prefix
        else:
            prefix = len(other) + self._pt_prefix
        return _make(base.__add__(other, self), sources, safe, prefix)

    def __mul__(self, n):
        return _make(self._pt_base.__mul__(self, n), self._pt_sources, self._pt_safe, self._pt_prefix)

    __rmul__ = __mul__

    # -- formatting -------------------------------------------------------
    def __mod__(self, args):
        sources, safe = _meta((self,) + _items_of(args))
        return _make(self._pt_base.__mod__(self, args), sources, safe)

    def __rmod__(self, template):
        base = self._pt_base
        if not isinstance(template, base):
            return NotImplemented
        sources, safe = _meta((self, template))
        return _make(base.__mod__(template, self), sources, safe)

    # -- indexing ---------------------------------------------------------
    def __getitem__(self, key):
        base = self._pt_base
        result = base.__getitem__(self, key)
        if isinstance(result, int):  # bytes[i]
            return result
        prefix = 0
        if isinstance(key, slice):
            start, _stop, step = key.indices(len(self))
            if step == 1:
                prefix = max(0, self._pt_prefix - start)
        elif isinstance(key, int):
            idx = key if key >= 0 else len(self) + key
            if idx < self._pt_prefix:
                return result
        return _make(result, self._pt_sources, self._pt_safe, prefix)

    def __iter__(self):
        if self._pt_base is bytes:
            return bytes.__iter__(self)
        return (self[i] for i in range(len(self)))

    def join(self, iterable):
        items = list(iterable)
        sources, safe = _meta([self] + items)
        return _make(self._pt_base.join(self, items), sources, safe)

    def lstrip(self, *args):
        result = self._pt_base.lstrip(self, *args)
        removed = len(self) - len(result)
        sources, safe = _meta((self,) + args)
        return _make(result, sources, safe, max(0, self._pt_prefix - removed))

    def strip(self, *args):
        left = _TaintMixin.lstrip(self, *args)
        return left.rstrip(*args)

    # -- copying and pickling ---------------------------------------------
    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self

    def __reduce_ex__(self, protocol):
        # A pickled tainted value comes back as a plain value: taint is a
        # property of this process, not of the data.
        return (self._pt_base, (_plain(self),))


for _name in ("rstrip", "removesuffix", "ljust"):
    setattr(_TaintMixin, _name, _fwd(_name, keep_prefix=True))
for _name in ("split", "rsplit", "splitlines", "partition", "rpartition"):
    setattr(_TaintMixin, _name, _fwd(_name, keep_prefix=True))
for _name in ("upper", "lower", "title", "capitalize", "swapcase"):
    setattr(_TaintMixin, _name, _fwd(_name, same_length_prefix=True))
for _name in ("replace", "center", "rjust", "zfill", "expandtabs", "translate", "removeprefix"):
    setattr(_TaintMixin, _name, _fwd(_name))


class TaintedStr(_TaintMixin, str):
    """A ``str`` that carries the names of the untrusted sources it came from."""

    _pt_base = str

    casefold = _fwd("casefold", same_length_prefix=True)
    format = _fwd("format")
    format_map = _fwd("format_map")

    def encode(self, *args, **kwargs):
        return _make(str.encode(self, *args, **kwargs), self._pt_sources, self._pt_safe,
                     self._pt_prefix if self.isascii() else 0)

    def __str__(self):
        registry.add(_plain(self), self._pt_sources, self._pt_safe)
        return self

    def __format__(self, spec):
        result = str.__format__(self, spec)
        registry.add(result, self._pt_sources, self._pt_safe)
        return _make(result, self._pt_sources, self._pt_safe)

    def __repr__(self):
        return str.__repr__(self)


class TaintedBytes(_TaintMixin, bytes):
    """A ``bytes`` that carries the names of the untrusted sources it came from."""

    _pt_base = bytes

    def decode(self, *args, **kwargs):
        return _make(bytes.decode(self, *args, **kwargs), self._pt_sources, self._pt_safe,
                     self._pt_prefix if self.isascii() else 0)

    def __repr__(self):
        return bytes.__repr__(self)


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def taint(value, source="untrusted"):
    """Mark ``value`` as untrusted and return the tainted copy.

    ``str`` and ``bytes`` come back as :class:`TaintedStr` / :class:`TaintedBytes`
    carrying ``source``. ``dict``, ``list`` and ``tuple`` are copied with every
    string inside tainted (dict keys included), so a parsed JSON body can be
    tainted in one call. Other values are returned unchanged.
    """
    if isinstance(value, (str, bytes)):
        old = value._pt_sources if isinstance(value, _TaintMixin) else _EMPTY
        return _make(_plain(value), old | {source}, _EMPTY, 0)
    if isinstance(value, dict):
        return {taint(k, source): taint(v, source) for k, v in value.items()}
    if isinstance(value, list):
        return [taint(v, source) for v in value]
    if isinstance(value, tuple):
        return tuple(taint(v, source) for v in value)
    return value


def is_tainted(value, sink=None):
    """True when ``value`` is a tainted str/bytes.

    With ``sink`` (``"sql"``, ``"shell"``, ``"code"``, ``"deserialization"``,
    ``"path"``, ``"ssrf"``), a value a sanitizer has cleared for that sink kind
    counts as not tainted.
    """
    if not isinstance(value, _TaintMixin) or not value._pt_sources:
        return False
    return sink is None or sink not in value._pt_safe


def sources_of(value):
    """The set of source labels attached to ``value`` (empty for plain values)."""
    if isinstance(value, _TaintMixin):
        return set(value._pt_sources)
    return set()


def sanitize(value, sinks=None):
    """Clear taint from ``value``.

    With no ``sinks``, return a plain str/bytes with every source dropped.
    With ``sinks`` (an iterable of sink kinds), keep the sources but mark the
    value safe for those kinds only, e.g. ``sanitize(shlex.quote(v), {"shell"})``.
    Containers are processed element by element.
    """
    if isinstance(value, (str, bytes)):
        if not isinstance(value, _TaintMixin):
            return value
        if sinks is None:
            plain = _plain(value)
            if isinstance(plain, str):
                registry.forget(plain)
            return plain
        if isinstance(sinks, str):
            sinks = (sinks,)
        return _make(_plain(value), value._pt_sources, value._pt_safe | frozenset(sinks),
                     value._pt_prefix)
    if isinstance(value, dict):
        return {sanitize(k, sinks): sanitize(v, sinks) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize(v, sinks) for v in value]
    if isinstance(value, tuple):
        return tuple(sanitize(v, sinks) for v in value)
    return value


untaint = sanitize


def register_sanitizer(func=None, sinks=None):
    """Decorate a function whose return value is safe to use.

    ``@register_sanitizer`` clears all taint from what the function returns;
    ``@register_sanitizer(sinks={"sql"})`` clears it for those sink kinds only.
    Works on existing functions too: ``quote = register_sanitizer(shlex.quote, sinks={"shell"})``.
    """

    def decorate(f):
        def wrapper(*args, **kwargs):
            return sanitize(f(*args, **kwargs), sinks)

        wrapper.__name__ = getattr(f, "__name__", "sanitizer")
        wrapper.__qualname__ = getattr(f, "__qualname__", wrapper.__name__)
        wrapper.__doc__ = getattr(f, "__doc__", None)
        wrapper.__wrapped__ = f
        wrapper.__pytaint_sanitizer__ = True
        return wrapper

    if func is not None:
        return decorate(func)
    return decorate


def join(sep, iterable):
    """``sep.join(iterable)`` that keeps taint when ``sep`` itself is plain."""
    items = list(iterable)
    sources, safe = _meta([sep] + items)
    base = str if isinstance(sep, str) else bytes
    return _make(base.join(_plain(sep), items), sources, safe)
