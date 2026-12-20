"""Request helpers that taint incoming request data for web frameworks.

``pytaint.contrib.flask``, ``pytaint.contrib.django`` and
``pytaint.contrib.starlette`` each mark the values a client sends (query
string, form fields, headers, cookies, path parameters, body and JSON) as
tainted, with a source label such as ``request.args['name']``.
"""

from .._core import TaintedBytes, TaintedStr, registry, taint

_MISSING = object()


def taint_value(value, source, match_values=False):
    """Taint one str/bytes, remembering its text for matching when asked."""
    if isinstance(value, (str, bytes)):
        if match_values and isinstance(value, str):
            registry.add(str.__str__(value), frozenset({source}))
        return taint(value, source)
    return value


def taint_tree(value, source, match_values=False):
    """Taint every str inside a parsed JSON value (keys included)."""
    if isinstance(value, (str, bytes)):
        return taint_value(value, source, match_values)
    if isinstance(value, dict):
        return {taint_tree(k, source, match_values): taint_tree(v, source, match_values) for k, v in value.items()}
    if isinstance(value, list):
        return [taint_tree(v, source, match_values) for v in value]
    if isinstance(value, tuple):
        return tuple(taint_tree(v, source, match_values) for v in value)
    return value


class TaintedAttribute:
    """Data descriptor that taints a request attribute the first time it is read.

    It reads the attribute from the base class (property, cached property or
    plain value), converts it once with ``convert(request, raw)`` and keeps the
    result on the instance. Assigning to the attribute stores a new raw value.
    """

    def __init__(self, convert):
        self.convert = convert

    def __set_name__(self, owner, name):
        self.owner = owner
        self.name = name
        self.key = "_pytaint_" + name
        self.raw_key = "_pytaint_raw_" + name

    def __get__(self, obj, cls=None):
        if obj is None:
            return self
        d = obj.__dict__
        if self.key not in d:
            raw = d.get(self.raw_key, _MISSING)
            if raw is _MISSING:
                raw = getattr(super(self.owner, obj), self.name)
            d[self.key] = self.convert(obj, raw)
        return d[self.key]

    def __set__(self, obj, value):
        obj.__dict__.pop(self.key, None)
        obj.__dict__[self.raw_key] = value


__all__ = ["taint_value", "taint_tree", "TaintedAttribute", "TaintedStr", "TaintedBytes"]
