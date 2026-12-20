"""Taint Django request data.

Add the middleware near the top of ``MIDDLEWARE``::

    MIDDLEWARE = [
        "pytaint.contrib.django.TaintMiddleware",
        ...
    ]

and call ``pytaint.install()`` once at startup (for example in
``AppConfig.ready()`` or ``wsgi.py``). ``request.GET``, ``request.POST``,
``request.COOKIES``, ``request.body``, the ``HTTP_*`` entries of
``request.META`` (and so ``request.headers``) and the URL's keyword arguments
are then tainted, with labels such as ``request.GET['q']``.

Set ``PYTAINT_MATCH_VALUES = True`` in settings to also remember each
request value's text for the rest of that request (see the README).
"""

from .._core import registry
from . import TaintedAttribute, taint_value

__all__ = ["TaintMiddleware", "tainted_request_class"]

_classes = {}


def tainted_request_class(base, match_values=False):
    """Return a subclass of Django's request class ``base`` whose data is tainted."""
    key = (base, bool(match_values))
    if key in _classes:
        return _classes[key]

    from django.http import QueryDict

    def t(value, source):
        return taint_value(value, source, match_values)

    def querydict(attr):
        def convert(request, raw):
            if raw is None or not hasattr(raw, "lists"):
                return raw
            q = QueryDict(mutable=True, encoding=getattr(raw, "encoding", None))
            for k, values in raw.lists():
                q.setlist(k, [t(v, "request.%s[%r]" % (attr, k)) for v in values])
            q._mutable = False
            return q
        return convert

    def cookies_conv(request, raw):
        return {k: t(v, "request.COOKIES[%r]" % k) for k, v in raw.items()}

    def body_conv(request, raw):
        return t(raw, "request.body")

    class TaintedRequest(base):
        GET = TaintedAttribute(querydict("GET"))
        POST = TaintedAttribute(querydict("POST"))
        COOKIES = TaintedAttribute(cookies_conv)
        body = TaintedAttribute(body_conv)

    TaintedRequest.__name__ = TaintedRequest.__qualname__ = base.__name__
    TaintedRequest.__module__ = base.__module__
    _classes[key] = TaintedRequest
    return TaintedRequest


class TaintMiddleware:
    """Django middleware that taints everything the client sent."""

    sync_capable = True
    async_capable = False

    def __init__(self, get_response):
        from django.conf import settings

        self.get_response = get_response
        self.match_values = bool(getattr(settings, "PYTAINT_MATCH_VALUES", False))

    def __call__(self, request):
        with registry.scope():
            request.__class__ = tainted_request_class(type(request), self.match_values)
            meta = request.META
            for k, v in list(meta.items()):
                if k.startswith("HTTP_") and isinstance(v, str):
                    meta[k] = taint_value(v, "request.headers[%r]" % k[5:].replace("_", "-").title(),
                                          self.match_values)
            return self.get_response(request)

    def process_view(self, request, view_func, view_args, view_kwargs):
        for k, v in list(view_kwargs.items()):
            if isinstance(v, str):
                view_kwargs[k] = taint_value(v, "request.path[%r]" % k, self.match_values)
        return None
