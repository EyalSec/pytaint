"""Taint Flask request data.

    from flask import Flask
    import pytaint
    from pytaint.contrib.flask import init_app

    app = Flask(__name__)
    init_app(app)        # request.args / form / values / headers / cookies /
    pytaint.install()    # view_args / get_json() / get_data() are now tainted

Source labels look like ``request.args['q']``, ``request.headers['User-Agent']``,
``request.view_args['user_id']``, ``request.json`` and ``request.data``.
"""

from .._core import registry
from . import TaintedAttribute, taint_tree, taint_value

__all__ = ["init_app", "tainted_request_class"]

_classes = {}


def tainted_request_class(base, match_values=False):
    """Return a subclass of Flask's ``Request`` class ``base`` whose data is tainted."""
    key = (base, bool(match_values))
    if key in _classes:
        return _classes[key]

    from werkzeug.datastructures import Headers, ImmutableMultiDict

    def t(value, source):
        return taint_value(value, source, match_values)

    def multidict(attr):
        def convert(request, raw):
            if raw is None:
                return raw
            return ImmutableMultiDict(
                [(k, t(v, "request.%s[%r]" % (attr, k))) for k, v in raw.items(multi=True)]
            )
        return convert

    def headers_conv(request, raw):
        if raw is None:
            return raw
        return Headers([(k, t(v, "request.headers[%r]" % k)) for k, v in raw.items()])

    def view_args_conv(request, raw):
        if raw is None:
            return raw
        return {k: t(v, "request.view_args[%r]" % k) for k, v in raw.items()}

    class TaintedRequest(base):
        args = TaintedAttribute(multidict("args"))
        form = TaintedAttribute(multidict("form"))
        cookies = TaintedAttribute(multidict("cookies"))
        headers = TaintedAttribute(headers_conv)
        view_args = TaintedAttribute(view_args_conv)

        def get_data(self, *args, **kwargs):
            return t(super().get_data(*args, **kwargs), "request.data")

        def get_json(self, *args, **kwargs):
            return taint_tree(super().get_json(*args, **kwargs), "request.json", match_values)

    TaintedRequest.__name__ = TaintedRequest.__qualname__ = "Tainted" + base.__name__
    _classes[key] = TaintedRequest
    return TaintedRequest


def init_app(app, match_values=False):
    """Taint every request ``app`` handles.

    ``match_values=True`` also remembers each request value's text for the
    rest of that request, so a sink recognises it after it has been copied
    into a new plain string (for example by a validation library).
    """
    app.request_class = tainted_request_class(app.request_class, match_values)
    wsgi_app = app.wsgi_app

    def scoped_wsgi_app(environ, start_response):
        with registry.scope():
            return wsgi_app(environ, start_response)

    app.wsgi_app = scoped_wsgi_app
    return app
