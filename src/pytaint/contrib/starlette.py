"""Taint Starlette and FastAPI request data.

    from fastapi import FastAPI
    import pytaint
    from pytaint.contrib.starlette import TaintMiddleware

    app = FastAPI()
    app.add_middleware(TaintMiddleware)
    pytaint.install()

For requests that pass through the middleware, ``request.query_params``,
``request.path_params``, ``request.headers``, ``request.cookies``,
``await request.body()``, ``await request.json()`` and
``await request.form()`` return tainted values, labelled for example
``request.query_params['q']``.

FastAPI and pydantic validate parameters into new plain strings, so the
middleware's ``match_values`` option is on by default here: each request
value's text is remembered for the rest of that request and recognised
when it shows up inside a query, command or path built from it.
"""

from .._core import registry
from . import taint_tree, taint_value

__all__ = ["TaintMiddleware"]

_patched = False


def _patch_request():
    global _patched
    if _patched:
        return
    from starlette.datastructures import FormData, Headers, QueryParams
    from starlette.requests import HTTPConnection, Request

    def opts(conn):
        return conn.scope.get("pytaint")

    def cached(conn, key, build):
        d = conn.__dict__
        if key not in d:
            d[key] = build()
        return d[key]

    orig_query = HTTPConnection.query_params
    orig_path = HTTPConnection.path_params
    orig_headers = HTTPConnection.headers
    orig_cookies = HTTPConnection.cookies

    def query_params(self):
        value = orig_query.fget(self)
        o = opts(self)
        if not o:
            return value
        return cached(self, "_pytaint_query", lambda: QueryParams(
            [(k, taint_value(v, "request.query_params[%r]" % k, o["match"])) for k, v in value.multi_items()]))

    def path_params(self):
        value = orig_path.fget(self)
        o = opts(self)
        if not o:
            return value
        return cached(self, "_pytaint_path", lambda: {
            k: taint_value(v, "request.path_params[%r]" % k, o["match"]) for k, v in value.items()})

    def headers(self):
        value = orig_headers.fget(self)
        o = opts(self)
        if not o:
            return value

        def build():
            raw = []
            for k, v in value.raw:
                name = k.decode("latin-1")
                if o["match"]:
                    registry.add(v.decode("latin-1"), frozenset({"request.headers[%r]" % name}))
                raw.append((k, taint_value(v, "request.headers[%r]" % name)))
            return Headers(raw=raw)

        return cached(self, "_pytaint_headers", build)

    def cookies(self):
        value = orig_cookies.fget(self)
        o = opts(self)
        if not o:
            return value
        return cached(self, "_pytaint_cookies", lambda: {
            k: taint_value(v, "request.cookies[%r]" % k, o["match"]) for k, v in value.items()})

    HTTPConnection.query_params = property(query_params)
    HTTPConnection.path_params = property(path_params)
    HTTPConnection.headers = property(headers)
    HTTPConnection.cookies = property(cookies)

    orig_body = Request.body
    orig_json = Request.json

    async def body(self):
        value = await orig_body(self)
        o = opts(self)
        return taint_value(value, "request.body") if o else value

    async def json(self):
        value = await orig_json(self)
        o = opts(self)
        return taint_tree(value, "request.json", o["match"]) if o else value

    Request.body = body
    Request.json = json

    if hasattr(Request, "_get_form"):
        orig_form = Request._get_form

        async def _get_form(self, *args, **kwargs):
            value = await orig_form(self, *args, **kwargs)
            o = opts(self)
            if not o:
                return value
            return FormData([
                (k, taint_value(v, "request.form[%r]" % k, o["match"]) if isinstance(v, str) else v)
                for k, v in value.multi_items()
            ])

        Request._get_form = _get_form

    _patched = True


class TaintMiddleware:
    """ASGI middleware that taints the data of every HTTP and WebSocket request."""

    def __init__(self, app, match_values=True):
        self.app = app
        self.match_values = match_values
        _patch_request()

    async def __call__(self, scope, receive, send):
        if scope.get("type") not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        scope = dict(scope)
        scope["pytaint"] = {"match": self.match_values}
        with registry.scope():
            await self.app(scope, receive, send)
