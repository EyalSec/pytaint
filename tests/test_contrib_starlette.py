import sqlite3

import pytest

import pytaint
from pytaint import TaintViolation, is_tainted, sources_of

pytest.importorskip("starlette")
pytest.importorskip("httpx")

from starlette.applications import Starlette  # noqa: E402
from starlette.responses import JSONResponse  # noqa: E402
from starlette.routing import Route  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from pytaint.contrib.starlette import TaintMiddleware  # noqa: E402

DB = None


async def search(request):
    name = request.query_params.get("name", "")
    rows = DB.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()
    return JSONResponse({"rows": rows})


async def inspect(request):
    values = {
        "query": request.query_params.get("a"),
        "path": request.path_params["item"],
        "header": request.headers.get("x-thing"),
        "cookie": request.cookies.get("c"),
    }
    if request.method == "POST":
        if request.headers.get("content-type") == "application/json":
            values["json"] = (await request.json())["k"]
            values["body"] = await request.body()
        else:
            values["form"] = (await request.form())["f"]
    return JSONResponse({k: [is_tainted(v), sorted(sources_of(v))] for k, v in values.items()})


def make_app(middleware=True):
    from starlette.middleware import Middleware

    mw = [Middleware(TaintMiddleware)] if middleware else []
    return Starlette(routes=[Route("/search", search), Route("/inspect/{item}", inspect, methods=["GET", "POST"])],
                     middleware=mw)


@pytest.fixture(autouse=True)
def _install():
    global DB
    pytaint.install()  # before the connection is opened, as in an app's startup
    DB = sqlite3.connect(":memory:", check_same_thread=False)
    DB.execute("CREATE TABLE users (name TEXT)")


def test_starlette_fstring_sql_injection_raises():
    client = TestClient(make_app())
    with pytest.raises(TaintViolation) as info:
        client.get("/search", params={"name": "x' OR '1'='1"})
    assert info.value.violation.sources == ("request.query_params['name']",)
    assert info.value.violation.function == "search"


def test_starlette_sources():
    client = TestClient(make_app())
    client.cookies.set("c", "cookie-value")
    out = client.get("/inspect/thing?a=1", headers={"x-thing": "yes"}).json()
    assert out["query"] == [True, ["request.query_params['a']"]]
    assert out["path"] == [True, ["request.path_params['item']"]]
    assert out["header"] == [True, ["request.headers['x-thing']"]]
    assert out["cookie"][0] is True and "request.cookies['c']" in out["cookie"][1]
    out = client.post("/inspect/x", json={"k": "v"}).json()
    assert out["json"] == [True, ["request.json"]]
    assert out["body"] == [True, ["request.body"]]


def test_starlette_form():
    pytest.importorskip("multipart")
    out = TestClient(make_app()).post("/inspect/x", data={"f": "form-value"}).json()
    assert out["form"] == [True, ["request.form['f']"]]


def test_starlette_without_middleware_untouched():
    TaintMiddleware(make_app(middleware=False))  # patches the class
    client = TestClient(make_app(middleware=False))
    out = client.get("/inspect/thing?a=1").json()
    assert out["query"] == [False, []]


def test_fastapi_typed_parameter_is_matched():
    fastapi = pytest.importorskip("fastapi")
    app = fastapi.FastAPI()
    app.add_middleware(TaintMiddleware)

    @app.get("/users")
    def users(name: str):
        return {"rows": DB.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()}

    @app.get("/ok")
    def ok(name: str):
        return {"rows": DB.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()}

    client = TestClient(app)
    assert client.get("/ok", params={"name": "bob'--"}).status_code == 200
    with pytest.raises(TaintViolation) as info:
        client.get("/users", params={"name": "bob'--"})
    v = info.value.violation
    assert v.via == "match" and v.sources == ("request.query_params['name']",)
