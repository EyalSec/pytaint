import json
import sqlite3

import pytest

import pytaint
from pytaint import TaintViolation, is_tainted, sources_of

django = pytest.importorskip("django")

from django.conf import settings  # noqa: E402

if not settings.configured:
    settings.configure(
        DEBUG=True,
        SECRET_KEY="test",
        ROOT_URLCONF=__name__,
        ALLOWED_HOSTS=["*"],
        MIDDLEWARE=["pytaint.contrib.django.TaintMiddleware"],
        INSTALLED_APPS=[],
    )
    django.setup()

from django.http import JsonResponse  # noqa: E402
from django.test import Client  # noqa: E402
from django.urls import path  # noqa: E402

DB = None


def search(request):
    name = request.GET.get("name", "")
    rows = DB.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()
    return JsonResponse({"rows": rows})


def inspect(request, item):
    values = {
        "get": request.GET.get("a"),
        "header": request.headers.get("X-Thing"),
        "meta": request.META.get("HTTP_X_THING"),
        "cookie": request.COOKIES.get("c"),
        "item": item,
    }
    if request.method == "POST":
        if request.content_type == "application/json":
            values["body"] = request.body
            values["json"] = pytaint.taint(json.loads(request.body), "request.body")["k"]
        else:
            values["post"] = request.POST.get("f")
    return JsonResponse({k: [is_tainted(v), sorted(sources_of(v))] for k, v in values.items()})


urlpatterns = [path("search", search), path("inspect/<str:item>", inspect)]


@pytest.fixture(autouse=True)
def _install():
    global DB
    pytaint.install()  # before the connection is opened, as in an app's startup
    DB = sqlite3.connect(":memory:", check_same_thread=False)
    DB.execute("CREATE TABLE users (name TEXT)")


def test_django_sql_injection_raises():
    with pytest.raises(TaintViolation) as info:
        Client(raise_request_exception=True).get("/search", {"name": "x' OR '1'='1"})
    v = info.value.violation
    assert v.sources == ("request.GET['name']",)
    assert v.function == "search"


def test_django_sources_get():
    c = Client()
    c.cookies["c"] = "cookie-value"
    out = c.get("/inspect/thing?a=1", HTTP_X_THING="yes").json()
    assert out["get"] == [True, ["request.GET['a']"]]
    assert out["header"] == [True, ["request.headers['X-Thing']"]]
    assert out["meta"][0] is True
    assert out["cookie"][0] is True and "request.COOKIES['c']" in out["cookie"][1]
    assert out["item"] == [True, ["request.path['item']"]]


def test_django_sources_post_and_body():
    c = Client()
    out = c.post("/inspect/x", {"f": "form-value"}).json()
    assert out["post"] == [True, ["request.POST['f']"]]
    out = c.post("/inspect/x", data=json.dumps({"k": "v"}), content_type="application/json").json()
    assert out["body"] == [True, ["request.body"]]
    assert out["json"][0] is True

