import sqlite3

import pytest

import pytaint
from pytaint import TaintViolation, is_tainted, sources_of

flask = pytest.importorskip("flask")

from pytaint.contrib.flask import init_app  # noqa: E402


@pytest.fixture
def app():
    app = flask.Flask(__name__)
    init_app(app)
    pytaint.install()
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.execute("CREATE TABLE users (name TEXT)")

    @app.route("/search")
    def search():
        name = flask.request.args.get("name", "")
        rows = db.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()
        return {"rows": rows}

    @app.route("/safe")
    def safe():
        rows = db.execute("SELECT * FROM users WHERE name = ?", (flask.request.args["name"],)).fetchall()
        return {"rows": rows}

    @app.route("/inspect/<item>", methods=["GET", "POST"])
    def inspect(item):
        r = flask.request
        values = {
            "arg": r.args.get("a"),
            "value": r.values.get("a"),
            "header": r.headers.get("X-Thing"),
            "cookie": r.cookies.get("c"),
            "item": item,
            "view_arg": r.view_args["item"],
        }
        if r.method == "POST":
            if r.is_json:
                values["json"] = r.get_json()["k"]
                values["json_prop"] = r.json["k"]
            else:
                values["form"] = r.form.get("f")
            values["data"] = r.get_data()
        return {k: [is_tainted(v), sorted(sources_of(v))] for k, v in values.items()}

    app.testing = True
    return app


def test_flask_sql_injection_raises(app):
    client = app.test_client()
    with pytest.raises(TaintViolation) as info:
        client.get("/search", query_string={"name": "x' OR '1'='1"})
    v = info.value.violation
    assert v.sources == ("request.args['name']",)
    assert v.function == "search"
    assert v.filename == __file__


def test_flask_parameterised_query_is_fine(app):
    assert app.test_client().get("/safe?name=bob").status_code == 200


def test_flask_sources_get(app):
    client = app.test_client()
    client.set_cookie("c", "cookie-value")
    out = client.get("/inspect/thing?a=1", headers={"X-Thing": "yes"}).get_json()
    assert out["arg"] == [True, ["request.args['a']"]]
    assert out["value"][0] is True
    assert out["header"] == [True, ["request.headers['X-Thing']"]]
    assert out["cookie"] == [True, ["request.cookies['c']"]]
    assert out["item"] == [True, ["request.view_args['item']"]]
    assert out["view_arg"][0] is True


def test_flask_sources_form_and_json(app):
    client = app.test_client()
    out = client.post("/inspect/x", data={"f": "form-value"}).get_json()
    assert out["form"] == [True, ["request.form['f']"]]
    out = client.post("/inspect/x", json={"k": "json-value"}).get_json()
    assert out["json"] == [True, ["request.json"]]
    assert out["json_prop"][0] is True
    assert out["data"] == [True, ["request.data"]]
