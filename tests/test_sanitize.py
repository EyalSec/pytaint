import os
import shlex
import sqlite3

import pytest

import pytaint
from pytaint import TaintViolation, is_tainted, register_sanitizer, sanitize, sources_of, taint


def test_sanitize_returns_plain(t):
    clean = sanitize(t)
    assert clean == t and type(clean) is str and not is_tainted(clean)
    b = sanitize(taint(b"x", "b"))
    assert type(b) is bytes


def test_untaint_alias(t):
    assert type(pytaint.untaint(t)) is str


def test_sanitize_plain_and_other_values():
    assert sanitize("x") == "x"
    assert sanitize(5) == 5
    data = sanitize({"a": [taint("x", "s")]})
    assert type(data["a"][0]) is str


def test_sanitize_for_one_sink(installed, t):
    sql_safe = sanitize(t, sinks={"sql"})
    assert is_tainted(sql_safe)
    assert not is_tainted(sql_safe, sink="sql")
    assert is_tainted(sql_safe, sink="shell")
    assert sources_of(sql_safe) == {"request.args['q']"}
    conn = sqlite3.connect(":memory:")
    conn.execute("SELECT 1 WHERE 'x' != " + sanitize(taint("'a'", "q"), "sql"))
    with pytest.raises(TaintViolation):
        os.system("echo " + sanitize(t, sinks={"sql"}))


def test_partial_safety_is_intersected():
    a = sanitize(taint("a", "x"), sinks={"sql", "shell"})
    b = sanitize(taint("b", "y"), sinks={"sql"})
    joined = a + b
    assert not is_tainted(joined, sink="sql")
    assert is_tainted(joined, sink="shell")
    assert is_tainted(a + taint("c", "z"), sink="sql")


def test_register_sanitizer_decorator(installed):
    @register_sanitizer
    def only_digits(value):
        if not value.isdigit():
            raise ValueError("not a number")
        return value

    user_id = only_digits(taint("42", "request.args['id']"))
    assert not is_tainted(user_id)
    conn = sqlite3.connect(":memory:")
    conn.execute("SELECT " + user_id)
    assert only_digits.__name__ == "only_digits"
    assert only_digits.__wrapped__(taint("1", "q")) == "1"


def test_register_sanitizer_with_sinks(installed):
    @register_sanitizer(sinks={"shell"})
    def quote(value):
        return shlex.quote(value)

    q = quote(taint("a b", "q"))
    assert not is_tainted(q, "shell") and is_tainted(q, "sql")


def test_register_existing_function():
    import html

    escape = register_sanitizer(html.escape)
    assert type(escape(taint("<b>", "q"))) is str


def test_sanitize_forgets_remembered_text(installed):
    value = taint("abc-def", "q")
    f"{value}"
    sanitize(value)
    sqlite3.connect(":memory:").execute("SELECT 'abc-def'")


def test_shlex_quote_only_installed_with_install(t):
    assert is_tainted(shlex.quote(t), "shell")
    pytaint.install()
    assert not is_tainted(shlex.quote(t), "shell")
    assert is_tainted(shlex.quote(t), "sql")
