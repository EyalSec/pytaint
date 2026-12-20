import builtins
import http.client
import io
import logging
import os
import pickle
import shlex
import sqlite3
import subprocess
import sys
import urllib.request

import pytest

import pytaint
from pytaint import TaintViolation, taint

HERE = os.path.abspath(__file__)


def violation(fn):
    with pytest.raises(TaintViolation) as info:
        fn()
    return info.value.violation


# --------------------------------------------------------------- sqlite3

@pytest.fixture
def db(installed):
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (name TEXT)")
    conn.execute("INSERT INTO users VALUES ('alice')")
    yield conn
    conn.close()


def test_sqlite_cursor_execute_tainted_query(db, t):
    cur = db.cursor()
    v = violation(lambda: cur.execute("SELECT * FROM users WHERE name = '" + t + "'"))
    assert v.kind == "sql"
    assert v.sink == "sqlite3.Cursor.execute"
    assert v.sources == ("request.args['q']",)
    assert v.via == "type"
    assert v.filename == HERE


def test_sqlite_connection_execute(db, t):
    v = violation(lambda: db.execute("SELECT * FROM users WHERE name = '%s'" % t))
    assert v.sink == "sqlite3.Connection.execute"


def test_sqlite_executemany_and_executescript(db, t):
    assert violation(lambda: db.executemany("INSERT INTO users VALUES ('" + t + "')", [()])).kind == "sql"
    assert violation(lambda: db.cursor().executescript("SELECT '" + t + "';")).kind == "sql"


def test_sqlite_parameters_are_fine(db, t):
    rows = db.execute("SELECT * FROM users WHERE name = ?", (t,)).fetchall()
    assert rows == []
    rows = db.cursor().execute("SELECT * FROM users WHERE name = ?", (taint("alice", "q"),)).fetchall()
    assert rows == [("alice",)]


def test_sqlite_fstring_query_is_caught_by_match(db, t):
    v = violation(lambda: db.execute(f"SELECT * FROM users WHERE name = '{t}'"))
    assert v.via == "match"
    assert v.sources == ("request.args['q']",)


def test_sqlite_str_format_and_percent_tuple(db, t):
    assert violation(lambda: db.execute("SELECT '{}'".format(t))).via == "match"
    assert violation(lambda: db.execute("SELECT '%s', %d" % (t, 1))).via == "match"


def test_sqlite_custom_factory_kept(installed, t):
    class MyConn(sqlite3.Connection):
        marker = True

    conn = sqlite3.connect(":memory:", factory=MyConn)
    assert isinstance(conn, MyConn) and conn.marker
    with pytest.raises(TaintViolation):
        conn.execute("SELECT '" + t + "'")


def test_sqlite_custom_cursor_factory(db, t):
    class MyCursor(sqlite3.Cursor):
        pass

    cur = db.cursor(MyCursor)
    assert isinstance(cur, MyCursor)
    with pytest.raises(TaintViolation):
        cur.execute("SELECT '" + t + "'")


def test_sqlite_report_once_for_connection_execute(installed, t):
    conn = sqlite3.connect(":memory:")
    with pytaint.capture() as found:
        conn.execute("SELECT '" + t + "'")
    assert len(found) == 1


# --------------------------------------------------------------- shell

def test_subprocess_shell_true(installed):
    host = taint("example.com; id", "request.args['host']")
    v = violation(lambda: subprocess.run("ping -c1 " + host, shell=True))
    assert v.kind == "shell" and v.sink == "subprocess.Popen(shell=True)"
    assert v.filename == HERE


def test_subprocess_shell_true_list(installed, t):
    assert violation(lambda: subprocess.call(["echo " + t], shell=True)).kind == "shell"


def test_subprocess_tainted_argv0(installed):
    prog = taint("/bin/echo", "env")
    v = violation(lambda: subprocess.check_output([prog, "x"]))
    assert v.sink == "subprocess.Popen argv[0]"
    assert violation(lambda: subprocess.run(prog)).kind == "shell"


def test_subprocess_tainted_executable(installed):
    assert violation(lambda: subprocess.run(["x"], executable=taint("/bin/true", "env"))).kind == "shell"


def test_subprocess_tainted_argument_without_shell_is_fine(installed, t):
    out = subprocess.check_output([sys.executable, "-c", "import sys; print(sys.argv[1])", t])
    assert out.decode().strip() == t


def test_subprocess_shlex_quote_is_safe(installed, t):
    out = subprocess.check_output("echo " + shlex.quote(t), shell=True)
    assert out.decode().strip() == t


def test_subprocess_shell_fstring_match(installed):
    name = taint("x; rm -rf /tmp/nothing", "q")
    assert violation(lambda: subprocess.run(f"echo {name}", shell=True)).via == "match"


def test_os_system(installed, t):
    v = violation(lambda: os.system("echo " + t))
    assert v.sink == "os.system"


def test_os_popen_reports_once(installed, t):
    with pytaint.capture() as found:
        os.popen("echo " + shlex.quote(t) + taint(" >/dev/null", "q")).read()
    assert [v.sink for v in found] == ["os.popen"]


# --------------------------------------------------------------- eval / exec

def test_eval_tainted(installed):
    v = violation(lambda: eval(taint("__import__('os').getcwd()", "request.json")))
    assert v.kind == "code" and v.sink == "eval"


def test_exec_and_compile_tainted(installed, t):
    assert violation(lambda: exec("x = '" + t + "'")).sink == "exec"
    assert violation(lambda: compile(t, "<s>", "eval")).sink == "compile"


def test_eval_plain_still_sees_caller_scope(installed):
    def inner():
        local_value = 41
        return eval("local_value + 1")

    assert inner() == 42
    namespace = {}
    exec("y = 3", namespace)
    assert namespace["y"] == 3
    assert eval("a * 2", {"a": 4}) == 8


def test_exec_at_module_scope_writes_globals(installed):
    exec("PYTAINT_TEST_GLOBAL = 7", globals())
    assert globals()["PYTAINT_TEST_GLOBAL"] == 7


# --------------------------------------------------------------- pickle

def test_pickle_loads_tainted(installed):
    data = taint(pickle.dumps({"a": 1}), "request.body")
    v = violation(lambda: pickle.loads(data))
    assert v.kind == "deserialization" and v.sink == "pickle.loads"


def test_pickle_loads_plain(installed):
    assert pickle.loads(pickle.dumps([1])) == [1]


# --------------------------------------------------------------- open()

def test_open_tainted_traversal(installed, tmp_path):
    name = taint("../../etc/passwd", "request.args['file']")
    v = violation(lambda: open(os.path.join(str(tmp_path), name)))
    assert v.kind == "path" and v.sink == "open"


def test_open_io_open_too(installed):
    assert violation(lambda: io.open(taint("..\\secret", "q"))).kind == "path"


def test_open_tainted_without_traversal_is_fine(installed, tmp_path):
    (tmp_path / "report.txt").write_text("ok")
    name = taint("report.txt", "q")
    with open(str(tmp_path) + "/" + name) as fh:
        assert fh.read() == "ok"


def test_open_dots_in_filename_are_fine(installed, tmp_path):
    (tmp_path / "a..b").write_text("ok")
    with open(str(tmp_path) + "/" + taint("a..b", "q")) as fh:
        assert fh.read() == "ok"


def test_open_fstring_traversal_match(installed, tmp_path):
    name = taint("../../../etc/hostname", "q")
    assert violation(lambda: open(f"{tmp_path}/{name}")).via == "match"


# --------------------------------------------------------------- outbound host

def test_http_client_tainted_host(installed):
    v = violation(lambda: http.client.HTTPConnection(taint("169.254.169.254", "request.args['url']")))
    assert v.kind == "ssrf"
    assert violation(lambda: http.client.HTTPSConnection(taint("evil.example", "q"))).kind == "ssrf"


def test_urlopen_tainted_host(installed):
    url = "http://" + taint("127.0.0.1:9", "request.args['host']") + "/x"
    v = violation(lambda: urllib.request.urlopen(url, timeout=0.5))
    assert v.sink == "urllib.request.urlopen"


def test_urlopen_tainted_full_url(installed):
    url = taint("http://127.0.0.1:9/", "request.args['url']")
    assert violation(lambda: urllib.request.urlopen(urllib.request.Request(url), timeout=0.5)).kind == "ssrf"


def test_urlopen_host_suffix_is_tainted(installed):
    url = "http://example.com" + taint(".evil.test/", "q")
    assert violation(lambda: urllib.request.urlopen(url, timeout=0.5)).kind == "ssrf"


def test_urlopen_tainted_query_only_is_fine(installed):
    url = "http://127.0.0.1:9/search?q=" + taint("x", "q")
    with pytest.raises(OSError):  # connection refused, not a violation
        urllib.request.urlopen(url, timeout=0.5)
    with pytest.raises(OSError):
        urllib.request.urlopen(urllib.request.Request(url), timeout=0.5)


def test_urlopen_fstring_host_match(installed):
    host = taint("127.0.0.1:9", "q")
    assert violation(lambda: urllib.request.urlopen(f"http://{host}/", timeout=0.5)).via == "match"


# --------------------------------------------------------------- modes

def test_report_mode_logs_and_continues(caplog, t):
    pytaint.install(mode="report")
    conn = sqlite3.connect(":memory:")
    with caplog.at_level(logging.WARNING, logger="pytaint"):
        conn.execute("SELECT '" + t.replace("'", "''") + "'")
    assert "sqlite3.Connection.execute" in caplog.text
    assert "request.args['q']" in caplog.text
    assert HERE in caplog.text


def test_callback_runs_in_both_modes(t):
    seen = []
    pytaint.install(mode="report", on_violation=seen.append)
    os.system("true " + shlex.quote(t) + taint(" >/dev/null", "x"))
    assert seen and seen[0].sink == "os.system"
    pytaint.install(mode="raise")
    with pytest.raises(TaintViolation):
        os.system("true" + taint(";", "y"))
    assert len(seen) == 2


def test_broken_callback_does_not_break_app(t):
    def broken(v):
        raise RuntimeError("boom")

    pytaint.install(mode="report", on_violation=broken)
    assert pickle.loads(taint(pickle.dumps(1), "b")) == 1


def test_bad_arguments():
    with pytest.raises(ValueError):
        pytaint.install(mode="loud")
    with pytest.raises(ValueError):
        pytaint.install(sinks=["nope"])


def test_select_sinks(t):
    pytaint.install(sinks=["pickle"])
    assert pytaint.installed() == ["pickle"]
    os.system("true " + shlex.quote(t))  # not checked
    with pytest.raises(TaintViolation):
        pickle.loads(taint(pickle.dumps(1), "b"))


def test_uninstall_restores_originals(t):
    orig = (builtins.open, builtins.eval, os.system, pickle.loads, sqlite3.connect,
            subprocess.Popen.__init__, shlex.quote, http.client.HTTPConnection.__init__)
    pytaint.install()
    assert builtins.open is not orig[0]
    pytaint.uninstall()
    assert (builtins.open, builtins.eval, os.system, pickle.loads, sqlite3.connect,
            subprocess.Popen.__init__, shlex.quote, http.client.HTTPConnection.__init__) == orig
    assert pytaint.installed() == []
    sqlite3.connect(":memory:").execute("SELECT '" + t.replace("'", "") + "'")


def test_install_twice_is_idempotent():
    pytaint.install()
    first = builtins.open
    pytaint.install()
    assert builtins.open is first


def test_violation_fields(installed, t):
    v = violation(lambda: os.system("echo " + t))
    d = v.as_dict()
    assert d["kind"] == "shell" and d["filename"] == HERE and d["function"] == "<lambda>"
    assert "os.system" in str(v) and "request.args['q']" in str(v)
    assert "os.system" in repr(v)
    assert isinstance(v.lineno, int) and v.line and "os.system" in v.line


def test_interpolation_can_be_turned_off(t):
    pytaint.install(interpolation=False)
    conn = sqlite3.connect(":memory:")
    conn.execute(f"SELECT '{t.replace(chr(39), '')}'")


def test_scope_isolates_remembered_text(installed):
    conn = sqlite3.connect(":memory:")
    value = taint("hello world", "q")
    with pytaint.scope():
        f"{value}"  # remembered inside this scope only
        with pytest.raises(TaintViolation):
            conn.execute("SELECT 'hello world'")
    conn.execute("SELECT 'hello world'")
