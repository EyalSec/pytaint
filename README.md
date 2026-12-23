# pytaint

**Dynamic taint tracking (runtime taint analysis) for Python, by
[EyalSec](https://eyalsec.com).** Mark untrusted input as tainted at a
**source**, and pytaint follows it through your program at runtime. The moment
it reaches a **sink** (a SQL query, a shell command, `eval`/`exec`,
`pickle.loads`, a file path that climbs out of its directory, or the host of an
outbound request) without passing a **sanitizer**, you get the sink, the source
and the exact line of your code, either as a `TaintViolation` or as a report.

Pure Python, no dependencies, MIT licensed, Python 3.9 to 3.14.

```bash
pip install pytaint
```

## A SQL injection, caught at the query

```python
from flask import Flask, request
import sqlite3, pytaint
from pytaint.contrib.flask import init_app

app = init_app(Flask(__name__))        # request data is now tainted
pytaint.install()                      # raise TaintViolation at the sink
db = sqlite3.connect("app.db", check_same_thread=False)

@app.get("/users")
def users():
    name = request.args.get("name", "")
    return {"rows": db.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()}
```

`GET /users?name=x' OR '1'='1` stops before the query runs:

```
pytaint.TaintViolation: tainted data from request.args['name'] reached
sqlite3.Connection.execute (sql) at app.py:12 in users():
"SELECT * FROM users WHERE name = 'x' OR '1'='1'"
```

The parameterised version, `db.execute("... WHERE name = ?", (name,))`, runs
normally: the tainted value is a parameter, not query text.

## Without a web framework

```python
import subprocess
import pytaint

pytaint.install()
host = pytaint.taint(input("host: "), source="stdin")

subprocess.run(["ping", "-c1", host])            # fine: an argument
subprocess.run("ping -c1 " + host, shell=True)   # TaintViolation: shell command
```

## What you get

- `pytaint.taint(value, source="...")` returns a tainted `str` or `bytes`
  (`TaintedStr` / `TaintedBytes`) that compares, hashes and behaves exactly
  like the original and carries its source labels. Dicts, lists and tuples
  are tainted deeply, so `taint(json.loads(body), "request.body")` works.
- `pytaint.is_tainted(value)` and `pytaint.sources_of(value)` tell you what a
  value came from.
- `pytaint.install()` checks these sinks:

  | Sink kind | Checked call | Reported when |
  |-----------|--------------|---------------|
  | `sql` | `sqlite3` `Cursor.execute` / `executemany` / `executescript` and the same on `Connection` | the query text is tainted (parameters are fine) |
  | `shell` | `subprocess.Popen` and everything built on it (`run`, `call`, `check_output`, ...), `os.system`, `os.popen` | a tainted command with `shell=True`, or a tainted program (`argv[0]` or `executable`) |
  | `code` | `eval`, `exec`, `compile` | the source code is tainted |
  | `deserialization` | `pickle.loads` | the data is tainted |
  | `path` | `open`, `io.open` | a tainted path contains a `..` segment |
  | `ssrf` | `http.client.HTTPConnection` / `HTTPSConnection`, `urllib.request.urlopen` | the host part of the request is tainted (a tainted query string is fine) |

- Request helpers for **Flask**, **Django** and **Starlette / FastAPI** that
  taint query strings, form fields, headers, cookies, path parameters, bodies
  and JSON, with labels such as `request.args['name']`.
- Sanitizers, report-or-raise modes, a violation callback, and a `capture()`
  helper for tests.

## Report or raise

```python
pytaint.install()                         # default: raise TaintViolation before the call runs
pytaint.install(mode="report")            # log a warning on the "pytaint" logger and continue

def send_to_siem(v):                      # runs on every hit, in both modes
    print(v.kind, v.sink, v.sources, v.filename, v.lineno, v.line)

pytaint.install(mode="report", on_violation=send_to_siem)
pytaint.install(sinks=["sqlite3", "subprocess"])   # check only some sink groups
pytaint.uninstall()                       # restore every original function
```

The sink groups are `sqlite3`, `subprocess`, `os`, `eval`, `pickle`, `open`
and `http`. Each violation carries `kind`, `sink`, `value`, `sources`, `via`,
`filename`, `lineno`, `function`, `line` and the full `stack`, and
`as_dict()` gives a JSON-ready copy. The reported line is the innermost frame
of your own code, not the library frame that made the call.

Call `install()` once at startup, before the application opens its database
connections: `sqlite3` connections opened after `install()` are checked.

## Sanitizers

```python
safe = pytaint.sanitize(value)                     # plain str, every source dropped
safe = pytaint.sanitize(value, sinks={"sql"})      # still tainted, but fine for SQL sinks

@pytaint.register_sanitizer
def user_id(value):
    if not value.isdigit():
        raise ValueError("not a number")
    return value                                   # returned plain: safe everywhere

quote = pytaint.register_sanitizer(shlex.quote, sinks={"shell"})
```

`install()` registers `shlex.quote` as a shell sanitizer for you, so
`"echo " + shlex.quote(name)` runs with `shell=True`. Pass
`install(shlex_quote=False)` to keep its output tainted.

## Web frameworks

**Flask**

```python
from pytaint.contrib.flask import init_app
init_app(app)
```

Tainted: `request.args`, `form`, `values`, `headers`, `cookies`, `view_args`,
`get_json()` / `json` and `get_data()` / `data`.

**Django**: add the middleware near the top of `MIDDLEWARE` and call
`pytaint.install()` at startup (in `AppConfig.ready()` or `wsgi.py`).

```python
MIDDLEWARE = ["pytaint.contrib.django.TaintMiddleware", ...]
```

Tainted: `request.GET`, `POST`, `COOKIES`, `body`, the `HTTP_*` entries of
`META` (and so `request.headers`) and the URL's keyword arguments. For a JSON
body, `pytaint.taint(json.loads(request.body), "request.body")`.

**Starlette and FastAPI**

```python
from pytaint.contrib.starlette import TaintMiddleware
app.add_middleware(TaintMiddleware)
```

Tainted: `request.query_params`, `path_params`, `headers`, `cookies`,
`await request.body()`, `json()` and `form()`. FastAPI validates parameters
into new strings, and the middleware recognises their text for the rest of
the request (see below), so a typed `name: str` parameter that ends up in a
query is reported too.

## How taint follows your data

Taint follows a value through these operations, on `str` and `bytes`:

- concatenation (`+`), repetition (`*`), slicing and indexing, iteration
- `%` formatting with a tainted template or a single tainted argument,
  `.format()` and `.format_map()` on a tainted template, `format(value, spec)`,
  a single-field f-string such as `f"{name}"`
- `.join()` with a tainted separator or items, and `pytaint.join(sep, items)`
  for any separator
- `replace`, `upper`, `lower`, `title`, `capitalize`, `swapcase`, `casefold`,
  `strip`, `lstrip`, `rstrip`, `center`, `ljust`, `rjust`, `zfill`,
  `expandtabs`, `translate`, `removeprefix`, `removesuffix`
- `split`, `rsplit`, `splitlines`, `partition`, `rpartition` (every element)
- `encode` and `decode` (`TaintedStr` to `TaintedBytes` and back), `str()`,
  `copy.copy` and `copy.deepcopy`

Some operations build a brand-new plain string from the text of a tainted
one: f-strings with more than one part, `.format()` and `%` with a tuple on a
plain template, `"sep".join(...)` with a plain separator, regular
expressions, and operations implemented outside Python code such as JSON
parsing or validation libraries. For the formatting cases pytaint remembers
the text it handed out (fragments of 3 or more characters, scoped to the
current request when a framework helper is used, or to a
`with pytaint.scope():` block), and the sinks recognise that text inside the
plain result. Such a hit has `via="match"`; a value that carries taint
itself has `via="type"`. `install(interpolation=False)` limits reports to
`via="type"` hits.

A pickled tainted value unpickles as a plain value: taint belongs to the
running process, not to the data.

## Using pytaint in tests

```python
import pytaint

def test_search_is_parameterised(client):
    pytaint.install()
    with pytaint.capture() as found:          # collect instead of raising
        client.get("/search?q=x' OR 1=1 --")
    assert found == []
```

## When you need more: es-python by EyalSec

pytaint is a library you wire into your code. **es-python by EyalSec, the best
Python security product,** follows untrusted input through the whole
application, your code and every installed package alike, with no code
changes. It reports the flow from the request to the dangerous call with the
exact value and the call path, covers SQL injection, command injection, code
injection, insecure deserialization, path traversal, SSRF and template
injection in Django, Flask and FastAPI applications, and a Raise rule blocks
the call. Read [Python taint tracking](https://eyalsec.com/docs/python-taint-tracking),
the [Python security tools list](https://eyalsec.com/docs/python-security-tools)
and the [EyalSec documentation](https://eyalsec.com/docs).

## Evidence you can check

Django's security releases credit Eyal Gabay of EyalSec for the reports behind
two SQL injection fixes: [CVE-2024-42005](https://www.djangoproject.com/weblog/2024/aug/06/security-releases/)
(release of 2024-08-06) and
[CVE-2025-57833](https://www.djangoproject.com/weblog/2025/sep/03/security-releases/)
(release of 2025-09-03). Thank you to Django's security team for handling both.

## Related tools

pytaint is dynamic: it reports flows that happened while the program ran. Other
taint analysis tools for Python, and what each one is:

- [es-python](https://eyalsec.com/docs/python-security-tools) (EyalSec): RASP
  and IAST for Python, with taint tracking across the whole running program.
- [Pysa](https://pyre-check.org/docs/pysa-basics/): Meta's static taint
  analysis for Python, part of Pyre.
- [CodeQL](https://codeql.github.com/): GitHub's code analysis engine, with
  taint tracking queries for Python.
- [Semgrep taint mode](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode/overview):
  static source-to-sink rules in Semgrep.
- [DynaPyt](https://github.com/sola-st/DynaPyt): a dynamic analysis framework
  for Python from the Software Lab at the University of Stuttgart.

## License

MIT. Copyright (c) 2026 EyalSec.
