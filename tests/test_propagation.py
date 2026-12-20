import copy
import pickle

import pytest

import pytaint
from pytaint import TaintedBytes, TaintedStr, is_tainted, sources_of, taint

T = taint("Abc Def", source="src")
B = taint(b"Abc Def", source="bsrc")


def test_taint_returns_subclass_equal_to_original():
    assert isinstance(T, str) and type(T) is TaintedStr
    assert T == "Abc Def" and hash(T) == hash("Abc Def")
    assert isinstance(B, bytes) and type(B) is TaintedBytes
    assert sources_of(T) == {"src"}


def test_plain_values_are_not_tainted():
    assert not is_tainted("x")
    assert not is_tainted(b"x")
    assert not is_tainted(5)
    assert sources_of("x") == set()


STR_CASES = [
    ("concat right", lambda t: t + "!"),
    ("concat left", lambda t: "SELECT " + t),
    ("concat both tainted", lambda t: t + taint("x", "other")),
    ("repeat", lambda t: t * 2),
    ("rrepeat", lambda t: 2 * t),
    ("percent template", lambda t: (t + " %s") % "x"),
    ("percent arg", lambda t: "v=%s" % t),
    ("percent tuple arg on tainted template", lambda t: (t + "%s%s") % ("a", "b")),
    ("format on tainted template", lambda t: (t + "{}").format("x")),
    ("format arg on tainted template", lambda t: taint("{}-{}", "tpl").format(t, "x")),
    ("format_map", lambda t: (t + "{a}").format_map({"a": 1})),
    ("format()", lambda t: format(t, ">20")),
    ("single-field f-string", lambda t: f"{t}"),
    ("join tainted sep", lambda t: t.join(["a", "b"])),
    ("join tainted item", lambda t: taint(",", "sep").join(["a", t])),
    ("pytaint.join plain sep", lambda t: pytaint.join(",", ["a", t])),
    ("slice", lambda t: t[1:5]),
    ("index", lambda t: t[1]),
    ("iterate", lambda t: list(t)[2]),
    ("replace", lambda t: t.replace("A", "Z")),
    ("upper", lambda t: t.upper()),
    ("lower", lambda t: t.lower()),
    ("title", lambda t: t.title()),
    ("capitalize", lambda t: t.capitalize()),
    ("swapcase", lambda t: t.swapcase()),
    ("casefold", lambda t: t.casefold()),
    ("strip", lambda t: ("  " + t + "  ").strip()),
    ("lstrip", lambda t: (" " + t).lstrip()),
    ("rstrip", lambda t: (t + " ").rstrip()),
    ("center", lambda t: t.center(20)),
    ("ljust", lambda t: t.ljust(20)),
    ("rjust", lambda t: t.rjust(20)),
    ("zfill", lambda t: t.zfill(20)),
    ("expandtabs", lambda t: (t + "\t").expandtabs()),
    ("translate", lambda t: t.translate({65: 90})),
    ("removeprefix", lambda t: t.removeprefix("A")),
    ("removesuffix", lambda t: t.removesuffix("f")),
    ("str()", lambda t: str(t)),
    ("encode then decode", lambda t: t.encode().decode()),
    ("copy", lambda t: copy.copy(t)),
    ("deepcopy", lambda t: copy.deepcopy([t])[0]),
]


@pytest.mark.parametrize("name,op", STR_CASES, ids=[c[0] for c in STR_CASES])
def test_str_operation_keeps_taint(name, op):
    result = op(T)
    assert is_tainted(result), name
    assert "src" in sources_of(result)


SPLIT_CASES = [
    ("split", lambda t: t.split()),
    ("split sep", lambda t: t.split(" ")),
    ("rsplit", lambda t: t.rsplit(" ", 1)),
    ("splitlines", lambda t: (t + "\nx").splitlines()),
    ("partition", lambda t: t.partition(" ")),
    ("rpartition", lambda t: t.rpartition(" ")),
]


@pytest.mark.parametrize("name,op", SPLIT_CASES, ids=[c[0] for c in SPLIT_CASES])
def test_split_elements_keep_taint(name, op):
    parts = [p for p in op(T) if p]
    assert parts and all(is_tainted(p) for p in parts)


def test_encode_returns_tainted_bytes():
    b = T.encode("utf-8")
    assert type(b) is TaintedBytes and sources_of(b) == {"src"}


BYTES_CASES = [
    ("concat", lambda b: b"x" + b),
    ("concat right", lambda b: b + b"x"),
    ("percent", lambda b: b"v=%s" % b),
    ("join", lambda b: b.join([b"a", b"b"])),
    ("pytaint.join", lambda b: pytaint.join(b",", [b"a", b])),
    ("slice", lambda b: b[1:4]),
    ("replace", lambda b: b.replace(b"A", b"Z")),
    ("upper", lambda b: b.upper()),
    ("lower", lambda b: b.lower()),
    ("strip", lambda b: (b" " + b + b" ").strip()),
    ("decode", lambda b: b.decode()),
]


@pytest.mark.parametrize("name,op", BYTES_CASES, ids=[c[0] for c in BYTES_CASES])
def test_bytes_operation_keeps_taint(name, op):
    result = op(B)
    assert is_tainted(result)
    assert sources_of(result) == {"bsrc"}


def test_bytes_split_elements():
    assert all(is_tainted(p) for p in B.split())
    assert B[0] == ord("A")  # indexing bytes gives an int, as usual


def test_sources_merge():
    a = taint("a", "one")
    b = taint("b", "two")
    assert sources_of(a + b) == {"one", "two"}
    assert sources_of(taint(a, "three")) == {"one", "three"}


# Plain scope: these build a new plain str, so the result carries no taint
# (the sinks still recognise the tainted text inside it; see test_sinks).
DROPS = [
    ("multi-part f-string", lambda t: f"x{t}y"),
    ("format on plain template", lambda t: "{} y".format(t)),
    ("percent tuple on plain template", lambda t: "%s and %s" % (t, "y")),
    ("plain separator join", lambda t: ",".join(["a", t])),
    ("repr", lambda t: repr(t)),
]


@pytest.mark.parametrize("name,op", DROPS, ids=[d[0] for d in DROPS])
def test_documented_operations_return_plain(name, op):
    result = op(T)
    assert type(result) is str


def test_pickle_round_trip_is_plain():
    out = pickle.loads(pickle.dumps(T))
    assert out == T and type(out) is str


def test_taint_containers_deep():
    data = taint({"user": {"name": "bob", "tags": ["a", ("b",)], "age": 3}}, "request.json")
    assert is_tainted(data["user"]["name"])
    assert is_tainted(data["user"]["tags"][0])
    assert is_tainted(data["user"]["tags"][1][0])
    assert data["user"]["age"] == 3
    assert all(is_tainted(k) for k in data)


def test_clean_prefix_tracking():
    url = "https://api.example.com/?q=" + taint("x", "q")
    assert url._pt_prefix == len("https://api.example.com/?q=")
    assert not is_tainted(url[:10])
    assert is_tainted(url[-1])
    assert not is_tainted(url.split("?")[0])


def test_tainted_str_behaves_like_str():
    d = {"Abc Def": 1}
    assert d[T] == 1
    assert T.startswith("Abc") and "Def" in T and len(T) == 7
    assert T.isascii() and T.find("D") == 4
    assert sorted([taint("b", "x"), "a"]) == ["a", "b"]
