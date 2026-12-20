from __future__ import annotations

import pytaint


def test_compile_and_exec_inherit_callers_future_flags():
    pytaint.install()
    code = compile("def f(x: Undefined): pass", "<s>", "exec")
    exec(code, {})
    exec("def g(x: AlsoUndefined): pass", {})
    assert eval("1 + 1") == 2
