import pytest

import pytaint
from pytaint._core import registry


@pytest.fixture(autouse=True)
def _clean():
    registry.clear()
    yield
    pytaint.uninstall()
    registry.clear()


@pytest.fixture
def installed():
    pytaint.install()
    yield
    pytaint.uninstall()


@pytest.fixture
def t():
    return pytaint.taint("evil' OR '1'='1", source="request.args['q']")
