import pytest

from aigs.demo.seed import seed
from aigs.demo.stack import Stack


@pytest.fixture(scope="session")
def demo(tmp_path_factory):
    st = Stack(str(tmp_path_factory.mktemp("stack")), breaker_open_seconds=1.0)
    keys = seed(st)
    yield st, keys
    st.stop()
