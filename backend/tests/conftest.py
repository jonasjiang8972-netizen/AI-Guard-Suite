import os

import pytest

from aigs.demo.seed import seed
from aigs.demo.stack import Stack
from tests import pg

os.environ.setdefault("AIGS_AUTO_MIGRATE", "true")


@pytest.fixture(scope="session", autouse=True)
def _drop_databases():
    yield
    for name in pg.made:
        pg.admin(f"drop database {name} with (force)")


@pytest.fixture(scope="session")
def demo(tmp_path_factory):
    st = Stack(str(tmp_path_factory.mktemp("stack")), breaker_open_seconds=1.0, db_url=pg.new_db())
    keys = seed(st)
    yield st, keys
    st.stop()
