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
    # 测试时全部服务在一个进程里，后台又会跑沙箱，检测偶尔被挤到 300 毫秒以上；正式部署各是各的进程
    st = Stack(str(tmp_path_factory.mktemp("stack")), breaker_open_seconds=1.0, detect_timeout_ms=1500, db_url=pg.new_db())
    keys = seed(st)
    yield st, keys
    st.stop()
