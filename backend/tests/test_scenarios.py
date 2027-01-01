import pytest

from aigs.demo.scenarios import ALL


@pytest.mark.parametrize("name", list(ALL))
async def test_acceptance(demo, name):
    checks = await ALL[name](*demo)
    assert checks.items and not [c for c in checks.items if not c[1]]
