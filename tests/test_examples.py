"""Run the published examples and check the custom provider's limits."""

import runpy
from pathlib import Path

import pytest

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


@pytest.mark.parametrize("path", sorted(EXAMPLES.glob("*.py")), ids=lambda p: p.name)
def test_example_runs(path):
    runpy.run_path(str(path), run_name="__main__")


def test_decimal_provider_bounds():
    (script,) = EXAMPLES.glob("*_custom_format.py")
    provider = runpy.run_path(str(script))["DecimalText"]()
    for value in ("0", "9" * 128):
        assert provider.unrank(provider.rank(value)) == value
    with pytest.raises(TypeError):
        provider.rank(b"1")
    for value in ("00", "1" * 129):
        with pytest.raises(ValueError):
            provider.rank(value)
    with pytest.raises(ValueError):
        provider.unrank(provider.cardinality)
