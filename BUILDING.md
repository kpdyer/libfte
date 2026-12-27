# Development and building

Use Python 3.10 or later. libfte is pure Python, and `cryptography` supplies
prebuilt wheels on supported platforms. You need access to PyPI or a mirror
to install dependencies.

## Development setup

```bash
git clone https://github.com/kpdyer/libfte.git
cd libfte
python -m venv .venv
. .venv/bin/activate
python -m pip install -e ".[dev]"
```

To run the tests with coverage, use `pytest`.

```bash
python -m pytest --cov=fte
```

See the [runnable examples](examples/) and [benchmarks](docs/performance.md).

## Building distributions

```bash
python -m pip install build
python -m build
```

This produces a source distribution and a `py3-none-any` wheel in `dist/`.
Build isolation installs `setuptools>=77`. If you already have it installed,
use `python -m build --no-isolation` to build offline.
