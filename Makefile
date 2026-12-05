PY ?= .venv/bin/python

.PHONY: setup check rules catalog judge selftest test docs images

setup:
	uv venv --python 3.12 .venv && uv pip install --python $(PY) -e '.[dev]'

check: rules catalog test judge

rules:
	$(PY) -m csb rules

catalog:
	$(PY) -m csb catalog stats

judge:
	$(PY) -W ignore -m csb judge --json runs/judge.json

selftest:
	$(PY) -m csb selftest-drivers

test:
	$(PY) -m pytest tests -q

docs:
	$(PY) -m csb rules --markdown docs/rules.md

images:
	./tools/build_images.sh python javascript typescript java kotlin scala csharp go rust c cpp swift php ruby dart r julia lua perl elixir
