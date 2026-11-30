.PHONY: install test check demo build evaluate
install:
	python -m pip install -c constraints.txt '.[dev,ui,sbom]'
test:
	python -m pytest -q
check:
	python -m ruff check src tests scripts
	python -m mypy src/supplyguard
	$(MAKE) test
demo:
	supplyguard baseline compare demo --baseline examples/baseline.json --policy examples/policy.yml
evaluate:
	python scripts/evaluate.py
build:
	python -m build
	python -m twine check dist/*
