.PHONY: run detect test install-local clean

PYTHON ?= python3

run:
	$(PYTHON) -m omni --help

detect:
	$(PYTHON) -m omni detect

test:
	$(PYTHON) -m unittest discover -s tests -v

install-local:
	$(PYTHON) -m pip install --user -e .

clean:
	rm -rf build dist *.egg-info .pytest_cache __pycache__ omni/__pycache__
