PYTHON ?= python3
export PYTHONPATH := $(CURDIR)/src

.PHONY: help check test lint demo compose-config clean

help:
	@printf '%s\n' 'make check         Run lint, tests, demo and Compose validation' \
		'make test          Run offline detection tests' \
		'make lint          Compile-check the package' \
		'make demo          Replay the synthetic fixture' \
		'make compose-config Validate the observability Compose file' \
		'make clean         Remove generated artifacts'

check: lint test demo compose-config

test:
	$(PYTHON) -m unittest discover -s tests -v

lint:
	$(PYTHON) -m compileall -q src tests scripts

demo:
	@mkdir -p artifacts
	PYTHONPATH=src $(PYTHON) -m detection_lab.cli replay --input fixtures/events.json --output artifacts/detection-report.json
	@PYTHONPATH=src $(PYTHON) -c "import json; print('synthetic detections:', json.load(open('artifacts/detection-report.json'))['detection_count'])"

compose-config:
	docker compose config --quiet

clean:
	rm -rf artifacts src/detection_lab/__pycache__ tests/__pycache__ scripts/__pycache__
