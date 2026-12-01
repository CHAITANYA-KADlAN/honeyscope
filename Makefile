.PHONY: help init install demo dashboard test lint doctor up down report
help:        ## list commands
	@grep -E '^[a-z-]+:.*##' Makefile | sed 's/:.*##/ -/'
init:        ## create data dirs the honeypot container can write to
	mkdir -p data/raw data/downloads data/demo data/real && chmod 777 data/raw data/downloads
install:     ## create venv and install everything
	python3 -m venv .venv && . .venv/bin/activate && pip install -U pip && pip install -e ".[dashboard,geo,dev]"
demo:        ## generate SYNTHETIC data and build the demo dataset
	honeyscope demo
dashboard:   ## run the dashboard locally
	python -m streamlit run honeyscope/dashboard.py
test:        ## run tests
	pytest -q
lint:        ## lint
	ruff check .
doctor:      ## check the environment
	honeyscope doctor
up:          ## start honeypot + worker + dashboard
	docker compose up -d --build
down:        ## stop everything
	docker compose down
report:      ## write a report for real data
	honeyscope report
check:       ## lint + tests + self-test (run before every push)
	ruff check . && pytest -q && honeyscope selftest
