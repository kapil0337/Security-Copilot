.PHONY: install test run-api run-cli docker-build docker-up docker-down lint

install:
	pip install -r requirements-dev.txt
	pip install -e .

test:
	pytest -v

run-api:
	uvicorn security_copilot.api:app --reload --host 0.0.0.0 --port 8000

run-cli:
	security-copilot analyze samples/trivy_scan.json --scanner trivy -o reports/

docker-build:
	docker compose build

docker-up:
	docker compose up

docker-down:
	docker compose down
