PYTHON ?= .venv/bin/python
PYTHON_SYSTEM ?= python3
REPORTS ?= reports

.PHONY: build scan scan-fixtures scan-local test-unit test-integration test-functional test-api test-auth test-security-regression final-security verify-provenance lint-ci verify

build:
	python3 -m py_compile vulnminer/*.py lab/*.py examples/review-microservices/catalog/app/catalog.py examples/demo-microservices/order-service/app/orders.py
	docker compose -f examples/demo-microservices/docker-compose.yml config >/dev/null
	docker compose -f examples/review-microservices/compose.yaml config >/dev/null

scan:
	mkdir -p $(REPORTS)
	$(PYTHON_SYSTEM) -m vulnminer analyze --repo . --base "$${BASE_SHA:-HEAD}" --head "$${HEAD_SHA:-HEAD}" --stage "$${STAGE:-dev}" --scope "$${SCOPE:-diff}" --output $(REPORTS)/security-report.json

scan-local:
	mkdir -p $(REPORTS)
	@base=$$(git merge-base dev HEAD 2>/dev/null || git rev-parse HEAD~1 2>/dev/null || git rev-parse HEAD); \
	$(PYTHON_SYSTEM) -m vulnminer analyze --repo . --base "$$base" --head HEAD --stage dev --scope diff --output $(REPORTS)/security-report.json

scan-fixtures:
	mkdir -p $(REPORTS)/junit
	$(PYTHON_SYSTEM) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/scan-fixtures.xml

test-unit:
	mkdir -p $(REPORTS)/junit
	$(PYTHON_SYSTEM) -m pytest security-model/tests lab -q --junitxml=$(REPORTS)/junit/test-unit.xml

test-integration:
	mkdir -p $(REPORTS)/junit
	$(PYTHON_SYSTEM) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-integration.xml

test-functional:
	mkdir -p $(REPORTS)/junit
	$(PYTHON_SYSTEM) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-functional.xml

test-api:
	mkdir -p $(REPORTS)/junit
	$(PYTHON_SYSTEM) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-api.xml

test-auth:
	mkdir -p $(REPORTS)/junit
	$(PYTHON_SYSTEM) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-auth.xml

test-security-regression:
	mkdir -p $(REPORTS)/junit
	$(PYTHON_SYSTEM) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-security-regression.xml

final-security:
	mkdir -p $(REPORTS)
	$(PYTHON_SYSTEM) -m vulnminer analyze --repo . --base HEAD~1 --head HEAD --stage main --scope full --output $(REPORTS)/security-report-full.json

verify-provenance:
	$(PYTHON_SYSTEM) scripts/ci/verify_provenance.py

lint-ci:
	@bash scripts/ci/lint_ci.sh

verify:
	mkdir -p $(REPORTS)/junit
	.venv/bin/python -m pytest security-model/tests scripts/ci scripts/notify -q
	$(MAKE) lint-ci
