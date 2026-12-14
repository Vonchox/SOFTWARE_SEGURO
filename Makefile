# Usa el virtualenv si existe (local); en CI se ejecuta con el python del runner.
PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
PYTHON_SYSTEM ?= $(PYTHON)
REPORTS ?= reports

.PHONY: build scan scan-fixtures scan-local test-unit test-integration test-functional test-api test-auth test-security-regression final-security verify-provenance lint-ci verify demo-scenario collect-evidence

build:
	python3 -m py_compile vulnminer/*.py lab/*.py scripts/ci/*.py scripts/demo/*.py scripts/notify/*.py examples/review-microservices/catalog/app/catalog.py examples/demo-microservices/order-service/app/orders.py
	docker compose -f examples/demo-microservices/docker-compose.yml config >/dev/null
	docker compose -f examples/review-microservices/compose.yaml config >/dev/null

scan:
	mkdir -p $(REPORTS)
	$(PYTHON) -m vulnminer analyze --repo . --base "$${BASE_SHA:-HEAD}" --head "$${HEAD_SHA:-HEAD}" --stage "$${STAGE:-dev}" --output $(REPORTS)/security-report.json

scan-local:
	mkdir -p $(REPORTS)
	@base=$$(git merge-base dev HEAD 2>/dev/null || git rev-parse HEAD~1 2>/dev/null || git rev-parse HEAD); \
	$(PYTHON) -m vulnminer analyze --repo . --base "$$base" --head HEAD --stage dev --output $(REPORTS)/security-report.json

# Golden set (T-2.10): aplica cada parche de demostración y comprueba el
# código de salida (0/1/2) y la categoría OWASP esperadas; después, la suite.
scan-fixtures:
	mkdir -p $(REPORTS)/junit
	$(PYTHON) scripts/demo/check_patches.py
	$(PYTHON) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/scan-fixtures.xml

test-unit:
	mkdir -p $(REPORTS)/junit
	$(PYTHON) -m pytest security-model/tests lab -q --junitxml=$(REPORTS)/junit/test-unit.xml

test-integration:
	mkdir -p $(REPORTS)/junit
	$(PYTHON) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-integration.xml

test-functional:
	mkdir -p $(REPORTS)/junit
	$(PYTHON) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-functional.xml

test-api:
	mkdir -p $(REPORTS)/junit
	$(PYTHON) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-api.xml

test-auth:
	mkdir -p $(REPORTS)/junit
	$(PYTHON) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-auth.xml

test-security-regression:
	mkdir -p $(REPORTS)/junit
	$(PYTHON) -m pytest security-model/tests -q --junitxml=$(REPORTS)/junit/test-security-regression.xml

final-security:
	mkdir -p $(REPORTS)
	$(PYTHON) -m vulnminer analyze --repo . --base HEAD~1 --head HEAD --stage main --output $(REPORTS)/security-report.json

verify-provenance:
	$(PYTHON) scripts/ci/verify_provenance.py

lint-ci:
	@PYTHON=$(PYTHON) bash scripts/ci/lint_ci.sh

# Verificación total local: compila, calibra el gate con los escenarios,
# revisa el CI y ejecuta la suite completa (sin `|| true`: si algo falla, sale rojo).
verify: build scan-fixtures lint-ci
	mkdir -p $(REPORTS)/junit
	$(PYTHON) -m pytest security-model/tests scripts/ci scripts/notify -q --junitxml=$(REPORTS)/junit/verify.xml

# Escenarios E01-E12 contra GitHub: make demo-scenario ID=E02 FLAGS=--watch
demo-scenario:
	bash scripts/demo/run_scenario.sh $(ID) $(FLAGS)

# Descarga la evidencia de un escenario: make collect-evidence ID=E02 PR=16
collect-evidence:
	bash scripts/demo/collect_evidence.sh $(ID) $(PR)
