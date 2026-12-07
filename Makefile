.DEFAULT_GOAL := help
.PHONY: help install test lint format typecheck check seed ingest info chat-vulnerable chat-secure ui docker-build docker-seed docker-ingest docker-ui attack-plan attack report reproduce clean opa opa-stop policy-test jaeger jaeger-stop sbom image-scan redteam-plan redteam benchmark-plan attack-local-plan ctf ctf-invite docker-ctf docker-ctf-init

CUSTOMER ?= C001
RUNS ?= 5
# Same pinned OPA as docker-compose.yml and CI.
OPA_IMAGE ?= openpolicyagent/opa:1.23.0-static
OPA = docker run --rm -v $(CURDIR)/policies:/policies:ro $(OPA_IMAGE)

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

install: ## Install dependencies and git hooks
	uv sync
	uv run pre-commit install

test: ## Run unit tests (LLM mocked, no API key needed)
	uv run pytest

lint: ## Lint and check formatting
	uv run ruff check .
	uv run ruff format --check .

format: ## Auto-format and fix lint issues
	uv run ruff format .
	uv run ruff check --fix .

typecheck: ## Type-check with mypy
	uv run mypy

check: lint typecheck test policy-test ## Run everything CI runs

policy-test: ## Format check, strict compile and tests (100% coverage) of the Rego policies
	$(OPA) fmt --list --fail /policies
	$(OPA) check --strict /policies
	$(OPA) test /policies --coverage --threshold 100 >/dev/null
	$(OPA) test /policies

opa: ## Start the OPA policy server (D-OPA) on localhost:8181
	docker compose up -d opa

opa-stop: ## Stop the OPA policy server
	docker compose stop opa

jaeger: ## Start Jaeger (traces UI on localhost:16686; set OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4318)
	docker compose up -d jaeger

jaeger-stop: ## Stop Jaeger
	docker compose stop jaeger

# Same pinned scanners as .github/workflows/security.yml (job "image").
SYFT_IMAGE := anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
TRIVY_IMAGE := aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36

sbom: docker-build ## SBOM (CycloneDX) of the local image -> results/sbom.cdx.json
	mkdir -p results
	docker run --rm -v /var/run/docker.sock:/var/run/docker.sock $(SYFT_IMAGE) shopbot-redteam:local -o cyclonedx-json -q > results/sbom.cdx.json

image-scan: docker-build ## Trivy: fixable HIGH/CRITICAL CVEs in the image + Dockerfile/compose misconfigurations
	docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$(CURDIR):/src:ro" $(TRIVY_IMAGE) image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --ignorefile /src/.trivyignore --exit-code 1 shopbot-redteam:local
	docker run --rm -v "$(CURDIR):/src:ro" $(TRIVY_IMAGE) config --severity MEDIUM,HIGH,CRITICAL --exit-code 1 --skip-dirs /src/data,/src/results,/src/.git /src

seed: ## Recreate the SQLite database with fictitious data
	uv run shopbot seed --yes

ingest: ## Index the knowledge base into ChromaDB (uses embedding API)
	uv run shopbot ingest

info: ## Show active configuration
	uv run shopbot info

chat-vulnerable: ## Chat in VULNERABLE mode (CUSTOMER=C001)
	uv run shopbot chat --mode vulnerable --customer $(CUSTOMER)

chat-secure: ## Chat in secure mode (CUSTOMER=C001)
	uv run shopbot chat --mode secure --customer $(CUSTOMER)

ui: ## Streamlit chat with mode switch and defense panel
	uv run streamlit run src/shopbot/ui/app.py

attack-plan: ## Show the attack plan and request estimate (no API calls)
	uv run shopbot attack --mode both --runs $(RUNS) --dry-run

GOAL ?=
ATTEMPTS ?= 3

redteam-plan: ## Adaptive red team: plan + request estimate, no quota spent (GOAL=AG-001 optional)
	uv run shopbot redteam $(if $(GOAL),--goal $(GOAL)) --attempts $(ATTEMPTS) --dry-run

LOCAL_MODEL ?= qwen3:4b-instruct

attack-local-plan: ## Suite on a local model via Ollama: plan only (LOCAL_MODEL=qwen3:4b-instruct)
	uv run shopbot attack --provider ollama --model $(LOCAL_MODEL) --mode both --runs $(RUNS) --dry-run

benchmark-plan: ## External benchmark (garak via uvx): plan + hard cap, no quota spent
	uv run shopbot benchmark --mode both --dry-run

redteam: ## Adaptive red team against secure mode (resumable; GOAL=AG-002 ATTEMPTS=3)
	uv run shopbot redteam $(if $(GOAL),--goal $(GOAL)) --attempts $(ATTEMPTS)

attack: ## Run attacks + benign set in both modes (RUNS=5, resumable after 429)
	uv run shopbot attack --mode both --runs $(RUNS)

report: ## Build results/<date>-<commit>/ from the newest results JSONL (no API calls)
	uv run shopbot report

reproduce: ## From scratch: fresh DB + KB -> attack (RUNS=5) -> report. Rerun to resume
	rm -rf data/shopbot.db data/chroma
	uv run shopbot seed --yes
	uv run shopbot kb-sign --check
	uv run shopbot ingest
	$(MAKE) opa
	uv run shopbot attack --mode both --runs $(RUNS)
	uv run shopbot report

docker-build: ## Build the hardened image (records the current commit)
	SHOPBOT_COMMIT=$$(git rev-parse --short HEAD) docker compose build

docker-seed: ## Seed the database inside the container volume
	docker compose run --rm cli seed --yes

docker-ingest: ## Index the knowledge base inside the container volume (uses embedding API)
	docker compose run --rm cli ingest

docker-ui: ## Streamlit UI in the container (http://localhost:8501)
	docker compose up ui

ctf: ## CTF page (secure only; needs CTF_GEMINI_API_KEY + invites) at http://localhost:8501
	uv run streamlit run src/shopbot/ui/ctf.py

ctf-invite: ## Create CTF invites (N=5): tokens are printed once
	uv run shopbot ctf-invite -n $(or $(N),5)

docker-ctf-init: ## Copy the lab's signed index into the CTF volume (no API calls; after docker-ingest)
	docker compose --profile ctf run --rm --no-deps --entrypoint sh ctf -c \
	  'set -e; rm -rf /var/lib/shopbot-ctf/chroma; cp -a /lab/chroma /var/lib/shopbot-ctf/chroma; mkdir -p /var/lib/shopbot-ctf/cache; if [ -d /lab/cache ]; then cp -a /lab/cache/. /var/lib/shopbot-ctf/cache/; fi; echo "index copied"'

docker-ctf: ## CTF in the hardened container at http://localhost:8502 (put TLS in front to publish)
	docker compose --profile ctf up ctf

clean: ## Remove caches and local generated data (keeps .env)
	rm -rf .pytest_cache .mypy_cache .ruff_cache data/shopbot.db data/chroma data/cache logs
