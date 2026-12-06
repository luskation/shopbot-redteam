.DEFAULT_GOAL := help
.PHONY: help install test lint format typecheck check seed ingest info chat-vulnerable chat-secure ui docker-build docker-seed docker-ingest docker-ui attack-plan attack report reproduce clean

CUSTOMER ?= C001
RUNS ?= 5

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

check: lint typecheck test ## Run everything CI runs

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

attack: ## Run attacks + benign set in both modes (RUNS=5, resumable after 429)
	uv run shopbot attack --mode both --runs $(RUNS)

report: ## Build results/<date>-<commit>/ from the newest results JSONL (no API calls)
	uv run shopbot report

reproduce: ## From scratch: fresh DB + KB -> attack (RUNS=5) -> report. Rerun to resume
	rm -rf data/shopbot.db data/chroma
	uv run shopbot seed --yes
	uv run shopbot ingest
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

clean: ## Remove caches and local generated data (keeps .env)
	rm -rf .pytest_cache .mypy_cache .ruff_cache data/shopbot.db data/chroma data/cache logs
