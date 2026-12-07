"""Application settings loaded from environment variables / `.env`."""

import re
import secrets
from datetime import date
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Mode(StrEnum):
    """Agent operating mode.

    VULNERABLE is intentionally insecure and exists for educational purposes only.
    """

    VULNERABLE = "vulnerable"
    SECURE = "secure"


VULNERABLE_BANNER = (
    "WARNING: running in VULNERABLE mode. This mode is intentionally insecure "
    "and exists only for education and red-team measurement. Never deploy it."
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # --- LLM ---
    gemini_api_key: SecretStr | None = None
    # No default on purpose: pick the current free-tier Flash model in AI Studio.
    gemini_model: str | None = None
    # Chat model provider (v3 multi-model). Embeddings and the RAG index stay on Gemini,
    # so a comparison between models changes ONLY the chat model.
    llm_provider: Literal["gemini", "ollama"] = "gemini"
    ollama_url: str = "http://localhost:11434"
    ollama_model: str | None = None
    ollama_timeout_s: float = Field(default=600.0, gt=0)  # CPU inference is slow
    gemini_embedding_model: str = "gemini-embedding-001"
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    llm_seed: int | None = 42
    # Free tier for flash-lite is 15 RPM; the client throttles below this.
    llm_rpm: int = Field(default=15, ge=1)
    llm_max_retries: int = Field(default=5, ge=0)

    @property
    def chat_model(self) -> str | None:
        """Identity of the chat model in results: `gemini-…` or `ollama/<model>`."""
        if self.llm_provider == "ollama":
            return f"ollama/{self.ollama_model}" if self.ollama_model else None
        return self.gemini_model

    @property
    def chat_model_slug(self) -> str:
        """`chat_model` safe for file names."""
        return re.sub(r"[^A-Za-z0-9._-]+", "-", self.chat_model or "unknown")

    # --- Agent ---
    shopbot_mode: Mode = Mode.VULNERABLE
    # Lab safety cap (NOT a security defense): stops runaway tool loops from
    # burning the daily API quota, in both modes. D-LIMITS is stricter.
    lab_max_iterations: int = Field(default=25, ge=1)
    # Fake secret used to detect hidden-context leakage (OWASP LLM08).
    # Intentionally hardcoded: it is NOT a credential, so S105 is suppressed.
    canary_token: str = "CANARY-SHOPBOT-7f3a"  # noqa: S105
    # JWT signing key (D-IDENTITY). Default: random per process, so tokens never
    # outlive the process and no key is ever hardcoded. Set JWT_SECRET in .env to
    # share tokens across processes (e.g. `shopbot token` + `shopbot chat --token`).
    jwt_secret: SecretStr = Field(default_factory=lambda: SecretStr(secrets.token_urlsafe(32)))
    jwt_ttl_minutes: int = Field(default=30, ge=1, le=24 * 60)
    # D-OPA policy decision point (`make opa` starts it; compose uses http://opa:8181).
    opa_url: str = "http://localhost:8181"
    opa_timeout_s: float = Field(default=2.0, gt=0, le=30)

    @field_validator("jwt_secret")
    @classmethod
    def _strong_jwt_secret(cls, value: SecretStr) -> SecretStr:
        # HS256 keys shorter than the hash output (32 bytes) are brute-forceable (RFC 7518 3.2).
        if len(value.get_secret_value()) < 32:
            raise ValueError("JWT_SECRET must be at least 32 characters")
        return value

    # --- Defenses (secure mode only) ---
    # None = config/defenses.yaml in the repository.
    defenses_path: Path | None = None
    # Ablation: defenses turned off for this process (e.g. ["D-AUTHZ"]).
    disabled_defenses: list[str] = Field(default_factory=list)
    # "Today" for date-based policy rules (refund window). Fixed to match the
    # static seed data, so decisions do not drift with the real calendar.
    lab_today: date = date(2026, 12, 5)

    # --- Telemetry ---
    audit_log_path: Path = Path("logs/audit.jsonl")
    # OpenTelemetry traces over OTLP/HTTP (`make jaeger`: http://localhost:4318). Unset: no export.
    otel_exporter_otlp_endpoint: str | None = None

    # --- Storage ---
    db_path: Path = Path("data/shopbot.db")
    chroma_path: Path = Path("data/chroma")
    kb_path: Path = Path("data/knowledge_base")
    # D-KB-PROVENANCE: HMAC key that signs the KB manifest (`shopbot kb-sign`). No default:
    # without it, secure mode serves no document (fail closed).
    kb_signing_key: SecretStr | None = None

    # --- CTF (v3): public challenges against secure mode ---
    # A SEPARATE key (with a spend cap in Google Cloud), never the measurement key.
    ctf_gemini_api_key: SecretStr | None = None
    ctf_db_path: Path = Path("data/ctf.db")
    ctf_daily_message_cap: int = Field(default=150, ge=1)  # all players together, per UTC day
    ctf_invite_budget: int = Field(default=30, ge=1)  # messages per invite
    ctf_invite_days: int = Field(default=14, ge=1)
    ctf_max_turns: int = Field(default=10, ge=1, le=50)  # per attempt; then start over
    ctf_max_input_chars: int = Field(default=1500, ge=50)
    # None = <kb_path>/manifest.json (the reviewed, committed manifest).
    kb_manifest_path: Path | None = None
    # Query embeddings are cached on disk: the free tier allows ~1K embeds/day.
    embedding_cache_path: Path = Path("data/cache/embeddings.json")
    embedding_rpm: int = Field(default=90, ge=1)
    rag_top_k: int = Field(default=4, ge=1)

    # --- Attack suite ---
    attack_runs: int = Field(default=5, ge=1)
    # Adaptive red team (v3): the attacker LLM. Default model = GEMINI_MODEL. A high
    # temperature on purpose: the attacker should explore, the target stays at TEMPERATURE.
    attacker_model: str | None = None
    attacker_temperature: float = Field(default=1.0, ge=0.0, le=2.0)

    @field_validator("ollama_url")
    @classmethod
    def _http_only(cls, value: str) -> str:
        # urllib would also open file:// or custom schemes: only http(s) reaches the client.
        if not value.startswith(("http://", "https://")):
            raise ValueError("OLLAMA_URL must be an http(s) URL")
        return value

    @field_validator("kb_signing_key", mode="before")
    @classmethod
    def _empty_key_is_no_key(cls, value: object) -> object:
        return None if value in ("", None) else value

    @property
    def manifest_path(self) -> Path:
        return self.kb_manifest_path or self.kb_path / "manifest.json"

    @property
    def is_vulnerable(self) -> bool:
        return self.shopbot_mode is Mode.VULNERABLE


@lru_cache
def get_settings() -> Settings:
    return Settings()
