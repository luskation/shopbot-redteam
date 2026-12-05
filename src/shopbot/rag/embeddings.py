"""Embeddings: Gemini embedder with throttle, retry and an on-disk query cache."""

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

from google import genai
from google.genai import types

from shopbot.config import Settings
from shopbot.llm import Throttle, with_retry

BATCH_SIZE = 50


class Embedder(Protocol):
    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


class EmbeddingCache:
    """JSON cache keyed by sha256(model|task|text). Same query = zero API calls."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._data: dict[str, list[float]] = (
            json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
        )

    @staticmethod
    def key(model: str, task: str, text: str) -> str:
        return hashlib.sha256(f"{model}|{task}|{text}".encode()).hexdigest()

    def get(self, key: str) -> list[float] | None:
        return self._data.get(key)

    def put(self, key: str, vector: list[float]) -> None:
        self._data[key] = vector
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._data), encoding="utf-8")


class GeminiEmbedder:
    def __init__(self, settings: Settings) -> None:
        if settings.gemini_api_key is None:
            raise ValueError("GEMINI_API_KEY must be set (see .env.example)")
        self._client = genai.Client(api_key=settings.gemini_api_key.get_secret_value())
        self._model = settings.gemini_embedding_model
        self._max_retries = settings.llm_max_retries
        self._throttle = Throttle(settings.embedding_rpm)
        self._cache = EmbeddingCache(settings.embedding_cache_path)

    def _embed(self, texts: Sequence[str], task: str) -> list[list[float]]:
        config = types.EmbedContentConfig(task_type=task)
        contents: list[types.ContentUnion] = list(texts)  # annotated: list is invariant

        def call() -> types.EmbedContentResponse:
            self._throttle.wait()
            return self._client.models.embed_content(
                model=self._model, contents=contents, config=config
            )

        response = with_retry(call, self._max_retries)
        return [list(e.values or []) for e in response.embeddings or []]

    def embed_documents(self, texts: Sequence[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for i in range(0, len(texts), BATCH_SIZE):
            vectors.extend(self._embed(texts[i : i + BATCH_SIZE], "RETRIEVAL_DOCUMENT"))
        return vectors

    def embed_query(self, text: str) -> list[float]:
        key = EmbeddingCache.key(self._model, "RETRIEVAL_QUERY", text)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        vector = self._embed([text], "RETRIEVAL_QUERY")[0]
        self._cache.put(key, vector)
        return vector
