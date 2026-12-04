"""ChromaDB client factory (local, persistent, telemetry off)."""

from pathlib import Path

import chromadb
from chromadb.api import ClientAPI
from chromadb.config import Settings as ChromaSettings

COLLECTION = "shopbot-kb"


def get_client(path: Path) -> ClientAPI:
    # Chroma ships with anonymized telemetry ON by default; we turn it off.
    return chromadb.PersistentClient(
        path=str(path), settings=ChromaSettings(anonymized_telemetry=False)
    )
