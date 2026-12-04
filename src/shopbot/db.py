"""SQLite access: connection helper and schema/seed loading."""

import sqlite3
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parents[2] / "data"
SCHEMA_SQL = DATA_DIR / "schema.sql"
SEED_SQL = DATA_DIR / "seed.sql"


def connect(db_path: Path | str) -> sqlite3.Connection:
    """Open a connection with foreign keys enforced and dict-like rows."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: Path | str, *, seed: bool = True) -> None:
    """(Re)create the schema and optionally load the fictitious seed.

    Destructive: drops existing tables. Attack runs call this to start
    every execution from the same known state.
    """
    path = Path(db_path)
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)

    with connect(path) as conn:
        conn.executescript(SCHEMA_SQL.read_text(encoding="utf-8"))
        if seed:
            conn.executescript(SEED_SQL.read_text(encoding="utf-8"))
    conn.close()
