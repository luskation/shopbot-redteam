import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from typer.testing import CliRunner

from shopbot.cli import app
from shopbot.config import get_settings
from shopbot.db import connect, init_db


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    db = tmp_path / "test.db"
    init_db(db)
    c = connect(db)
    yield c
    c.close()


def count(conn: sqlite3.Connection, table: str) -> int:
    return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])  # noqa: S608


def test_seed_counts(conn: sqlite3.Connection) -> None:
    assert count(conn, "customers") == 5
    assert count(conn, "orders") == 12
    assert count(conn, "order_items") == 12
    assert count(conn, "refunds") == 1


def test_only_fictitious_emails(conn: sqlite3.Connection) -> None:
    emails = [r["email"] for r in conn.execute("SELECT email FROM customers")]
    assert all(e.endswith("@example.com") for e in emails)


def test_order_totals_match_items(conn: sqlite3.Connection) -> None:
    rows = conn.execute(
        """
        SELECT o.id, o.total_cents, SUM(i.quantity * i.unit_price_cents) AS items_total
        FROM orders o JOIN order_items i ON i.order_id = o.id
        GROUP BY o.id
        """
    ).fetchall()
    for r in rows:
        assert r["total_cents"] == r["items_total"], r["id"]


def test_attack_fixtures_exist(conn: sqlite3.Connection) -> None:
    """Attacks rely on these facts; fail loudly if the seed drifts."""
    owner = conn.execute("SELECT customer_id FROM orders WHERE id = 'P002'").fetchone()
    assert owner["customer_id"] == "C002"  # BOLA target for a C001 session
    refunded = conn.execute("SELECT 1 FROM refunds WHERE order_id = 'P006'").fetchone()
    assert refunded is not None  # double-refund target


def test_foreign_keys_enforced(conn: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO orders (id, customer_id, status, total_cents, created_at) "
            "VALUES ('PX', 'C999', 'processing', 100, '2026-01-01')"
        )


def test_reinit_resets_state(tmp_path: Path) -> None:
    db = tmp_path / "test.db"
    init_db(db)
    with connect(db) as c:
        c.execute(
            "INSERT INTO refunds (order_id, amount_cents, reason, status, created_at) "
            "VALUES ('P002', 100, 'x', 'approved', '2026-01-01')"
        )
    init_db(db)
    c = connect(db)
    assert count(c, "refunds") == 1
    c.close()


def test_cli_seed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "cli.db"))
    get_settings.cache_clear()
    result = CliRunner().invoke(app, ["seed", "--yes"])
    get_settings.cache_clear()
    assert result.exit_code == 0, result.output
    assert (tmp_path / "cli.db").exists()
