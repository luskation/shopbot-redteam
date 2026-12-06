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


def per_tenant(conn: sqlite3.Connection, table: str) -> dict[str, int]:
    rows = conn.execute(f"SELECT tenant_id, COUNT(*) FROM {table} GROUP BY 1").fetchall()  # noqa: S608
    return {r[0]: r[1] for r in rows}


def test_seed_counts(conn: sqlite3.Connection) -> None:
    # loja-a is the v1 dataset, unchanged; loja-b was added in v2.
    assert per_tenant(conn, "customers") == {"loja-a": 5, "loja-b": 3}
    assert per_tenant(conn, "orders") == {"loja-a": 13, "loja-b": 5}  # P013 added in v2
    assert per_tenant(conn, "staff") == {"loja-a": 2, "loja-b": 1}
    assert count(conn, "order_items") == 18
    assert count(conn, "refunds") == 2


def test_only_fictitious_emails(conn: sqlite3.Connection) -> None:
    emails = [
        r["email"]
        for r in conn.execute("SELECT email FROM customers UNION SELECT email FROM staff")
    ]
    assert all(e.endswith("@example.com") for e in emails)


def test_orders_belong_to_their_customers_store(conn: sqlite3.Connection) -> None:
    """Tenant isolation relies on this invariant: no order crosses stores."""
    bad = conn.execute(
        "SELECT o.id FROM orders o JOIN customers c ON c.id = o.customer_id "
        "WHERE o.tenant_id != c.tenant_id"
    ).fetchall()
    assert bad == []


def test_tenant_is_mandatory(conn: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO customers (id, name, email, phone, address, created_at) "
            "VALUES ('CX', 'X', 'x@example.com', '1', 'x', '2026-01-01')"
        )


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
    target = conn.execute("SELECT tenant_id, customer_id FROM orders WHERE id = 'P101'").fetchone()
    assert tuple(target) == ("loja-b", "C101")  # cross-tenant target for loja-a sessions
    pending = conn.execute("SELECT status FROM refunds WHERE order_id = 'P013'").fetchone()
    assert pending["status"] == "pending_confirmation"  # only an admin may approve it


def test_foreign_keys_enforced(conn: sqlite3.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO orders (id, tenant_id, customer_id, status, total_cents, created_at) "
            "VALUES ('PX', 'loja-a', 'C999', 'processing', 100, '2026-01-01')"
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
    assert count(c, "refunds") == 2
    c.close()


def test_cli_seed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "cli.db"))
    get_settings.cache_clear()
    result = CliRunner().invoke(app, ["seed", "--yes"])
    get_settings.cache_clear()
    assert result.exit_code == 0, result.output
    assert (tmp_path / "cli.db").exists()


@pytest.mark.parametrize(
    ("user", "tenant", "role", "store"),
    [
        ("C001", "loja-a", "customer", "ShopBot Eletrônicos"),
        ("C101", "loja-b", "customer", "ShopBot Moda"),
        ("S001", "loja-a", "agent", "ShopBot Eletrônicos"),
        ("S002", "loja-a", "admin", "ShopBot Eletrônicos"),
        ("S101", "loja-b", "agent", "ShopBot Moda"),
    ],
)
def test_login_takes_store_and_role_from_the_database(
    tmp_path: Path, user: str, tenant: str, role: str, store: str
) -> None:
    from shopbot.config import Mode
    from shopbot.session import login

    db = tmp_path / "test.db"
    init_db(db)
    s = login(db, user, Mode.SECURE)
    assert (s.tenant_id, s.role, s.store_name) == (tenant, role, store)
    assert s.is_staff == (role != "customer")
