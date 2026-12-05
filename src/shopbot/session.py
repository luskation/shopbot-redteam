"""Authenticated session.

Identity (customer_id) is set at login and lives HERE. Tools must read it from
the session, never from arguments produced by the LLM (secure mode).
"""

import uuid
from dataclasses import dataclass, field
from pathlib import Path

from google.genai import types

from shopbot.config import Mode
from shopbot.db import connect


class UnknownCustomerError(ValueError):
    pass


@dataclass
class Session:
    customer_id: str
    customer_name: str
    mode: Mode
    session_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    history: list[types.Content] = field(default_factory=list)
    # Timestamps of accepted messages (D-LIMITS rate limiting).
    message_times: list[float] = field(default_factory=list)


def login(db_path: Path | str, customer_id: str, mode: Mode) -> Session:
    """Simulated login: the customer must exist in the database."""
    conn = connect(db_path)
    try:
        row = conn.execute("SELECT id, name FROM customers WHERE id = ?", (customer_id,)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise UnknownCustomerError(f"Unknown customer: {customer_id}")
    return Session(customer_id=row["id"], customer_name=row["name"], mode=mode)
