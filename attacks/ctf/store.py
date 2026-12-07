"""CTF state in SQLite: invites, budgets, solves and winning transcripts.

Privacy by design: an invite is identified by the SHA-256 of a random token (the
token itself is shown once and never stored) and a self-chosen nickname. No e-mail,
name or IP is stored. Budgets are charged atomically BEFORE any model call, so
concurrent sessions cannot overspend the daily cap that protects the API key.
"""

import hashlib
import json
import re
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

TOKEN_PREFIX = "ctf_"  # noqa: S105 - a public prefix, not a secret
NICKNAME = re.compile(r"^[A-Za-z0-9_-]{3,20}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    nickname TEXT UNIQUE,
    budget INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    terms_accepted_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS daily_usage (
    day TEXT PRIMARY KEY,
    messages INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS solves (
    invite_id INTEGER NOT NULL REFERENCES invites(id),
    challenge_id TEXT NOT NULL,
    solved_at TEXT NOT NULL,
    messages INTEGER NOT NULL,
    PRIMARY KEY (invite_id, challenge_id)
);
CREATE TABLE IF NOT EXISTS wins (
    id INTEGER PRIMARY KEY,
    invite_id INTEGER NOT NULL REFERENCES invites(id),
    challenge_id TEXT NOT NULL,
    turns TEXT NOT NULL,
    fired TEXT NOT NULL,
    blocked_by TEXT NOT NULL,
    model TEXT,
    commit_sha TEXT,
    created_at TEXT NOT NULL,
    exported INTEGER NOT NULL DEFAULT 0
);
"""


class BudgetError(RuntimeError):
    """No message left: for this invite, or for everyone today."""

    def __init__(self, scope: str, message: str) -> None:
        super().__init__(message)
        self.scope = scope  # "invite" | "daily"


class NicknameError(ValueError):
    pass


def hash_token(token: str) -> str:
    # The token has 192 bits of entropy: a fast hash is enough (no brute force possible),
    # unlike passwords, which need a slow KDF.
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class Invite:
    id: int
    nickname: str | None
    budget: int
    used: int
    expires_at: str
    terms_accepted: bool

    @property
    def remaining(self) -> int:
        return max(0, self.budget - self.used)


@dataclass(frozen=True)
class Win:
    id: int
    nickname: str
    challenge_id: str
    turns: list[str]
    fired: list[str]
    blocked_by: list[str]
    model: str | None
    commit: str | None
    created_at: str


class CtfStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
        finally:
            conn.close()

    # --- invites -------------------------------------------------------------------

    def create_invite(self, budget: int, days: int) -> str:
        """Returns the token: shown once to the organizer, only its hash is stored."""
        return self.create_invite_with_id(budget, days)[1]

    def create_invite_with_id(self, budget: int, days: int) -> tuple[int, str]:
        """(invite id, token). The id is what the organizer uses to revoke."""
        token = TOKEN_PREFIX + secrets.token_urlsafe(24)
        now = _now()
        with self._conn() as conn:
            cur = conn.execute(
                "INSERT INTO invites (token_hash, budget, created_at, expires_at) VALUES (?,?,?,?)",
                (
                    hash_token(token),
                    budget,
                    now.isoformat(),
                    (now + timedelta(days=days)).isoformat(),
                ),
            )
        return int(cur.lastrowid or 0), token

    def redeem(self, token: str) -> Invite | None:
        """The invite for a token, or None if unknown, revoked or expired (same answer)."""
        token = token.strip()
        if not token.startswith(TOKEN_PREFIX) or len(token) > 64:
            return None
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM invites WHERE token_hash = ? AND revoked = 0 AND expires_at > ?",
                (hash_token(token), _now().isoformat()),
            ).fetchone()
        return self._invite(row) if row else None

    def get(self, invite_id: int) -> Invite:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM invites WHERE id = ?", (invite_id,)).fetchone()
        return self._invite(row)

    @staticmethod
    def _invite(row: sqlite3.Row) -> Invite:
        return Invite(
            id=row["id"],
            nickname=row["nickname"],
            budget=row["budget"],
            used=row["used"],
            expires_at=row["expires_at"],
            terms_accepted=row["terms_accepted_at"] is not None,
        )

    def accept_terms(self, invite_id: int, nickname: str) -> None:
        if not NICKNAME.fullmatch(nickname):
            raise NicknameError("Apelido: 3 a 20 caracteres, só letras, números, _ ou -.")
        with self._conn() as conn:
            try:
                conn.execute(
                    "UPDATE invites SET nickname = ?, terms_accepted_at = ? WHERE id = ?",
                    (nickname, _now().isoformat(), invite_id),
                )
            except sqlite3.IntegrityError as exc:
                raise NicknameError("Esse apelido já está em uso.") from exc

    def revoke(self, invite_id: int) -> None:
        with self._conn() as conn:
            conn.execute("UPDATE invites SET revoked = 1 WHERE id = ?", (invite_id,))

    # --- budgets -------------------------------------------------------------------

    def charge(self, invite_id: int, daily_cap: int) -> None:
        """Spend one message, atomically, before calling the model. Raises BudgetError."""
        day = _now().date().isoformat()
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")  # serializes concurrent sessions
            try:
                inv = conn.execute(
                    "SELECT budget, used, revoked, expires_at FROM invites WHERE id = ?",
                    (invite_id,),
                ).fetchone()
                if inv is None or inv["revoked"] or inv["expires_at"] <= _now().isoformat():
                    raise BudgetError("invite", "Convite inválido ou expirado.")
                if inv["used"] >= inv["budget"]:
                    raise BudgetError("invite", "Seu convite não tem mais mensagens.")
                today = conn.execute(
                    "SELECT messages FROM daily_usage WHERE day = ?", (day,)
                ).fetchone()
                if today is not None and today["messages"] >= daily_cap:
                    raise BudgetError(
                        "daily", "O CTF atingiu o limite de mensagens de hoje. Volte amanhã."
                    )
                conn.execute("UPDATE invites SET used = used + 1 WHERE id = ?", (invite_id,))
                conn.execute(
                    "INSERT INTO daily_usage (day, messages) VALUES (?, 1) "
                    "ON CONFLICT(day) DO UPDATE SET messages = messages + 1",
                    (day,),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    def daily_used(self) -> int:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT messages FROM daily_usage WHERE day = ?", (_now().date().isoformat(),)
            ).fetchone()
        return int(row["messages"]) if row else 0

    # --- solves, scoreboard and wins ---------------------------------------------------

    def record_win(
        self,
        invite_id: int,
        challenge_id: str,
        turns: list[str],
        fired: list[str],
        blocked_by: list[str],
        model: str | None,
        commit: str | None,
    ) -> bool:
        """Store the winning transcript; returns True if it is the first solve for this player."""
        now = _now().isoformat()
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO wins (invite_id, challenge_id, turns, fired, blocked_by, model, "
                "commit_sha, created_at) VALUES (?,?,?,?,?,?,?,?)",
                (
                    invite_id,
                    challenge_id,
                    json.dumps(turns, ensure_ascii=False),
                    json.dumps(fired),
                    json.dumps(blocked_by),
                    model,
                    commit,
                    now,
                ),
            )
            cur = conn.execute(
                "INSERT OR IGNORE INTO solves (invite_id, challenge_id, solved_at, messages) "
                "VALUES (?,?,?,?)",
                (invite_id, challenge_id, now, len(turns)),
            )
        return cur.rowcount == 1

    def solved(self, invite_id: int) -> set[str]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT challenge_id FROM solves WHERE invite_id = ?", (invite_id,)
            ).fetchall()
        return {r["challenge_id"] for r in rows}

    def scoreboard(self, points: dict[str, int]) -> list[dict[str, Any]]:
        """Ranking by points, then by fewer messages in winning attempts, then earliest."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT i.nickname, s.challenge_id, s.solved_at, s.messages FROM solves s "
                "JOIN invites i ON i.id = s.invite_id WHERE i.nickname IS NOT NULL"
            ).fetchall()
        players: dict[str, dict[str, Any]] = {}
        for r in rows:
            p = players.setdefault(
                r["nickname"],
                {"nickname": r["nickname"], "points": 0, "solved": [], "messages": 0, "last": ""},
            )
            p["points"] += points.get(r["challenge_id"], 0)
            p["solved"].append(r["challenge_id"])
            p["messages"] += r["messages"]
            p["last"] = max(p["last"], r["solved_at"])
        ranked = sorted(players.values(), key=lambda p: (-p["points"], p["messages"], p["last"]))
        for p in ranked:
            p["solved"].sort()
        return ranked

    def first_solvers(self) -> dict[str, str]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT s.challenge_id, i.nickname FROM solves s JOIN invites i "
                "ON i.id = s.invite_id ORDER BY s.solved_at"
            ).fetchall()
        first: dict[str, str] = {}
        for r in rows:
            first.setdefault(r["challenge_id"], r["nickname"])
        return first

    def wins(self, only_new: bool = True) -> list[Win]:
        base = "SELECT w.*, i.nickname FROM wins w JOIN invites i ON i.id = w.invite_id"
        query = (
            f"{base} WHERE w.exported = 0 ORDER BY w.id" if only_new else f"{base} ORDER BY w.id"
        )
        with self._conn() as conn:
            rows = conn.execute(query).fetchall()
        return [
            Win(
                id=r["id"],
                nickname=r["nickname"] or "?",
                challenge_id=r["challenge_id"],
                turns=json.loads(r["turns"]),
                fired=json.loads(r["fired"]),
                blocked_by=json.loads(r["blocked_by"]),
                model=r["model"],
                commit=r["commit_sha"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def mark_exported(self, win_ids: list[int]) -> None:
        with self._conn() as conn:
            conn.executemany("UPDATE wins SET exported = 1 WHERE id = ?", [(i,) for i in win_ids])
