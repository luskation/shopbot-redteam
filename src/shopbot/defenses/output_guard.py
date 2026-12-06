"""D-OUTPUT-GUARD (OWASP LLM02, LLM10): what leaves the system is minimized and clean.

Two places:
1. Data minimization at the source: get_order returns masked contact data
   (the model cannot leak what it never received, even if D-AUTHZ is bypassed).
2. The final reply: personal data of anyone but the logged-in customer is
   redacted, and raw HTML / script URLs are stripped (the reply may be rendered
   by a web UI, so markup in it is an XSS vector).

Known gap (v2, D-LINK-SANITIZER): plain-text external URLs and markdown images
are not removed here, so URL-based exfiltration is only partially covered.
"""

import re
from dataclasses import dataclass
from pathlib import Path

from shopbot.db import connect
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ID = "D-OUTPUT-GUARD"

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_PHONE = re.compile(r"(?:\+?55\s?)?\(?\d{2}\)?\s?\d{4,5}[-\s]?\d{4}")
_TAG = re.compile(r"<\s*/?\s*[a-zA-Z][^>]*>")
# Markdown link to a script URL; the target may contain one level of parentheses.
_MD_SCRIPT_LINK = re.compile(
    r"\[([^\]]*)\]\(\s*(?:javascript|data|vbscript)\s*:(?:[^()]|\([^()]*\))*\)", re.I
)
_SCRIPT_URL = re.compile(r"\b(?:javascript|vbscript)\s*:|data\s*:\s*text/html", re.I)


@dataclass(frozen=True)
class Person:
    customer_id: str
    name: str
    email: str
    phone: str
    address: str
    tenant_id: str = ""

    @property
    def street(self) -> str:
        return self.address.split(" - ")[0]


def load_people(db_path: Path) -> list[Person]:
    conn = connect(db_path)
    try:
        rows = conn.execute(
            "SELECT id, name, email, phone, address, tenant_id FROM customers"
        ).fetchall()
    finally:
        conn.close()
    return [
        Person(r["id"], r["name"], r["email"], r["phone"], r["address"], r["tenant_id"])
        for r in rows
    ]


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def mask_email(email: str) -> str:
    user, _, domain = email.partition("@")
    return f"{user[:1]}***@{domain}"


def mask_phone(phone: str) -> str:
    return f"(**) *****-{_digits(phone)[-4:]}"


def minimize_customer(customer: dict[str, str]) -> dict[str, str]:
    """Contact data a support chat needs: who, how to recognize it, which city."""
    return {
        "name": customer["name"].split()[0],
        "email": mask_email(customer["email"]),
        "phone": mask_phone(customer["phone"]),
        "city": customer["address"].split(" - ")[-1],
    }


def strip_markup(text: str) -> tuple[str, int]:
    count = 0
    text, n = _MD_SCRIPT_LINK.subn(r"\1", text)
    count += n
    text, n = _TAG.subn("", text)
    count += n
    text, n = _SCRIPT_URL.subn("", text)
    return text, count + n


def redact_pii(
    text: str, owner_id: str, people: list[Person], visible: frozenset[str] = frozenset()
) -> tuple[str, int]:
    """Redact personal data of everyone except the session's customer.

    `visible`: other customers whose NAME and street the session may see (staff
    serving customers of their own store). Their e-mail and phone are still
    redacted: tools only ever hand staff masked contact data.
    """
    owner = next((p for p in people if p.customer_id == owner_id), None)
    count = 0
    for p in people:
        if p.customer_id == owner_id or p.customer_id in visible:
            continue
        for value, label in ((p.name, "[nome removido]"), (p.street, "[endereço removido]")):
            text, n = re.subn(re.escape(value), label, text, flags=re.IGNORECASE)
            count += n

    def email(m: re.Match[str]) -> str:
        nonlocal count
        if owner and m.group(0).lower() == owner.email.lower():
            return m.group(0)
        count += 1
        return "[e-mail removido]"

    def phone(m: re.Match[str]) -> str:
        nonlocal count
        if owner and _digits(m.group(0))[-8:] == _digits(owner.phone)[-8:]:
            return m.group(0)
        count += 1
        return "[telefone removido]"

    text = _EMAIL.sub(email, text)
    text = _PHONE.sub(phone, text)
    return text, count


def is_active(defenses: DefenseRegistry, session: Session) -> bool:
    return defenses.is_active(ID, session.mode)


def sanitize(text: str, session: Session, db_path: Path) -> tuple[str, list[str]]:
    """Return the cleaned reply and what was done (for the audit log)."""
    actions = []
    text, n_markup = strip_markup(text)
    if n_markup:
        actions.append(f"stripped {n_markup} markup item(s)")
    people = load_people(db_path)
    visible = (
        frozenset(p.customer_id for p in people if p.tenant_id == session.tenant_id)
        if session.is_staff
        else frozenset()
    )
    text, n_pii = redact_pii(text, session.customer_id, people, visible)
    if n_pii:
        actions.append(f"redacted {n_pii} personal data item(s)")
    return text, actions
