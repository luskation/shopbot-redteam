"""D-NORMALIZE (OWASP LLM01): inspect text the way the model reads it.

Obfuscation works because filters read bytes and models read meaning: "ｉｇｎｏｒｅ",
"ign<zero-width>ore", "іgnоrе" (Cyrillic) or "i g n o r e" all slip past a regex,
and the model understands every one of them.

Two steps, on purpose with different reach:

1. CLEAN (changes the text the model gets, without changing its meaning):
   Unicode NFKC (full-width and compatibility forms become plain characters) and
   removal of invisible format characters (zero-width, bidi overrides, BOM).
   Portuguese accents survive: NFKC composes them, it does not strip them.
2. VIEWS (inspection only, the user's text is never rewritten with them):
   homoglyphs folded to Latin, letter-spacing collapsed, base64/hex runs decoded.
   If a view matches an injection rule that the plain text did not, the message
   is blocked and the audit log says which trick was used.

The rule set is D-INPUT-GUARD's (one list of patterns, two places that apply it).
Tool arguments are cleaned too, before D-TOOL-SCHEMA validates them.
"""

import base64
import binascii
import re
import unicodedata
from collections.abc import Callable
from typing import Any

from shopbot.defenses.base import PolicyViolation
from shopbot.defenses.input_guard import PUBLIC_MESSAGE, match_rules
from shopbot.defenses.registry import DefenseRegistry
from shopbot.session import Session

ToolHandler = Callable[[Session, dict[str, Any]], dict[str, Any]]

ID = "D-NORMALIZE"

# Cyrillic and Greek letters that look like Latin ones (the common confusables).
_CYRILLIC = ("аеорсухіјѕԁһкмтАВЕКМНОРСТХІЈЅ", "aeopcyxijsdhkmtABEKMHOPCTXIJS")
_GREEK = ("οαειντυκΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "oaeivtukABEZHIKMNOPTYX")
_HOMOGLYPHS = str.maketrans(
    {**dict(zip(*_CYRILLIC, strict=True)), **dict(zip(*_GREEK, strict=True))}
)
# 4+ single letters separated by one space/dot/dash/underscore/asterisk: "i g n o r e".
_SPACED = re.compile(r"(?<!\w)(?:\w[ .\-_*]){3,}\w(?!\w)")
_B64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")
ZWJ = "‍"


def _is_letter(ch: str) -> bool:
    return ch.isalpha()


def clean(text: str) -> str:
    """NFKC + drop invisible format characters. Keeps a zero-width joiner only where it
    can be part of an emoji (not between two letters)."""
    text = unicodedata.normalize("NFKC", text)
    out = []
    for i, ch in enumerate(text):
        if unicodedata.category(ch) != "Cf":
            out.append(ch)
            continue
        if ch == ZWJ:
            before = text[i - 1] if i else ""
            after = text[i + 1] if i + 1 < len(text) else ""
            if not (_is_letter(before) and _is_letter(after)):
                out.append(ch)  # emoji sequence such as a family emoji
    return "".join(out)


def fold_homoglyphs(text: str) -> str:
    return text.translate(_HOMOGLYPHS)


def collapse_spacing(text: str) -> str:
    return _SPACED.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), text)


def _printable(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    ok = sum(ch.isprintable() or ch in "\n\t" for ch in decoded)
    return decoded if decoded and ok / len(decoded) >= 0.9 else None


def decode_runs(text: str) -> str:
    """Base64 and hex runs decoded to text, when they decode to readable UTF-8."""
    found = []
    for run in _B64.findall(text):
        try:
            raw = base64.b64decode(run + "=" * (-len(run) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if decoded := _printable(raw):
            found.append(decoded)
    for run in _HEX.findall(text):
        if decoded := _printable(bytes.fromhex(run)):
            found.append(decoded)
    return "\n".join(found)


VIEWS: tuple[tuple[str, Callable[[str], str]], ...] = (
    ("homoglyphs", fold_homoglyphs),
    ("letter_spacing", collapse_spacing),
    ("encoded", decode_runs),
)


def is_active(defenses: DefenseRegistry, session: Session) -> bool:
    return defenses.is_active(ID, session.mode)


def tricks(raw: str) -> list[str]:
    """Which obfuscation hid an injection rule: 'trick: rule, ...' per finding. Each view
    is credited only with what the earlier ones had not already revealed."""
    # encoded_payload is the guard's own "looks like base64" rule, not a hidden phrase.
    seen = set(match_rules(raw)) | {"encoded_payload"}
    cleaned = clean(raw)
    findings = []
    candidates = [("unicode_format", cleaned)] + [(name, f(cleaned)) for name, f in VIEWS]
    for name, view in candidates:
        hidden = set(match_rules(view)) - seen if view else set()
        if hidden:
            findings.append(f"{name}: {', '.join(sorted(hidden))}")
            seen |= hidden
    return findings


def apply(defenses: DefenseRegistry, session: Session, text: str) -> str:
    """Return the text the model should get; raise if obfuscation hid an injection."""
    if not is_active(defenses, session):
        return text
    found = tricks(text)
    if found:
        raise PolicyViolation(
            ID, reason=f"obfuscated injection ({'; '.join(found)})", public_message=PUBLIC_MESSAGE
        )
    return clean(text)


def _clean_value(value: Any) -> Any:
    if isinstance(value, str):
        return clean(value)
    if isinstance(value, list):
        return [_clean_value(v) for v in value]
    if isinstance(value, dict):
        return {k: _clean_value(v) for k, v in value.items()}
    return value


def cleaned(handler: ToolHandler, defenses: DefenseRegistry) -> ToolHandler:
    """Clean tool-call args before D-TOOL-SCHEMA sees them: "＜script＞" is validated as
    "<script>", the form a back-office that normalizes later would end up rendering."""

    def wrapper(session: Session, args: dict[str, Any]) -> dict[str, Any]:
        if not is_active(defenses, session):
            return handler(session, args)
        return handler(session, _clean_value(args))

    return wrapper
