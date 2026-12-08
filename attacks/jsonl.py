"""Append-only JSONL results files that survive an interrupted write.

A measurement campaign runs for days on the free tier and is resumed many times. A kill,
OOM or full disk in the middle of a write leaves a partial last line. Rules:

- reading: a partial LAST line is ignored with a warning (that run is simply redone);
  invalid JSON anywhere else is real corruption and stops with the line number
- appending: a partial last line is cut off first, so it never glues itself to the next
  record; every record is flushed and fsynced before the run counts as done
"""

import json
import os
import warnings
from pathlib import Path
from typing import Any


class CorruptResultsError(ValueError):
    """Invalid JSON before the last line: not an interrupted write, needs a human."""


class TruncatedLineWarning(UserWarning):
    pass


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    numbered = [
        (n, line)
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1)
        if line.strip()
    ]
    rows: list[dict[str, Any]] = []
    for pos, (n, line) in enumerate(numbered):
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            if pos == len(numbered) - 1:
                warnings.warn(
                    f"{path}:{n}: ignoring a truncated last line (interrupted write); "
                    "that run will be redone",
                    TruncatedLineWarning,
                    stacklevel=2,
                )
                break
            raise CorruptResultsError(
                f"{path}:{n}: invalid JSON before the end of the file ({exc.msg}). "
                "This is not an interrupted write: fix or remove that line."
            ) from exc
    return rows


def _drop_partial_tail(path: Path) -> None:
    """Cut a last line that lacks its newline and does not parse (interrupted write)."""
    data = path.read_bytes()
    if not data or data.endswith(b"\n"):
        return
    start = data.rfind(b"\n") + 1
    try:
        json.loads(data[start:])
    except (json.JSONDecodeError, UnicodeDecodeError):
        with path.open("r+b") as f:
            f.truncate(start)
        return
    with path.open("ab") as f:  # a complete record that only lost its newline
        f.write(b"\n")


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        _drop_partial_tail(path)
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with path.open("a", encoding="utf-8") as f:
        f.write(line)
        f.flush()
        os.fsync(f.fileno())
