"""
calendar_ics.py — minimal RFC 5545 VEVENT writer
================================================
Builds a single-event `.ics` file the user opens by hand (double-click into
Thunderbird/Lightning, or "Add to calendar" in a web client). There is no
CalDAV here: no sync, no scheduling, no attendees. One event, one file.

Deliberate format choices, each of which fails *silently* when wrong:

  - METHOD:PUBLISH and no ATTENDEE — the user is scheduling themselves.
    REQUEST + an attendee would raise Accept/Decline prompts on their own
    reminder, which is noise, not a feature.
  - Times are written in UTC (`...Z`). Every client converts to local
    display, and it removes the VTIMEZONE block — the most error-prone part
    of RFC 5545 — from the file entirely.
  - CRLF line endings and 75-octet folding are both mandatory. A client that
    rejects them usually just shows nothing, with no error.
  - TEXT values escape backslash first, then `;`, `,`, and newlines. Reverse
    the order and the backslashes you introduced get escaped again.

The file is a convenience artifact, not a record: regenerating it is always
possible from the tool arguments.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

# RFC 5545 caps a physical line at 75 octets, excluding the line break.
_MAX_LINE_OCTETS = 75

_SLUG_RE = re.compile(r"[^a-z0-9]+")

_ICS_ESCAPES = (("\\", "\\\\"), (";", "\\;"), (",", "\\,"))


def escape_text(value: str) -> str:
    """Escape a TEXT property value per RFC 5545 §3.3.11."""
    out = value
    for raw, escaped in _ICS_ESCAPES:
        out = out.replace(raw, escaped)
    return out.replace("\r\n", "\\n").replace("\r", "\\n").replace("\n", "\\n")


def fold_line(line: str) -> list[str]:
    """
    Split one logical content line into physical lines of at most 75 octets.

    Character-by-character so a multi-byte UTF-8 sequence is never cut in
    half (which produces mojibake no client will flag). Continuation lines
    start with one space, and that space counts toward the 75.
    """
    physical: list[str] = []
    current = ""
    for ch in line:
        if len((current + ch).encode("utf-8")) > _MAX_LINE_OCTETS:
            physical.append(current)
            current = " " + ch
        else:
            current += ch
    physical.append(current)
    return physical


def _utc_stamp(value: datetime) -> str:
    """Format a datetime as an RFC 5545 UTC date-time (`YYYYMMDDTHHMMSSZ`)."""
    return value.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def slugify(summary: str, fallback: str = "event") -> str:
    """Filename-safe, lowercase, ASCII-only slug of an event summary."""
    slug = _SLUG_RE.sub("-", summary.lower()).strip("-")
    return slug[:40] or fallback


def build_event(
    summary: str,
    start: datetime,
    *,
    end: datetime | None = None,
    duration_minutes: int = 30,
    description: str = "",
    location: str = "",
    alarm_minutes: int = 15,
    uid: str | None = None,
    created: datetime | None = None,
) -> tuple[str, str]:
    """
    Build one VEVENT inside a VCALENDAR.

    Returns (ics_text, uid). `start`/`end` may be timezone-aware or naive;
    naive values are interpreted as the machine's local time. `end` wins
    over `duration_minutes` when both are given. `alarm_minutes=0` omits the
    VALARM — an event with no reminder is a valid request, not an error.
    """
    if not summary.strip():
        raise ValueError("Event summary must not be empty.")
    if end is None:
        if duration_minutes <= 0:
            raise ValueError("duration_minutes must be positive.")
        end = start + timedelta(minutes=duration_minutes)
    if end <= start:
        raise ValueError("Event end must be after its start.")
    if alarm_minutes < 0:
        raise ValueError("alarm_minutes must be zero or positive.")

    uid = uid or f"{uuid4()}@mcp-agent-mail"
    created = created or datetime.now(UTC)

    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//mcp-agent-mail//calendar//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        "BEGIN:VEVENT",
        f"UID:{uid}",
        f"DTSTAMP:{_utc_stamp(created)}",
        f"DTSTART:{_utc_stamp(start)}",
        f"DTEND:{_utc_stamp(end)}",
        f"SUMMARY:{escape_text(summary)}",
    ]
    if description:
        lines.append(f"DESCRIPTION:{escape_text(description)}")
    if location:
        lines.append(f"LOCATION:{escape_text(location)}")
    if alarm_minutes:
        lines.extend([
            "BEGIN:VALARM",
            "ACTION:DISPLAY",
            f"DESCRIPTION:{escape_text(summary)}",
            f"TRIGGER:-PT{alarm_minutes}M",
            "END:VALARM",
        ])
    lines.extend(["END:VEVENT", "END:VCALENDAR"])

    text = "".join(part + "\r\n" for line in lines for part in fold_line(line))
    return text, uid


def write_event(directory: str | Path, summary: str, ics_text: str, uid: str) -> Path:
    """Write `ics_text` to `<directory>/<slug>-<uid8>.ics` and return the path."""
    out_dir = Path(directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{slugify(summary)}-{uid.split('@')[0][:8]}.ics"
    path.write_text(ics_text, encoding="utf-8", newline="")
    return path


__all__ = ["build_event", "escape_text", "fold_line", "slugify", "write_event"]
