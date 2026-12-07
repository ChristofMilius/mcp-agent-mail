"""
calendar_tools — local .ics events
==================================
One tool over calendar_ics: build a single-event `.ics` file on disk and
return its path. The user opens the file to import the event into whatever
calendar client they use. Nothing is mailed and nothing is synced.

Path note: the tool surface invariant is "no key material, no secrets, no
paths". This tool returns a path deliberately — the path *is* the product.
The file holds only what the caller passed in.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from mcp_agent_mail.calendar_ics import build_event, write_event
from mcp_agent_mail.errors import tool_error


def _parse_when(value: str, field: str) -> datetime:
    """Parse an ISO 8601 date-time. Naive values mean local time."""
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError as e:
        raise ValueError(
            f"{field} must be an ISO 8601 date-time such as "
            f"'2026-12-11T09:00' or '2026-12-11T09:00:00+01:00'."
        ) from e
    return parsed


def register(server, ctx) -> None:
    @server.tool()
    def calendar_event_create(
        summary: str,
        start: str,
        duration_minutes: int = 30,
        end: str = "",
        description: str = "",
        location: str = "",
        alarm_minutes: int = 15,
    ) -> str:
        """Write a single-event .ics file and return its path.

        Use this when a date/time must survive outside the conversation: open
        the returned file in a calendar client (Thunderbird/Lightning, or
        "Add to calendar" in a web client). No email is sent and no calendar
        is synced.

        Returns: {status: "created", path, uid, summary, start, end,
        alarm_minutes}. start/end are UTC ISO 8601. The path is a local file
        the user must open.

        Args:
            summary: Event title.
            start: ISO 8601 date-time. Naive values are local time.
            duration_minutes: Length when `end` is not given. Default 30.
            end: Optional ISO 8601 end. Overrides duration_minutes.
            description: Optional body text.
            location: Optional location.
            alarm_minutes: Reminder offset before start. 0 disables it.
        """
        try:
            start_dt = _parse_when(start, "start")
            end_dt = _parse_when(end, "end") if end.strip() else None
            if end_dt is None:
                if int(duration_minutes) <= 0:
                    raise ValueError("duration_minutes must be positive.")
                end_dt = start_dt + timedelta(minutes=int(duration_minutes))
            ics_text, uid = build_event(
                summary,
                start_dt,
                end=end_dt,
                description=description,
                location=location,
                alarm_minutes=int(alarm_minutes),
            )
            path = write_event(ctx.cfg.calendar_dir, summary, ics_text, uid)
            return json.dumps(
                {
                    "status": "created",
                    "path": str(path),
                    "uid": uid,
                    "summary": summary,
                    "start": start_dt.astimezone(UTC).isoformat(),
                    "end": end_dt.astimezone(UTC).isoformat(),
                    "alarm_minutes": int(alarm_minutes),
                },
                indent=2,
                ensure_ascii=False,
            )
        except Exception as e:
            return tool_error("calendar_event_create", e)


__all__ = ["register"]
