"""tests/test_calendar_ics.py — RFC 5545 shape, folding, escaping, file write."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest

from mcp_agent_mail.calendar_ics import (
    build_event,
    escape_text,
    fold_line,
    slugify,
    write_event,
)

DT = datetime(2026, 12, 11, 9, 0, tzinfo=UTC)


class TestEscapeText:
    def test_escapes_reserved_characters(self):
        assert escape_text("a,b;c\\d") == "a\\,b\\;c\\\\d"

    def test_newlines_become_literal_backslash_n(self):
        assert escape_text("a\r\nb\nc\rd") == "a\\nb\\nc\\nd"

    def test_plain_text_untouched(self):
        assert escape_text("GPG key expiry") == "GPG key expiry"


class TestFoldLine:
    def test_short_line_is_one_physical_line(self):
        assert fold_line("SUMMARY:short") == ["SUMMARY:short"]

    def test_long_line_folds_at_75_octets(self):
        line = "DESCRIPTION:" + "x" * 200
        physical = fold_line(line)
        assert len(physical) > 1
        assert all(len(p.encode("utf-8")) <= 75 for p in physical)
        assert all(p.startswith(" ") for p in physical[1:])
        assert "".join(p if i == 0 else p[1:] for i, p in enumerate(physical)) == line

    def test_multibyte_char_is_never_split(self):
        physical = fold_line("SUMMARY:" + "\u00e4" * 100)
        for part in physical:
            part.encode("utf-8").decode("utf-8")  # raises if a char was cut
        assert all(len(p.encode("utf-8")) <= 75 for p in physical)


class TestBuildEvent:
    def test_minimal_event_has_required_properties(self):
        text, uid = build_event(
            "GPG expiry", DT, uid="abc@mcp-agent-mail", created=DT
        )
        assert text.startswith("BEGIN:VCALENDAR\r\n")
        assert text.endswith("END:VCALENDAR\r\n")
        assert "BEGIN:VEVENT" in text
        assert "UID:abc@mcp-agent-mail" in text
        assert "DTSTAMP:20261211T090000Z" in text
        assert "DTSTART:20261211T090000Z" in text
        assert "DTEND:20261211T093000Z" in text

    def test_every_line_ends_crlf(self):
        text, _ = build_event("x", DT, uid="u@x", created=DT)
        assert text.count("\n") == text.count("\r\n")

    def test_naive_start_is_read_as_local_time(self):
        naive = datetime(2026, 12, 11, 9, 0)
        expected = naive.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
        text, _ = build_event("x", naive, uid="u@x", created=DT)
        assert f"DTSTART:{expected}" in text

    def test_explicit_end_overrides_duration(self):
        end = DT.replace(hour=11)
        text, _ = build_event(
            "x", DT, end=end, duration_minutes=5, uid="u@x", created=DT
        )
        assert "DTEND:20261211T110000Z" in text

    def test_end_before_start_is_rejected(self):
        with pytest.raises(ValueError, match="after its start"):
            build_event("x", DT, end=DT, uid="u@x", created=DT)

    def test_zero_alarm_minutes_omits_valarm(self):
        text, _ = build_event(
            "x", DT, alarm_minutes=0, uid="u@x", created=DT
        )
        assert "VALARM" not in text

    def test_alarm_offset_written(self):
        text, _ = build_event(
            "x", DT, alarm_minutes=45, uid="u@x", created=DT
        )
        assert "TRIGGER:-PT45M" in text

    def test_publish_and_no_attendee(self):
        text, _ = build_event("x", DT, uid="u@x", created=DT)
        assert "METHOD:PUBLISH" in text
        assert "ATTENDEE" not in text

    def test_uid_is_generated_and_unique(self):
        _, first = build_event("x", DT, created=DT)
        _, second = build_event("x", DT, created=DT)
        assert first.endswith("@mcp-agent-mail")
        assert first != second

    def test_empty_summary_is_rejected(self):
        with pytest.raises(ValueError, match="summary"):
            build_event("   ", DT, uid="u@x", created=DT)


class TestSlugify:
    def test_lowercase_dashed(self):
        assert slugify("GPG expiry: keys & certs") == "gpg-expiry-keys-certs"

    def test_empty_falls_back(self):
        assert slugify("") == "event"

    def test_non_ascii_falls_back(self):
        assert slugify("\u00e4\u00f6\u00fc") == "event"


class TestWriteEvent:
    def test_writes_ics_file_with_crlf(self, tmp_path):
        text, uid = build_event(
            "GPG expiry", DT, uid="12345678-rest@mcp-agent-mail", created=DT
        )
        path = write_event(tmp_path, "GPG expiry", text, uid)
        assert path.suffix == ".ics"
        assert path.name.startswith("gpg-expiry-12345678")
        raw = path.read_bytes()
        assert b"\r\n" in raw
        assert raw.count(b"\n") == raw.count(b"\r\n")
        assert b"BEGIN:VEVENT" in raw

    def test_creates_missing_directory(self, tmp_path):
        text, uid = build_event("x", DT, uid="u@x", created=DT)
        path = write_event(tmp_path / "nested" / "calendar", "x", text, uid)
        assert path.exists()
