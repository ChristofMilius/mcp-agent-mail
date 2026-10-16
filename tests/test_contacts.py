"""tests/test_contacts.py — contact book, key provenance, fingerprint rules."""
from __future__ import annotations

import json
import types

import pytest

from mcp_agent_mail.contacts import (
    SOURCE_CLEARED,
    SOURCE_KEYRING_MATCH,
    SOURCE_MANUAL,
    ContactBook,
    IdentityGuardError,
    _uid_email,
)

FPR40 = "AABBCCDDEEFF00112233445566778899AABBCCDD"


def make_book(tmp_project):
    root, env = tmp_project
    cfg = types.SimpleNamespace(contacts_path=env["CONTACTS_PATH"])
    return ContactBook(cfg)


def _seed_identity_book(path, *, agent_fp=FPR40, owner_fp="00" * 20):
    """Provision a well-formed book holding agent + owner identity entries."""
    from pathlib import Path

    Path(path).parent.mkdir(parents=True, exist_ok=True)
    base = "2026-09-13T00:00:00"
    owner_name = "John Smith"

    def rec(given, surname, email, fp, source):
        return {
            "added": base,
            "given_name": given,
            "surname": surname,
            "email": email,
            "gpg_key_fingerprint": fp,
            "key_source": source,
            "key_linked_at": base,
            "key_cleared_at": "",
            "notes": "",
            "updated": base,
        }

    data = {
        "Hermes the Agent": rec(
            "Hermes", f"agent of {owner_name}", "agent@example.com",
            agent_fp, SOURCE_KEYRING_MATCH,
        ),
        owner_name: rec(
            "John", "Smith", "owner@example.com", owner_fp, SOURCE_KEYRING_MATCH,
        ),
    }
    Path(path).write_text(json.dumps(data), encoding="utf-8")


def make_identity_book(tmp_project):
    """ContactBook whose cfg declares agent + owner identities (seeded)."""
    root, env = tmp_project
    _seed_identity_book(env["CONTACTS_PATH"])
    cfg = types.SimpleNamespace(
        contacts_path=env["CONTACTS_PATH"],
        email_address="agent@example.com",
        owner_email="owner@example.com",
    )
    return ContactBook(cfg)


def contact(book: ContactBook, key: str) -> dict:
    """Return a contact, asserting it exists.

    ContactBook.get() is Optional by design, so subscripting its result is a
    type error; every call site here expects the contact to be present. The
    tests that expect absence assert `is None` directly and do not come
    through here.
    """
    found = book.get(key)
    assert found is not None, f"contact not found: {key!r}"
    return found


class TestUidEmail:
    def test_extracts_email_from_named_uid(self):
        assert _uid_email("Alice Example <alice@corp.example>") == "alice@corp.example"

    def test_lowercases(self):
        assert _uid_email("Bob <Bob@Example.COM>") == "bob@example.com"

    def test_returns_full_uid_without_angle_brackets(self):
        assert _uid_email("justanaddress") == "justanaddress"


class TestContactBook:
    def test_add_and_get(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        c = contact(book, "Alice Example")
        assert c["name"] == "Alice Example"
        assert c["given_name"] == "Alice"
        assert c["surname"] == "Example"
        assert c["email"] == "alice@example.com"
        assert c["has_gpg_key"] is False

    def test_add_derives_record_key(self, tmp_project):
        book = make_book(tmp_project)
        r = book.add("Alice", "Example", "alice@example.com")
        assert r["name"] == "Alice Example"
        assert contact(book, "alice@example.com")["name"] == "Alice Example"

    def test_add_requires_both_names(self, tmp_project):
        book = make_book(tmp_project)
        with pytest.raises(ValueError, match="given_name and surname"):
            book.add("Alice", "", "alice@example.com")

    def test_add_includes_explicit_key_note(self, tmp_project):
        book = make_book(tmp_project)
        r = book.add("Alice", "Example", "alice@example.com")
        assert "contact_link_key()" in r["note"]
        assert r["has_gpg_key"] is False

    def test_get_by_prefix(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        assert contact(book, "Alice")["email"] == "alice@example.com"

    def test_get_by_surname(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        assert contact(book, "Example")["email"] == "alice@example.com"

    def test_get_ignores_surrounding_whitespace(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        assert contact(book, "  Alice Example  ")["name"] == "Alice Example"

    def test_get_collapses_internal_whitespace(self, tmp_project):
        book = make_book(tmp_project)
        book.add("John", "Smith", "john.smith@example.com")
        assert contact(book, "John  Smith")["name"] == "John Smith"

    def test_get_surname_survives_after_key_prefix_conflict(self, tmp_project):
        # Surname lookup must not be shadowed by an unrelated key that
        # merely starts with the same letters as the bare surname.
        book = make_book(tmp_project)
        book.add("Miller", "Grange", "miller@example.com")
        book.add("Alice", "Miller", "alice@example.com")
        assert contact(book, "Miller")["name"] == "Miller Grange"

    def test_get_by_email(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        assert contact(book, "alice@example.com")["name"] == "Alice Example"

    def test_email_change_clears_stale_fingerprint(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@old.example")
        book.set_fingerprint("Alice Example", FPR40)
        assert contact(book, "Alice Example")["has_gpg_key"] is True
        book.add("Alice", "Example", "alice@new.example")
        c = contact(book, "Alice Example")
        assert c["has_gpg_key"] is False
        assert c["key_source"] == SOURCE_CLEARED
        assert c["key_cleared_at"]

    def test_remove(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        book.remove("Alice Example")
        assert book.get("Alice Example") is None

    def test_remove_unknown_raises(self, tmp_project):
        book = make_book(tmp_project)
        with pytest.raises(ValueError, match="not found"):
            book.remove("Ghost Person")

    def test_persistence(self, tmp_project):
        root, env = tmp_project
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        book2 = ContactBook(type("Cfg", (), {"contacts_path": env["CONTACTS_PATH"]})())
        assert contact(book2, "Alice Example")["email"] == "alice@example.com"


class TestMigration:
    def _write_legacy(self, path, records):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(records), encoding="utf-8")

    def test_upgrades_legacy_record(self, tmp_path):
        contacts = tmp_path / "data" / "contacts.json"
        self._write_legacy(contacts, {
            "SelfMailbox": {
                "added": "2026-09-12T19:57:26",
                "email": "agent@example.com",
                "notes": "",
                "updated": "2026-09-12T19:57:26",
                "gpg_fingerprint": FPR40,
                "key_source": "keyring_uid_match",
                "key_linked_at": "2026-09-12T19:57:26",
            }
        })
        cfg = types.SimpleNamespace(contacts_path=str(contacts))
        book = ContactBook(cfg)
        c = contact(book, "SelfMailbox")
        assert c["given_name"] == "SelfMailbox"
        assert c["surname"] == ""
        assert c["gpg_key_fingerprint"] == FPR40
        assert c["key_cleared_at"] == ""
        raw = json.loads(contacts.read_text(encoding="utf-8"))
        assert "gpg_key_fingerprint" in raw["SelfMailbox"]
        assert "gpg_fingerprint" not in raw["SelfMailbox"]

    def test_upgrades_keyless_legacy_record(self, tmp_path):
        contacts = tmp_path / "data" / "contacts.json"
        self._write_legacy(contacts, {
            "Jane Miller": {
                "added": "2026-09-13T17:53:23",
                "email": "jane@example.de",
                "notes": "",
                "updated": "2026-09-13T17:53:23",
            }
        })
        cfg = types.SimpleNamespace(contacts_path=str(contacts))
        book = ContactBook(cfg)
        c = contact(book, "Jane Miller")
        assert c["given_name"] == "Jane Miller"
        assert c["surname"] == ""
        assert c["gpg_key_fingerprint"] == ""
        assert c["has_gpg_key"] is False

    def test_current_schema_untouched(self, tmp_project):
        root, env = tmp_project
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        before = (root / "data" / "contacts.json").read_bytes()
        ContactBook(type("Cfg", (), {"contacts_path": env["CONTACTS_PATH"]})())
        after = (root / "data" / "contacts.json").read_bytes()
        assert before == after


class TestSetFingerprint:
    def test_accepts_full_fingerprint(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        r = book.set_fingerprint("Alice Example", FPR40)
        assert r["fingerprint"] == FPR40
        assert r["key_source"] == SOURCE_MANUAL
        assert r["key_linked_at"]
        assert contact(book, "Alice Example")["gpg_key_fingerprint"] == FPR40

    def test_normalizes_spaces_and_case(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        spaced = "aa bb cc dd ee ff 00 11 22 33 44 55 66 77 88 99 aa bb cc dd".upper()
        r = book.set_fingerprint("Alice Example", spaced)
        assert r["fingerprint"] == FPR40

    def test_rejects_short_keyid(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        with pytest.raises(ValueError, match="40 hex"):
            book.set_fingerprint("Alice Example", FPR40[-16:])

    def test_rejects_garbage(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        with pytest.raises(ValueError, match="40 hex"):
            book.set_fingerprint("Alice Example", "A" * 5)

    def test_relink_resets_cleared_at(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        book.set_fingerprint("Alice Example", FPR40)
        book.clear_key("Alice Example", FPR40)
        assert contact(book, "Alice Example")["key_cleared_at"]
        book.set_fingerprint("Alice Example", FPR40)
        assert contact(book, "Alice Example")["key_cleared_at"] == ""


class _FakeCrypto:
    def __init__(self, keys):
        self._keys = keys

    def list_keys(self, secret=False):
        return self._keys


class TestFindAndLinkKey:
    def test_links_exact_uid_match(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        crypto = _FakeCrypto([
            {"fingerprint": FPR40, "uids": ["Alice Example <alice@example.com>"], "keyid": "AABBCCDD"},
        ])
        r = book.find_and_link_key("Alice Example", crypto)
        assert r["status"] == "linked"
        assert r["fingerprint"] == FPR40
        assert r["key_source"] == SOURCE_KEYRING_MATCH
        assert contact(book, "Alice Example")["has_gpg_key"] is True

    def test_no_match_raises(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        crypto = _FakeCrypto([])
        with pytest.raises(ValueError, match="No key in keyring"):
            book.find_and_link_key("Alice Example", crypto)

    def test_ambiguous_match_raises(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        crypto = _FakeCrypto(
            [
                {"fingerprint": "A" * 40, "uids": ["Alice <alice@example.com>"], "keyid": "AAA"},
                {"fingerprint": "B" * 40, "uids": ["Alice <alice@example.com>"], "keyid": "BBB"},
            ]
        )
        with pytest.raises(ValueError, match="[Aa]mbiguous"):
            book.find_and_link_key("Alice Example", crypto)


class TestClearKey:
    def test_clears_and_records_provenance(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        book.set_fingerprint("Alice Example", FPR40)
        linked_at = contact(book, "Alice Example")["key_linked_at"]
        r = book.clear_key("Alice Example", FPR40)
        assert r["status"] == "cleared"
        assert r["cleared_fingerprint"] == FPR40
        assert r["key_source"] == SOURCE_CLEARED
        assert r["key_cleared_at"]
        c = contact(book, "Alice Example")
        assert c["has_gpg_key"] is False
        assert c["key_source"] == SOURCE_CLEARED
        # key_linked_at is history and must survive the clear.
        assert c["key_linked_at"] == linked_at

    def test_normalizes_spaces_and_case(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        book.set_fingerprint("Alice Example", FPR40)
        spaced = "aa bb cc dd ee ff 00 11 22 33 44 55 66 77 88 99 aa bb cc dd".upper()
        r = book.clear_key("Alice Example", spaced)
        assert r["status"] == "cleared"
        assert r["cleared_fingerprint"] == FPR40

    def test_mismatch_is_no_match_no_state_change(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        book.set_fingerprint("Alice Example", FPR40)
        linked_at = contact(book, "Alice Example")["key_linked_at"]
        wrong = "00" * 20
        r = book.clear_key("Alice Example", wrong)
        assert r["status"] == "no_match"
        assert r["reason"] == f"could not find a matching pair, (Alice Example, {wrong})"
        assert contact(book, "Alice Example")["has_gpg_key"] is True
        assert contact(book, "Alice Example")["key_linked_at"] == linked_at

    def test_no_key_is_no_match_not_error(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        r = book.clear_key("Alice Example", FPR40)
        assert r["status"] == "no_match"
        assert r["reason"] == f"could not find a matching pair, (Alice Example, {FPR40})"

    def test_garbage_fingerprint_is_no_match_not_error(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        book.set_fingerprint("Alice Example", FPR40)
        r = book.clear_key("Alice Example", "AABB")
        assert r["status"] == "no_match"
        assert contact(book, "Alice Example")["has_gpg_key"] is True

    def test_unknown_contact_is_no_match_not_error(self, tmp_project):
        book = make_book(tmp_project)
        stale = "A" * 40
        r = book.clear_key("Ghost Person", stale)
        assert r["status"] == "no_match"
        assert r["reason"] == f"could not find a matching pair, (Ghost Person, {stale})"

    def test_right_fingerprint_under_wrong_name_is_no_match(self, tmp_project):
        book = make_book(tmp_project)
        book.add("Alice", "Example", "alice@example.com")
        book.set_fingerprint("Alice Example", FPR40)
        r = book.clear_key("Bob Nobody", FPR40)
        assert r["status"] == "no_match"
        assert contact(book, "Alice Example")["has_gpg_key"] is True


class TestIdentity:
    def test_clear_key_protects_agent(self, tmp_project):
        book = make_identity_book(tmp_project)
        r = book.clear_key("Hermes the Agent", FPR40)
        assert r["status"] == "protected"
        assert r["identity"] == "agent"
        assert contact(book, "Hermes the Agent")["gpg_key_fingerprint"] == FPR40

    def test_clear_key_protects_owner(self, tmp_project):
        book = make_identity_book(tmp_project)
        r = book.clear_key("John Smith", "00" * 20)
        assert r["status"] == "protected"
        assert r["identity"] == "owner"

    def test_clear_key_protects_even_with_wrong_fingerprint(self, tmp_project):
        book = make_identity_book(tmp_project)
        r = book.clear_key("Hermes the Agent", "AB" * 20)
        assert r["status"] == "protected"

    def test_remove_refuses_identity(self, tmp_project):
        book = make_identity_book(tmp_project)
        with pytest.raises(IdentityGuardError) as ei:
            book.remove("Hermes the Agent")
        assert ei.value.role == "agent"
        with pytest.raises(IdentityGuardError) as ei:
            book.remove("John Smith")
        assert ei.value.role == "owner"

    def test_set_fingerprint_refuses_identity(self, tmp_project):
        book = make_identity_book(tmp_project)
        with pytest.raises(IdentityGuardError):
            book.set_fingerprint("Hermes the Agent", "11" * 20)

    def test_link_key_refuses_identity(self, tmp_project):
        book = make_identity_book(tmp_project)
        crypto = _FakeCrypto([
            {"fingerprint": "11" * 20, "uids": ["Hermes <agent@example.com>"], "keyid": "11111111"},
        ])
        with pytest.raises(IdentityGuardError):
            book.find_and_link_key("Hermes the Agent", crypto)

    def test_add_refuses_identity_emails(self, tmp_project):
        book = make_identity_book(tmp_project)
        with pytest.raises(IdentityGuardError):
            book.add("Rogue", "Agent", "agent@example.com")
        with pytest.raises(IdentityGuardError):
            book.add("Rogue", "Owner", "owner@example.com")
        assert set(book._data) == {"Hermes the Agent", "John Smith"}

    def test_identity_email_cannot_be_created_by_tool(self, tmp_project):
        # Even a book MISSING the agent entry refuses to create one via add():
        # provisioning an identity is a setup step, not a model action.
        book = make_identity_book(tmp_project)
        del book._data["Hermes the Agent"]
        with pytest.raises(IdentityGuardError):
            book.add("Hermes", "the Agent", "agent@example.com")

    def test_guards_inert_without_identity_config(self, tmp_project):
        # Books built without identity emails keep the old behavior entirely.
        book = make_book(tmp_project)
        book.add("Hermes", "the Agent", "agent@example.com")
        book.set_fingerprint("Hermes the Agent", FPR40)
        other = "77" * 20
        book.set_fingerprint("Hermes the Agent", other)
        assert book.clear_key("Hermes the Agent", other)["status"] == "cleared"
        book.remove("Hermes the Agent")
        assert book.get("Hermes the Agent") is None
