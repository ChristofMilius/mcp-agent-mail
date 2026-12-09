"""tests/test_email_client.py — body extraction, key interception, outbound gate."""
from __future__ import annotations

import types
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import pytest

from mcp_agent_mail.email_client import (
    BODY_CAP,
    EmailClient,
    KeyBlockStore,
    _cap,
    _decode,
    _mask_autocrypt,
)
from mcp_agent_mail.secrets import SecretString

FPR40 = "AABBCCDDEEFF00112233445566778899AABBCCDD"

BLOCK = """-----BEGIN PGP PUBLIC KEY BLOCK-----
%s
-----END PGP PUBLIC KEY BLOCK-----
""" % ("A" * 64 + "\n" * 30)


def make_cfg(tmp_project):
    root, env = tmp_project
    return types.SimpleNamespace(
        email_address="agent@example.com",
        email_display_name="Agent",
        email_password=SecretString("pw"),
        imap_host="imap.gmail.com",
        imap_port=993,
        smtp_host="smtp.gmail.com",
        smtp_port=587,
        smtp_use_ssl=False,
        contacts_path=env["CONTACTS_PATH"],
    )


class TestHeaderUtils:
    def test_decode_handles_encoded_words(self):
        assert _decode("=?utf-8?q?Gr=C3=BC=C3=9Fe?=") == "Grüße"

    def test_decode_plain(self):
        assert _decode("plain subject") == "plain subject"

    def test_decode_none(self):
        assert _decode(None) == ""

    def test_cap_truncates_and_marks(self):
        out = _cap("x" * 500, limit=100)
        assert len(out) <= 130
        assert "truncated" in out

    def test_cap_short_string_untouched(self):
        assert _cap("short") == "short"

    def test_cap_empty(self):
        assert _cap("") == ""


class TestExtractBody:
    def test_plain_text_single_part(self):
        msg = MIMEText("hello world", "plain", "utf-8")
        body, atts = EmailClient._extract_body(msg)
        assert body == "hello world"
        assert atts == []

    def test_multipart_text_and_attachment_metadata_only(self):
        outer = MIMEMultipart()
        outer.attach(MIMEText("body text", "plain", "utf-8"))
        import email.encoders
        import email.mime.base
        f = email.mime.base.MIMEBase("application", "pdf")
        f.set_payload(b"%" * 1000)
        email.encoders.encode_base64(f)
        f.add_header("Content-Disposition", "attachment", filename="report.pdf")
        outer.attach(f)

        body, atts = EmailClient._extract_body(outer)
        assert body == "body text"
        assert len(atts) == 1
        assert atts[0]["filename"] == "report.pdf"
        assert atts[0]["size"] == 1000

    def test_html_fallback_when_no_plain(self):
        outer = MIMEMultipart()
        outer.attach(MIMEText("<p>Hello <b>world</b></p>", "html", "utf-8"))
        body, atts = EmailClient._extract_body(outer)
        assert "Hello" in body
        assert "world" in body
        assert "<b>" not in body


ARMORED = "-----BEGIN PGP MESSAGE-----\n\nc2VjcmV0\n-----END PGP MESSAGE-----\n"


def _attached_pgp_message(filename="encrypted.asc", payload=ARMORED, ctype="application/octet-stream"):
    import email.encoders
    import email.mime.base

    outer = MIMEMultipart()
    outer.attach(MIMEText("", "plain", "utf-8"))
    f = email.mime.base.MIMEBase(*ctype.split("/", 1))
    f.set_payload(payload)
    email.encoders.encode_base64(f)
    f.add_header("Content-Disposition", "attachment", filename=filename)
    outer.attach(f)
    return outer


class TestPgpAttachmentDecrypt:
    def test_armored_attachment_text_extracted(self):
        msg = _attached_pgp_message()
        body, atts = EmailClient._extract_body(msg)
        assert body == ""
        assert atts[0]["filename"] == "encrypted.asc"
        assert atts[0]["size"] == len(ARMORED.encode("utf-8"))
        texts = EmailClient._pgp_attachment_texts(msg)
        assert len(texts) == 1
        assert "BEGIN PGP MESSAGE" in texts[0]

    def test_pdf_attachment_not_a_pgp_candidate(self):
        import email.encoders
        import email.mime.base

        outer = MIMEMultipart()
        outer.attach(MIMEText("notes", "plain", "utf-8"))
        f = email.mime.base.MIMEBase("application", "pdf")
        f.set_payload(b"%" * 1000)
        email.encoders.encode_base64(f)
        f.add_header("Content-Disposition", "attachment", filename="report.pdf")
        outer.attach(f)
        assert EmailClient._pgp_attachment_texts(outer) == []

    def test_marker_without_pgp_name_or_type_not_candidate(self):
        msg = _attached_pgp_message(filename="notes.txt", ctype="text/plain")
        assert EmailClient._pgp_attachment_texts(msg) == []

    def test_decrypt_falls_back_to_attachment(self):
        crypto = type("C", (), {"decrypt": lambda self, t: "DECRYPTED:" + t.splitlines()[1]})()
        client = EmailClient.__new__(EmailClient)
        client.crypto = crypto
        body, status, source, failed = client._decrypt_pgp("no inline marker", _attached_pgp_message())
        assert status == "decrypted"
        assert source == "attachment"
        assert failed is False
        assert body.startswith("DECRYPTED:")

    def test_decrypt_inline_wins(self):
        crypto = type("C", (), {"decrypt": lambda self, t: "INLINE-DECRYPTED"})()
        client = EmailClient.__new__(EmailClient)
        client.crypto = crypto
        body, status, source, failed = client._decrypt_pgp(ARMORED, _attached_pgp_message())
        assert status == "decrypted"
        assert source == "inline"
        assert body == "INLINE-DECRYPTED"

    def test_no_marker_means_not_encrypted(self):
        import email.encoders
        import email.mime.base

        crypto = type("C", (), {"decrypt": lambda self, t: "unused"})()
        client = EmailClient.__new__(EmailClient)
        client.crypto = crypto
        outer = MIMEMultipart()
        outer.attach(MIMEText("plain hello", "plain", "utf-8"))
        f = email.mime.base.MIMEBase("application", "pdf")
        f.set_payload(b"%" * 100)
        email.encoders.encode_base64(f)
        f.add_header("Content-Disposition", "attachment", filename="report.pdf")
        outer.attach(f)
        body, status, source, failed = client._decrypt_pgp("plain hello", outer)
        assert status == "not_encrypted"
        assert source == ""
        assert failed is False
        assert body == "plain hello"

    def test_decrypt_failure_reported(self):
        crypto = type("C", (), {
            "decrypt": lambda self, t: (_ for _ in ()).throw(RuntimeError("boom"))
        })()
        client = EmailClient.__new__(EmailClient)
        client.crypto = crypto
        body, status, source, failed = client._decrypt_pgp("no marker", _attached_pgp_message())
        assert status == "decrypt_failed"
        assert failed is True
        assert source == "attachment"
        assert body == ""


class _ImportCrypto:
    """Fake crypto capturing what gets imported and returning fingerprints."""

    def __init__(self, fingerprint=FPR40):
        self.fingerprint = fingerprint
        self.imported = []
        self.keys = []

    def import_key(self, material):
        self.imported.append(material)
        return {"imported": 1, "fingerprints": [self.fingerprint]}

    def list_keys(self, secret=False):
        return self.keys


class _Contacts:
    def __init__(self):
        self._data = {}

    def list_all(self):
        out = []
        for name, info in self._data.items():
            out.append({"name": name, "email": info["email"], "gpg_key_fingerprint": ""})
        return out

    def add(self, name, email, notes=""):
        self._data[name] = {"email": email}

    def set_fingerprint(self, name, fp):
        self._data[name]["fp"] = fp

    def _save(self):
        pass


class TestKeyBlockStore:
    def test_body_without_key_passes_through(self):
        cfg = object()
        crypto = _ImportCrypto()
        contacts = _Contacts()
        kbs = KeyBlockStore(cfg, crypto, contacts)
        body, results = kbs.process("no keys here", "alice@example.com")
        assert body == "no keys here"
        assert results == []
        assert crypto.imported == []

    def test_key_imported_and_block_stripped(self):
        cfg = object()
        crypto = _ImportCrypto()
        contacts = _Contacts()
        kbs = KeyBlockStore(cfg, crypto, contacts)
        body = "Hi!\n" + BLOCK + "\nregards"
        cleaned, results = kbs.process(body, "alice@example.com")
        assert len(crypto.imported) == 1
        assert "[PGP public key block intercepted" in cleaned
        assert "-----BEGIN PGP" not in cleaned
        assert results[0]["status"] == "ok"
        assert results[0]["fingerprint"] == FPR40

    def test_key_linked_to_sender_contact(self):
        cfg = object()
        crypto = _ImportCrypto()
        crypto.keys = [
            {"fingerprint": FPR40, "uids": ["Alice Example <alice@example.com>"]}
        ]
        contacts = _Contacts()
        contacts.add("Alice Example", "alice@example.com")
        kbs = KeyBlockStore(cfg, crypto, contacts)
        body, results = kbs.process(BLOCK, "alice@example.com")
        assert results[0]["contact_linked"] is True
        assert contacts._data["Alice Example"]["fp"] == FPR40

    def test_rejected_block_not_imported(self):
        cfg = object()
        crypto = _ImportCrypto()
        contacts = _Contacts()
        kbs = KeyBlockStore(cfg, crypto, contacts)
        bad = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nstuff\n-----END PGP PRIVATE KEY BLOCK-----\n"
        cleaned, results = kbs.process(bad, "alice@example.com")
        assert crypto.imported == []
        assert cleaned == bad  # private blocks are not matched/stripped

    def test_blank_key_source_stamped_auto_intercepted(self):
        cfg = object()
        crypto = _ImportCrypto()
        crypto.keys = [
            {"fingerprint": FPR40, "uids": ["Alice Example <alice@example.com>"]}
        ]
        contacts = _Contacts()
        contacts.add("Alice Example", "alice@example.com")
        kbs = KeyBlockStore(cfg, crypto, contacts)
        kbs.process(BLOCK, "alice@example.com")
        assert contacts._data["Alice Example"]["fp"] == FPR40
        assert contacts._data["Alice Example"].get("key_source") == "auto-intercepted"

    def test_existing_key_source_not_overwritten(self):
        cfg = object()
        crypto = _ImportCrypto()
        crypto.keys = [
            {"fingerprint": FPR40, "uids": ["Alice Example <alice@example.com>"]}
        ]
        contacts = _Contacts()
        contacts.add("Alice Example", "alice@example.com")
        contacts._data["Alice Example"]["key_source"] = "keyring_uid_match"
        kbs = KeyBlockStore(cfg, crypto, contacts)
        kbs.process(BLOCK, "alice@example.com")
        assert contacts._data["Alice Example"]["fp"] == FPR40
        assert contacts._data["Alice Example"]["key_source"] == "keyring_uid_match"


class TestAutocryptMask:
    def test_folded_keydata_redacted(self):
        text = (
            "Autocrypt: addr=a@b.de; keydata=\n"
            " xsFNB\n"
            " abcd\n"
            "Message-ID: <x>\n\n"
            "Hello"
        )
        out = _mask_autocrypt(text)
        assert "xsFNB" not in out
        assert "abcd" not in out
        assert "keydata=[redacted]" in out
        assert "Message-ID: <x>" in out
        assert out.endswith("Hello")

    def test_single_line_keydata_redacted(self):
        text = "Autocrypt: addr=a@b.de; keydata=xsFNBabcd\n\nHello"
        out = _mask_autocrypt(text)
        assert "xsFNBabcd" not in out
        assert out == "Autocrypt: addr=a@b.de; keydata=[redacted]\n\nHello"

    def test_no_keydata_passes_through(self):
        text = "Autocrypt: addr=a@b.de\n\nHello"
        assert _mask_autocrypt(text) == text

    def test_non_autocrypt_keydata_untouched(self):
        text = "X-Custom: keydata=keep\n\nHello"
        assert _mask_autocrypt(text) == text


DECRYPTED_WITH_KEY = (
    "Autocrypt: addr=c@x.de; keydata=\n"
    " abcd1234\n"
    " efgh5678\n"
    "Message-ID: <x@y>\n\n"
    "Hallo!\n" + BLOCK + "\n"
    "Viele Gruesse"
)


class TestPrepareBody:
    def test_intercepts_key_inside_decrypted_body(self):
        cfg = object()
        crypto = type(
            "C",
            (),
            {"decrypt": lambda self, t: DECRYPTED_WITH_KEY},
        )()
        import_crypto = _ImportCrypto()
        import_crypto.keys = [
            {"fingerprint": FPR40, "uids": ["Christof <c@x.de>"]}
        ]
        contacts = _Contacts()
        contacts.add("Christof", "c@x.de")

        client = EmailClient.__new__(EmailClient)
        client.crypto = crypto
        client.contacts = contacts
        client.key_blocks = KeyBlockStore(cfg, import_crypto, contacts)
        client.archive = None

        plain, key_results, gpg_status, gpg_source, failed = client._prepare_body(
            "", _attached_pgp_message(), "Christof <c@x.de>"
        )

        # Decryption happened first.
        assert gpg_status == "decrypted"
        assert gpg_source == "attachment"
        assert failed is False

        # The block embedded in the decrypted plaintext was imported+stripped.
        assert len(import_crypto.imported) == 1
        assert "-----BEGIN PGP PUBLIC KEY BLOCK-----" not in plain
        assert "[PGP public key block intercepted and imported]" in plain
        assert key_results[0]["status"] == "ok"
        assert key_results[0]["contact_linked"] is True

        # Normal text survives; Autocrypt keydata is masked.
        assert "Hallo!" in plain
        assert "Viele Gruesse" in plain
        assert "abcd1234" not in plain
        assert "keydata=[redacted]" in plain


class TestOutboundGate:
    def test_encrypt_true_with_no_key_refuses(self, tmp_project):
        cfg = make_cfg(tmp_project)
        # no contacts, no crypto
        client = EmailClient(cfg, crypto=None, contacts=type("C", (), {
            "get_email": lambda self, to: "alice@example.com",
            "get_fingerprint": lambda self, to: None,
        })())
        from mcp_agent_mail.errors import ToolRefusal

        with pytest.raises(ToolRefusal, match="[Rr]efusing"):
            client.send_email("alice@example.com", "subj", "body", encrypt=True)

    def test_encrypt_false_to_keyed_recipient_refused_by_code_lock(self, tmp_project, monkeypatch):
        """encrypt=False is NOT enough when a key is on file: the code-level lock must also open."""
        import smtplib

        import mcp_agent_mail.email_client as email_client_mod
        from mcp_agent_mail.errors import ToolRefusal

        cfg = make_cfg(tmp_project)
        signed: list[str] = []
        crypto = type("C", (), {
            "sign": lambda self, b: signed.append(b) or f"SIGNED:{b}",
            "encrypt": lambda self, b, f: "ENCRYPTED",
        })()
        contacts = type("C", (), {
            "get_email": lambda self, to: "alice@example.com",
            "get_fingerprint": lambda self, to: FPR40,
        })()
        client = EmailClient(cfg, crypto=crypto, contacts=contacts)

        sent: list[str] = []

        class _FakeSMTP:
            def __init__(self, *a, **k):
                pass

            def starttls(self, context=None):
                pass

            def login(self, *a):
                pass

            def sendmail(self, from_addr, to_addrs, msg):
                sent.append(msg)

            def quit(self):
                pass

        monkeypatch.setattr(smtplib, "SMTP", _FakeSMTP)

        # Lock is closed by default: explicit encrypt=False is still refused for a keyed recipient.
        assert email_client_mod.ALLOW_PLAINTEXT_TO_KEYED_RECIPIENT is False
        with pytest.raises(ToolRefusal, match="REFUSED: encrypt=False") as exc:
            client.send_email("alice@example.com", "s", "body", encrypt=False)
        msg = str(exc.value)
        assert "valid PGP key is on file" in msg
        assert "ALLOW_PLAINTEXT_TO_KEYED_RECIPIENT=False" in msg
        assert "cannot be changed by a tool parameter" in msg
        assert sent == []    # nothing was sent
        assert signed == []  # nothing was signed/encrypted

        # Only a source-level change (simulated here by monkeypatching the constant)
        # allows plaintext to a keyed recipient. A tool parameter cannot do this.
        monkeypatch.setattr(email_client_mod, "ALLOW_PLAINTEXT_TO_KEYED_RECIPIENT", True)
        result = client.send_email("alice@example.com", "s", "body", encrypt=False)
        assert result["encrypted"] is False
        assert result["signed"] is True
        assert result["gpg_status"] == "not_encrypted"
        assert len(sent) == 1

    def test_send_returns_explicit_result_on_plain_explicit(self, tmp_project):
        cfg = make_cfg(tmp_project)
        crypto = type("C", (), {"encrypt": lambda self, b, f: "ENCRYPTED"})()
        contacts = type("C", (), {
            "get_email": lambda self, to: "alice@example.com",
            "get_fingerprint": lambda self, to: FPR40,
        })()
        client = EmailClient(cfg, crypto=crypto, contacts=contacts)

        class _FakeSMTP:
            def __init__(self, *a, **k):
                pass

            def starttls(self, context=None):
                pass

            def login(self, *a):
                pass

            def sendmail(self, *a):
                pass

            def quit(self):
                pass

        import smtplib
        orig = smtplib.SMTP
        try:
            smtplib.SMTP = _FakeSMTP
            result = client.send_email("alice@example.com", "s", "b", encrypt=True)
        finally:
            smtplib.SMTP = orig
        assert result["gpg_status"] == "encrypted"
        assert result["encryption_note"] != ""


class _RecordingSMTP:
    """Captures the raw message instead of sending it."""

    sent: list[str] = []

    def __init__(self, *a, **k):
        pass

    def starttls(self, context=None):
        pass

    def login(self, *a):
        pass

    def sendmail(self, from_addr, to_addrs, msg):
        type(self).sent.append(msg)

    def quit(self):
        pass


CLEARSIGNED = (
    "-----BEGIN PGP SIGNED MESSAGE-----\n"
    "Hash: SHA512\n"
    "\n"
    "Hallo Christof\n"
    "-----BEGIN PGP SIGNATURE-----\n"
    "\n"
    "iQIzBAEBCgAdFiEEfake\n"
    "-----END PGP SIGNATURE-----\n"
)


class TestOutboundSigning:
    def test_clear_send_is_signed_and_reports_true(self, tmp_project):
        cfg = make_cfg(tmp_project)
        signed: list[str] = []
        crypto = type("C", (), {
            "sign": lambda self, b: signed.append(b) or f"SIGNED:{b}",
        })()
        contacts = type("C", (), {
            "get_email": lambda self, to: "alice@example.com",
            "get_fingerprint": lambda self, to: None,
        })()
        client = EmailClient(cfg, crypto=crypto, contacts=contacts)

        import smtplib
        _RecordingSMTP.sent = []
        orig = smtplib.SMTP
        try:
            smtplib.SMTP = _RecordingSMTP
            result = client.send_email(
                "alice@example.com", "s", "body text", encrypt=False
            )
        finally:
            smtplib.SMTP = orig

        from email import message_from_string

        wire = message_from_string(_RecordingSMTP.sent[0])
        payload = wire.get_payload(decode=True)
        assert isinstance(payload, bytes)  # single-part MIMEText decodes to bytes
        body_text = payload.decode("utf-8")
        assert signed == ["body text"]
        assert "SIGNED:body text" in body_text
        assert result["signed"] is True
        assert result["encrypted"] is False
        assert result["gpg_status"] == "not_encrypted"


class TestClearsignInbound:
    def _client(self, result):
        crypto = type("C", (), {"verify_clearsigned": lambda self, t: result})()
        client = EmailClient.__new__(EmailClient)
        client.crypto = crypto
        return client

    def test_valid_signature_unwraps_body(self):
        client = self._client({
            "valid": True, "fingerprint": FPR40, "username": "x",
            "timestamp": "", "status": "signature valid",
            "plaintext": "Hallo Christof",
        })
        body, status, source, failed = client._decrypt_pgp(CLEARSIGNED, None)
        assert body == "Hallo Christof"
        assert (status, source, failed) == ("signed_valid", "inline", False)

    def test_unknown_signer_is_distinguished_from_bad_signature(self):
        client = self._client({
            "valid": False, "fingerprint": "", "username": "",
            "timestamp": "", "status": "no public key",
            "plaintext": "Hallo Christof",
        })
        body, status, source, failed = client._decrypt_pgp(CLEARSIGNED, None)
        assert body == "Hallo Christof"
        assert (status, source, failed) == ("signed_unknown_key", "inline", False)

    def test_bad_signature_keeps_the_text(self):
        client = self._client({
            "valid": False, "fingerprint": "", "username": "",
            "timestamp": "", "status": "signature bad",
            "plaintext": "Hallo Christof",
        })
        body, status, _source, failed = client._decrypt_pgp(CLEARSIGNED, None)
        assert body == "Hallo Christof"
        assert status == "signed_invalid"
        assert failed is False

    def test_broken_armor_returns_raw_body(self):
        def _boom(self, text):
            raise ValueError("incomplete")

        crypto = type("C", (), {"verify_clearsigned": _boom})()
        client = EmailClient.__new__(EmailClient)
        client.crypto = crypto
        body, status, source, failed = client._decrypt_pgp(CLEARSIGNED, None)
        assert body == CLEARSIGNED
        assert (status, source, failed) == ("signature_error", "inline", False)


class TestBodyCapConstant:
    def test_body_cap_defined(self):
        assert BODY_CAP == 2000
