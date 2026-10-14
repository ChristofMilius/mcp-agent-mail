"""tests/test_keepassxc_provider.py — KeePassXC secret backend.

No real vault is touched: `subprocess.run` is stubbed so the tests assert
the exact command shape and the value handling.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from mcp_agent_mail.secret_provider import keepassxc_provider as kp
from mcp_agent_mail.secret_provider.base import MissingSecretError
from mcp_agent_mail.secrets import SecretString


def _configure(monkeypatch, tmp_path: Path, **overrides) -> dict[str, str]:
    """Set a complete, known-good KEEPASSXC_* environment."""
    db = tmp_path / "mail-agent.kdbx"
    db.write_bytes(b"fake-db")
    keyfile = tmp_path / "mail-agent.keyx"
    keyfile.write_bytes(b"fake-key")

    env = {
        "KEEPASSXC_CLI": str(tmp_path / "keepassxc-cli"),
        "KEEPASSXC_DB": str(db),
        "KEEPASSXC_KEYFILE": str(keyfile),
        "KEEPASSXC_ENTRY_GPG_PASSPHRASE": "gpg-passphrase",
        "KEEPASSXC_ENTRY_EMAIL_PASSWORD": "mail-app-password",
    }
    env.update(overrides)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return env


def _stub_run(monkeypatch, *, stdout: str = "", returncode: int = 0,
              stderr: str = "", capture: dict | None = None):
    def fake_run(argv, **kwargs):
        if capture is not None:
            capture["argv"] = argv
            capture["kwargs"] = kwargs
        return subprocess.CompletedProcess(
            args=argv, returncode=returncode, stdout=stdout, stderr=stderr
        )

    monkeypatch.setattr(kp.subprocess, "run", fake_run)


def _resolve(provider, name: str) -> str:
    """Resolve a secret, asserting it is present, and return the raw value."""
    value = provider.get(name)
    assert isinstance(value, SecretString)
    return value.expose_secret()


class TestResolveValue:
    def test_returns_secret_for_entry(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path)
        _stub_run(monkeypatch, stdout="hunter2\n")
        p = kp.KeepassXCSecretProvider()
        value = p.get("GPG_PASSPHRASE")
        assert isinstance(value, SecretString)
        assert value.expose_secret() == "hunter2"

    def test_strips_trailing_crlf(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path)
        _stub_run(monkeypatch, stdout="hunter2\r\n")
        p = kp.KeepassXCSecretProvider()
        assert _resolve(p, "GPG_PASSPHRASE") == "hunter2"

    def test_preserves_surrounding_spaces(self, monkeypatch, tmp_path):
        # Only the line terminator is stripped — interior/edge spaces stay.
        _configure(monkeypatch, tmp_path)
        _stub_run(monkeypatch, stdout="  pa ss word  \n")
        p = kp.KeepassXCSecretProvider()
        assert _resolve(p, "GPG_PASSPHRASE") == "  pa ss word  "

    def test_unmapped_secret_returns_none(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path, KEEPASSXC_ENTRY_GPG_PASSPHRASE="")
        p = kp.KeepassXCSecretProvider()
        assert p.get("GPG_PASSPHRASE") is None

    def test_empty_value_returns_none(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path)
        _stub_run(monkeypatch, stdout="\n")
        p = kp.KeepassXCSecretProvider()
        assert p.get("GPG_PASSPHRASE") is None

    def test_attribute_override_is_used(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path, KEEPASSXC_ATTR_GPG_PASSPHRASE="custom-field")
        capture: dict = {}
        _stub_run(monkeypatch, stdout="x\n", capture=capture)
        p = kp.KeepassXCSecretProvider()
        p.get("GPG_PASSPHRASE")
        assert "custom-field" in capture["argv"]


class TestCommandShape:
    def test_argv_is_exact_and_value_free(self, monkeypatch, tmp_path):
        env = _configure(monkeypatch, tmp_path)
        capture: dict = {}
        _stub_run(monkeypatch, stdout="hunter2\n", capture=capture)
        p = kp.KeepassXCSecretProvider()
        p.get("EMAIL_PASSWORD")

        argv = capture["argv"]
        assert argv == [
            env["KEEPASSXC_CLI"], "show", "-q", "-a", "password",
            "-k", env["KEEPASSXC_KEYFILE"], "--no-password",
            env["KEEPASSXC_DB"], "mail-app-password",
        ]
        # The secret value is never on the command line.
        assert "hunter2" not in argv

    def test_stdin_is_devnull_and_shell_never_used(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path)
        capture: dict = {}
        _stub_run(monkeypatch, stdout="x\n", capture=capture)
        p = kp.KeepassXCSecretProvider()
        p.get("GPG_PASSPHRASE")
        assert capture["kwargs"]["stdin"] is subprocess.DEVNULL
        assert capture["kwargs"]["capture_output"] is True
        assert "shell" not in capture["kwargs"] or capture["kwargs"]["shell"] is False


class TestFailures:
    def test_nonzero_exit_raises(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path)
        _stub_run(monkeypatch, returncode=1, stderr="entry not found")
        p = kp.KeepassXCSecretProvider()
        with pytest.raises(MissingSecretError):
            p.get("GPG_PASSPHRASE")

    def test_missing_cli_raises(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path, KEEPASSXC_CLI="")
        monkeypatch.setattr(kp.shutil, "which", lambda _name: None)
        p = kp.KeepassXCSecretProvider()
        with pytest.raises(MissingSecretError, match="keepassxc-cli not found"):
            p.get("GPG_PASSPHRASE")

    def test_missing_db_raises(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path, KEEPASSXC_DB=str(tmp_path / "nope.kdbx"))
        p = kp.KeepassXCSecretProvider()
        with pytest.raises(MissingSecretError, match="database not found"):
            p.get("GPG_PASSPHRASE")

    def test_missing_keyfile_raises(self, monkeypatch, tmp_path):
        _configure(
            monkeypatch, tmp_path, KEEPASSXC_KEYFILE=str(tmp_path / "nope.keyx")
        )
        p = kp.KeepassXCSecretProvider()
        with pytest.raises(MissingSecretError, match="key file not found"):
            p.get("GPG_PASSPHRASE")

    def test_unset_db_raises(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path, KEEPASSXC_DB="")
        p = kp.KeepassXCSecretProvider()
        with pytest.raises(MissingSecretError, match="KEEPASSXC_DB is not set"):
            p.get("GPG_PASSPHRASE")


class TestNoLeak:
    def test_repr_does_not_leak_value(self, monkeypatch, tmp_path):
        _configure(monkeypatch, tmp_path)
        _stub_run(monkeypatch, stdout="s3cret-val\n")
        p = kp.KeepassXCSecretProvider()
        p.get("GPG_PASSPHRASE")
        assert "s3cret-val" not in repr(p)
        assert "s3cret-val" not in str(p)

    def test_value_never_logged(self, monkeypatch, tmp_path, caplog):
        import logging

        _configure(monkeypatch, tmp_path)
        _stub_run(monkeypatch, stdout="s3cret-val\n")
        p = kp.KeepassXCSecretProvider()
        with caplog.at_level(logging.DEBUG):
            p.get("GPG_PASSPHRASE")
        assert "s3cret-val" not in caplog.text
