"""
keepassxc_provider.py — KeePassXC-backed secret provider
========================================================
Resolves secrets from a dedicated KeePassXC (`.kdbx`) database via
`keepassxc-cli`. The database is key-file-only, so unlocking is fully
non-interactive: no master password is stored anywhere.

Design (see docs/SECURITY.md and MILESTONE.md M2):

  - Each secret name maps to a vault entry through
    `KEEPASSXC_ENTRY_<SECRET_NAME>`; the value is read from that entry's
    password field (`KEEPASSXC_ATTR_<SECRET_NAME>` overrides the attribute).
  - The value is returned as a SecretString. It is never logged, printed,
    or placed on a command line.
  - `keepassxc-cli` runs with stdin=DEVNULL, so it can never consume the
    harness's JSON-RPC stdin, and with stdout/stderr captured separately:
    only stdout is the value; stderr never reaches a caller.
  - Success is decided by the exit code, never by parsing message text
    (keepassxc-cli is locale-dependent — here it prints German).
  - A hard failure (binary missing, database/key file unreadable, entry or
    attribute absent) raises MissingSecretError so startup fails fast
    instead of silently substituting a default. An unmapped secret name
    returns None (absent), per the SecretProvider contract.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess

from mcp_agent_mail.secret_provider.base import MissingSecretError
from mcp_agent_mail.secrets import SecretString

logger = logging.getLogger(__name__)

_DEFAULT_ATTRIBUTE = "password"
_TIMEOUT_SECONDS = 20


def _entry_var(secret_name: str) -> str:
    return f"KEEPASSXC_ENTRY_{secret_name.upper()}"


def _attr_var(secret_name: str) -> str:
    return f"KEEPASSXC_ATTR_{secret_name.upper()}"


class KeepassXCSecretProvider:
    """Reads secrets from a key-file-only KeePassXC database."""

    name = "keepassxc"

    def __init__(self) -> None:
        # Binary, database, and key file are fixed for the process lifetime;
        # read them once. Entry/attribute mappings are read lazily so tests
        # can flip them without rebuilding the provider.
        self._cli = os.getenv("KEEPASSXC_CLI", "").strip() or (
            shutil.which("keepassxc-cli") or ""
        )
        self._db = os.getenv("KEEPASSXC_DB", "").strip()
        self._keyfile = os.getenv("KEEPASSXC_KEYFILE", "").strip()

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    def _entry(self, secret_name: str) -> str:
        return os.getenv(_entry_var(secret_name), "").strip()

    def _attribute(self, secret_name: str) -> str:
        raw = os.getenv(_attr_var(secret_name), "").strip()
        return raw or _DEFAULT_ATTRIBUTE

    # ------------------------------------------------------------------
    # SecretProvider
    # ------------------------------------------------------------------

    def get(self, secret_name: str) -> SecretString | None:
        entry = self._entry(secret_name)
        if not entry:
            return None  # not mapped to the vault → absent

        value = self._resolve(entry, self._attribute(secret_name))
        if value == "":
            return None  # entry present but empty → treat as absent
        return SecretString(value)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _resolve(self, entry: str, attribute: str) -> str:
        self._check_prerequisites()

        argv = [self._cli, "show", "-q", "-a", attribute]
        if self._keyfile:
            argv += ["-k", self._keyfile]
        # --no-password: the vault is key-file-only; never prompt.
        argv += ["--no-password", self._db, entry]

        try:
            result = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=_TIMEOUT_SECONDS,
                check=False,
                # 0 is a no-op; on Windows this suppresses a console flash.
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except FileNotFoundError as exc:
            raise MissingSecretError(
                "[keepassxc] could not launch keepassxc-cli — check KEEPASSXC_CLI."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise MissingSecretError(
                "[keepassxc] keepassxc-cli timed out while reading the vault."
            ) from exc

        if result.returncode != 0:
            # stderr may name the entry, never the secret value. Log to the
            # local DEBUG log only; raise a value-free error to the caller.
            logger.debug(
                "[keepassxc] show failed (rc=%s) for entry %r",
                result.returncode,
                entry,
            )
            if result.stderr:
                logger.debug("[keepassxc] stderr: %s", result.stderr.strip())
            raise MissingSecretError(
                f"[keepassxc] could not resolve entry {entry!r} "
                f"(keepassxc-cli exit code {result.returncode}). Check the entry "
                f"path and that the key file matches the database."
            )

        return _strip_trailing_newline(result.stdout or "")

    def _check_prerequisites(self) -> None:
        if not self._cli:
            raise MissingSecretError(
                "[keepassxc] keepassxc-cli not found. Install KeePassXC or set "
                "KEEPASSXC_CLI to its full path."
            )
        if not self._db:
            raise MissingSecretError(
                "[keepassxc] KEEPASSXC_DB is not set — no database to read."
            )
        if not os.path.isfile(self._db):
            raise MissingSecretError(
                "[keepassxc] database not found at KEEPASSXC_DB (path does not exist)."
            )
        if self._keyfile and not os.path.isfile(self._keyfile):
            raise MissingSecretError(
                "[keepassxc] key file not found at KEEPASSXC_KEYFILE (path does not exist)."
            )


def _strip_trailing_newline(raw: str) -> str:
    """
    Strip exactly one trailing line ending from keepassxc-cli stdout.

    Only the terminator is removed — leading/trailing spaces inside the
    value are preserved, since a passphrase may legitimately contain them.
    """
    if raw.endswith("\r\n"):
        return raw[:-2]
    if raw.endswith("\n"):
        return raw[:-1]
    return raw


__all__ = ["KeepassXCSecretProvider"]
