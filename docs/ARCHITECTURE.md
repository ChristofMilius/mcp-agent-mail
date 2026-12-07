# Architecture

## Module map

```
src/mcp_agent_mail/
├── __init__.py        entry → cli.main(); __version__
├── __main__.py        python -m mcp_agent_mail
├── cli.py             argparse: serve (default) / setup / doctor / keys / archive
├── server.py          wires everything into AppContext + MCPServer
├── context.py         frozen AppContext dataclass (the object graph)
├── config.py          Config — fail-fast, path resolution, masked repr
├── secrets.py         SecretString — opaque sensitive-value wrapper
├── logging_setup.py   rotating DEBUG file log + INFO console
├── errors.py          tool_error() — sanitized exception boundary
├── crypto.py          GPGCrypto — python-gnupg wrapper, agent+keyboxd init
├── contacts.py        ContactBook — JSON store, provenance, fingerprint rules
├── archive.py         EmailArchive — append-only JSONL, dedup by uid
├── email_client.py    EmailClient + KeyBlockStore — IMAP/SMTP, interception
├── calendar_ics.py    RFC 5545 VEVENT writer — local .ics, no sync
├── secret_provider/   SecretProvider seam (env + keepassxc backends)
│   ├── base.py        Protocol + MissingSecretError
│   ├── env_provider.py
│   ├── keepassxc_provider.py  key-file-only vault via keepassxc-cli
│   ├── registry.py    SECRET_BACKEND selection; roadmap backends error
│   └── __init__.py
└── tool_surface/      one module per domain, register(server, ctx)
    ├── __init__.py    register_all()
    ├── email_tools.py
    ├── contacts_tools.py
    ├── crypto_tools.py
    ├── archive_tools.py
    ├── calendar_tools.py
    └── misc_tools.py
tests/                 seeded fake secrets, mocked transports
```

## Object graph

`server.build_context()` constructs dependencies bottom-up and freezes them
into an `AppContext`:

```
Config ──► logging          (called first, once)
Config ──► GPGCrypto        (starts gpg-agent + keyboxd)
Config ──► ContactBook      (loads data/contacts.json)
Config ──► EmailArchive     (loads uid index)
             \              (archive=)
Config ──► EmailClient ─────┘  (KeyBlockStore wired in)
AppContext(cfg, crypto, contacts, email_client, archive)
        ▲
register_all(server, ctx)   — tools close over ctx
```

## Data flow

### Reading mail (`email_read`)

```
IMAP fetch(RFC822)
   → _extract_body()        plain part(s) + attachment METADATA
   → KeyBlockStore.process()   find PGP public key blocks
        import_key() + link to sender contact + strip block
   → PGP SIGNED MESSAGE present?  → crypto.verify_clearsigned()
        verify + strip armor, gpg_status=signed_*
   → PGP MESSAGE present?  → crypto.decrypt()
   → archive.record()       full decrypted+sanitized body (dedup by uid)
   → body capped at 2000   + archive_notice → model
```

Order matters: the archive stores the **full** body so `archive_get` can
recover what `email_read` truncated, but only AFTER key interception and
decryption, and a `decrypt_failed` record stores an empty body.

### Sending mail (`email_send`)

```
contact resolve → recipient email + fingerprint?
   encrypt=True, no fingerprint  → REFUSE (explicit error)
   encrypt=True, fingerprint     → crypto.encrypt(body, fp)   (signed inside)
   encrypt=False                 → crypto.sign(body)          (clear-signed)
sign with agent GPG_KEY_ID       (never the recipient's key, never optional)
SMTP login + sendmail
result: status / encrypted / signed=true / gpg_status / encryption_note
```

### Resolving secrets (startup)

```
Config(secret_provider=…)
   → provider.get("EMAIL_PASSWORD") / ("GPG_PASSPHRASE")
        keepassxc: keepassxc-cli show -q -a <attr> -k <keyfile> \
                     --no-password <db> <entry>
                   exit 0 → stdout → SecretString
                   exit ≠ 0 → MissingSecretError (recorded, value-free reason)
   → SecretString into Config          (never a plain str)
   → require_secrets=True?  missing or provider-failed → ConfigError, no start
```

## Security-relevant decisions

| Decision | Where | Why |
|---|---|---|
| `SecretString` everywhere | `secrets.py` | Repr/log/traceback-proof secret carrier |
| `_tool_error` returns type only | `errors.py` | Tracebacks leak structure and values |
| Fail-fast `Config` | `config.py` | No half-configured server |
| No `gpg_decrypt` / secret export | surface + `crypto.py` | No legitimate path; removed on purpose |
| Fingerprint validator strips spaces, requires 40 hex | `crypto.py` | Accept gpg output, reject short IDs |
| KeyBlockStore before model | `email_client.py` | Keys never reach context |
| Outbound gate | `email_client.py` | No silent downgrade |
| Unconditional signing | `email_client.py`, `crypto.py` | No unsigned send path; result reports the real signature, not a flag |
| Clear-signed inbound unwrapped | `crypto.py`, `email_client.py` | Model reads text, not armor; unknown signer stays distinguishable |
| Calendar files are local only | `calendar_ics.py` | No CalDAV, no attendees, no event data leaves the machine |
| Contact key provenance | `contacts.py` | Zero ambiguity about which key, linked when |
| Archive dedup by uid | `archive.py` | Idempotent reads |
| Secret provider seam | `secret_provider/` | `env` (dev) and `keepassxc` (key-file-only vault) behind one interface; no silent fallback |
| Provider failures are recorded, not swallowed | `config.py` | `_ensure_required` names the cause in the fatal error; `doctor` reports it without a value |

## Transport notes

- `MCPServer` (mcp 2.x) runs `stdio` by default, or `streamable-http` with
  `--http`. `sse` is supported by the framework.
- SMTP default is STARTTLS on 587; `SMTP_USE_SSL=true` selects implicit TLS
  on 465.
- `GPG_HOME` must be blank or absolute (Windows gpg-agent socket path limit).
  GPGCrypto launches `gpg-agent` **and** `keyboxd` at construction — GnuPG
  2.3 cannot find secret keys without the keybox daemon running.