# Security Model

## Threat model

The primary threat this design engineers against is **the model's own
fallibility**: an LLM — often a low-parameter local model — that can corrupt
consequence-critical data (private keys, passphrases, ciphertext) merely by
handling it. This is not hypothetical; the prototype demonstrated it in
practice. Everything here is arranged so that byte-exact material **never
enters the model's context window** in the first place.

Adversarial readings are secondary concerns that the same arrangement
satisfies:

- **The model as adversary** — an opaque, remotely-controlled consumer of the
  MCP tool surface that must not obtain key material, passphrases, or
  plaintext it is not entitled to.
- **Local processes** reading default-permission files.
- **Network observers** on the wire.

We optimize for **no accidental corruption or exposure** over convenience.
Where a feature would demand loosening a guarantee, the feature is excluded.
Reliability first; secrecy is a stricter consequence of the same rule.

## Guarantees

### 1. Secrets never enter the model context

- `SecretString` wraps passphrase and app password. `repr`, `str`, logging,
  and tracebacks always show `***`. JSON serialization and pickling raise.
- Equality is constant-time (`hmac.compare_digest`).
- `gpg_own_status` reports only booleans/identifiers, never values.
- `email_read` never returns attachment payloads, keys, or ciphertext.

### 2. Private key material is never exported, decrypted to the model, or shown

- No `gpg_decrypt` tool. No `export_secret_key`. Key material cannot be
  requested through any tool.
- Public-key export writes to disk (`PUBKEY_EXPORT_DIR`) and returns only
  the file path, fingerprint, and byte size.
- Inbound PGP public keys are stripped from bodies before the model sees
  them and imported/linked server-side.

### 3. No silent plaintext downgrade

- `email_send(encrypt=True)` with no recipient key **refuses to send** with
  an explanatory error. Sending in the clear requires explicit
  `encrypt=False`.
- Every outbound message is signed with the agent key — the encrypted path
  signs inside the PGP message, the clear path sends a clear-signed body.
  There is no unsigned send path, and the result reports the signature that
  was actually made rather than echoing a caller flag.
- Missing secrets abort startup. There are no fallback defaults anywhere.

### 4. Ambiguity is refused, not guessed

- Only full 40-char fingerprints are accepted; short key IDs (16 hex) are
  rejected everywhere (Evil32 collision attack).
- `contact_link_key` matches by exact UID email and **refuses** when multiple
  keys match an address — the model must resolve with a full fingerprint.
- `contact_clear_key` is **pair-matched**: it clears only when the caller's
  `(name, fingerprint)` matches a contact and its **current linked
  fingerprint** verbatim. Any unknown name, keyless contact, or wrong
  fingerprint returns the same `no_match` result (echoing caller input only,
  no enumeration) and changes nothing. Identity entries return `protected`.
- Contact records track provenance: `key_source`, `key_linked_at`, and
  `key_cleared_at` (set when a key is deliberately removed). The only key
  identifier stored is the full 40-char `gpg_key_fingerprint`.

### 6. Identity entries are immutable

- The agent (`EMAIL_ADDRESS`) and the owner (`OWNER_EMAIL`) each have
  exactly one contact entry, **provisioned at setup, never by a tool**.
- `contact_add`, `contact_remove`, `contact_link_key`,
  `contact_set_fingerprint`, and `contact_clear_key` refuse to touch either
  entry and return a readable `protected` outcome instead of an exception.
- Server startup is fail-fast: it aborts if an identity email is absent or
  held by more than one record, with `doctor`/`setup` listing the problems.
- A book built *without* identity config keeps the historical behavior —
  the guards are inert, never half-on.

### 5. Error boundaries

- Tool exceptions return only `{tool}: {ExceptionType}`. Tracebacks (file
  paths, key IDs, variable state) are logged server-side at DEBUG level only.
- gnupg stderr is never forwarded; a whitelist of safe status strings
  determines the surfaced message, anything else becomes
  `operation failed`.

### 7. Secret backends are fail-closed

- `env`: the two secrets are read from the process environment (populated from
  `.env` at startup). An absent value aborts startup in server mode.
- `keepassxc`: the two secrets are read from a dedicated, **key-file-only**
  KeePassXC database via `keepassxc-cli show`. The child process runs with
  `stdin=DEVNULL` (it can never consume the server's stdin), a fixed argv
  (no shell; the value is never an argument), and success is decided by
  **exit code** — never by parsing locale-dependent output. stdout is wrapped
  in `SecretString` immediately; stderr is kept out of caller-visible errors.
  A missing binary, database, key file, or entry aborts startup with a
  value-free error.
- No backend falls back to another backend or to a hardcoded default. A
  recorded backend failure is included verbatim in the fail-fast error so
  `doctor`/`setup` name the cause without revealing the value.

## Attack surfaces and mitigations

| Surface | Mitigation |
|---|---|
| gpg subprocess | `--batch`, `--no-autostart`, `--pinentry-mode loopback`; passphrase via stdin; GPG_HOME chmod 0o700 |
| Key import | Structural marker validation in Python before gnupg runs; private-key markers rejected |
| Secret files `.env` | Plaintext; use `SECRET_BACKEND=keepassxc` for production (leaves `.env` with no secret material) |
| KeePassXC key file | Key-file-only database; the key file is the at-rest secret — back it up and keep it off version control. `keepassxc-cli` runs with `stdin=DEVNULL`, fixed argv, exit-code-only success; value captured from stdout into `SecretString`, never logged |
| Contact book | Identity entries tool-immutable; stale-fingerprint and clear-key pair-match refuse silently in a way that reveals no enumeration |
| Log files | Rotating, DEBUG-only server-side; do not put on shared volumes |
| Archive file | Plaintext JSONL by design (the agent's own mail store); point `ARCHIVE_PATH` at an encrypted volume for at-rest encryption |
| Public key files | Exported `0o644` — public by definition |

## Intentional trade-offs

- **The archive is plaintext.** It is the lookup that makes `email_read`'s
  2000-char body cap non-lossy. Bodies are stored **after** decryption and
  key interception, so keys and ciphertext never land in it. Encrypted
  volume recommended.
- **`env` is the development backend.** Secrets in `.env` sit in plaintext;
  use it only on a machine whose disk you trust. `keepassxc` is the production
  backend: the two secrets live in a dedicated, key-file-only KeePassXC
  database, so `.env` holds no secret material — only the (public) identity
  values and non-secret paths. The trade-off is a key file at rest that must
  be backed up (it is the single point of failure), and the secrets still
  transit the process as `SecretString` before gpg receives the passphrase via
  loopback pinentry. Windows Credential Manager, gpg-agent pinentry caching,
  and SecretService remain on the roadmap; all share the same `SecretProvider`
  interface and cause no model-visible change.
- **Logs include email addresses and subjects.** Needed for audit; no
  passphrases or key material ever.

## Operational checklist

1. Generate a **dedicated agent keypair**; use its fingerprint in
   `GPG_KEY_ID`.
2. Use a Gmail **app password**, never the account password.
3. Provision the identity entries in `data/contacts.json` — one record each
   for `EMAIL_ADDRESS` (surname style `agent of <owner>`) and `OWNER_EMAIL`.
   This is a setup step, not a tool action; `setup`/`doctor` verify it.
4. Run with `SECRET_BACKEND=env` only on a machine whose disk you trust.
5. Keep `data/`, `logs/`, `exported_keys/` out of version control
   (`.gitignore` does this).
6. For production, switch to `SECRET_BACKEND=keepassxc` (key-file-only vault),
   back up the key file, and blank `EMAIL_PASSWORD` / `GPG_PASSPHRASE` in
   `.env`. The model-facing behavior does not change. Windows Credential
   Manager, gpg-agent pinentry, and SecretService remain on the roadmap.