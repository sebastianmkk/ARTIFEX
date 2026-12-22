# Encrypted Task and Common Credential Vaults

ARTIFEX can store credentials in two encrypted PostgreSQL vaults:

- **Task vault** (`task_credentials`): accounts available only to one task. Initial
  operator-provided accounts are accepted only during task creation. Agents may
  save accounts they create or change while executing that task.
- **Common vault** (`common_credentials`): operator-managed accounts at the
  installation level. Its current entries are snapshotted into every newly
  created task. Later common-vault edits do not modify existing task snapshots.

The feature is controlled by the `credential_vault_enabled` setting (default
off). While disabled, vault APIs and agent tools are unavailable and new tasks
make no vault writes; existing tables and key material are preserved. Enabling
the flag does not create credentials, modify tasks, or start execution.

## Encryption and keys

- AES-256-GCM from the Go standard library, 32-byte key, fresh 12-byte random
  nonce per value. Stored envelope: `enc:v1:<base64(nonce||ciphertext||tag)>`.
- Additional authenticated data binds each ciphertext to its vault and record
  identity: `task_credentials:v1:<task_id>:<domain>:<username>` and
  `common_credentials:v1:<domain>:<username>`. Common ciphertext is never
  copied into a task: snapshots decrypt and re-encrypt under the task AAD.
- Secret payloads are small JSON objects containing only secret fields
  (`password`, `token`, `cookie`, `secret`) bounded to 32 KiB. Plaintext
  secrets are never stored in PostgreSQL.
- Key resolution order: `ARTIFEX_SECRET_KEY` (base64 or hex 32-byte key), then
  `<dataDir>/keys/secret.key` (base64, mode `0600`). A random key is generated
  only when no encrypted rows exist. If encrypted rows exist and the key is
  missing or cannot decrypt every row, startup fails closed.

### Rotation and recovery runbook

1. Back up the database and the current key.
2. Generate a new 32-byte key and provide it as `ARTIFEX_SECRET_KEY`, with the
   previous key in `ARTIFEX_SECRET_KEY_OLD`.
3. Start ARTIFEX. Startup decrypts with active-then-previous and re-encrypts
   batches under the active key, then verifies every row decrypts with the
   active key. Rotation is resumable if interrupted.
4. After startup succeeds and a backup of the rotated database is retained,
   remove `ARTIFEX_SECRET_KEY_OLD`. Never delete the only copy of the key
   while encrypted rows remain; key loss makes those credentials unrecoverable.
5. Rollback disables the feature flag; it does not drop tables or delete keys.

## Creation, snapshots and precedence

Task creation commits the task row, initial task credentials, and the current
common snapshot in one transaction. A failure during validation, encryption,
initial insert, or snapshot insert rolls back the whole task. When both an
initial task entry and a common entry share `(domain, username)`, the initial
task entry wins and no duplicate account is created.

Credential metadata is bounded and normalized: domain is trimmed/lowercased
(max 253), username is trimmed (max 320), note max 2000 characters, auth type
defaults to `basic`. `origin=task` rows sort before `origin=common` rows, then
by username. Deleting a common entry nulls `common_credential_id` on existing
snapshots while keeping those task rows. Deleting a task cascades all of its
task credential rows; common rows are installation-level and survive.

A user-declared initial task entry may omit its secret. It is stored with an
empty ciphertext and returned to agents as a create-account instruction; no
password is fabricated. Common entries require a secret.

## API and UI

All vault routes require the existing operator session; API keys are rejected.

- `POST /api/tasks` accepts an optional `credentials` array. The response
  contains task metadata and credential metadata only (`has_secret` is a
  boolean); plaintext secrets and ciphertext are never returned.
- `GET /api/tasks/{id}/credentials` returns read-only metadata only. There is
  no post-creation operator endpoint to add, edit, or delete task credentials.
- `GET /api/credentials/common` lists common metadata with bounded pagination,
  optional domain filter, and search.
- `PUT /api/credentials/common` creates/replaces a common credential, or
  updates one by `id`. On edit, a blank secret keeps the current ciphertext.
- `DELETE /api/credentials/common/{id}` removes a common entry for future
  tasks without deleting existing task snapshots.
- `POST /api/credentials/common/import-legacy` explicitly imports legacy
  `assets.auth` username/password entries into the common vault. There is no
  automatic backfill; the assets page labels legacy asset auth as `legacy`.

The UI adds a top-level **Credentials** page (**Add credential**, edit, delete,
search, pagination, and **Import legacy auth**) and a read-only **Credentials**
tab on task detail. The create-task sheet has optional repeatable credential
rows with field-level validation and shows this exact notice above Description
and Goal:

> Do not put usernames, passwords, tokens, cookies, or other credentials in the task description or goal. Add them to the encrypted credential vault instead.

Secrets remain in component memory only and are cleared on close/success.
The MCP `create_task` tool accepts the same optional `credentials` array, shows
the same notice in its description and `description`/`goal` parameter docs, and
returns credential metadata only.

## Agent tools

- `save_task_credential(domain, username, password, auth_type?, note?)` is
  available only inside a task. It saves `origin=task, source=agent`, clears
  `common_credential_id`, and overrides any existing snapshot for that account.
- `list_task_credentials(domain)` is available only inside a task and returns
  this task's entries for the exact normalized domain, including decrypted
  secret payloads. It never reads the live common vault and never returns an
  unrelated domain. This is the only agent path that returns secret values.
- No agent tool can write the common vault.
- Planner/worker graph overviews include credential labels (domain, username,
  auth type, origin, source, has_secret) without plaintext secrets. Activity
  logs and tool-use/tool-result detail redact credential tool inputs and list
  outputs. The model transcript still contains secrets returned by
  `list_task_credentials`, so treat transcripts with the same sensitivity as
  the vault. The vault protects database dumps, backups, and replicas, not a
  running process or an authorized agent that requests a secret.

## Archive, restore and retention

Task archive snapshots include encrypted `task_credentials` rows and counts.
Live rows are removed in the same transaction that commits the archive-ready
state; archive failure preserves live rows and blocks deletion. Restoring a
task decrypts and re-encrypts every credential row into the restore
transaction (supporting a changed task AAD) and preserves the empty initial
instruction. Final retention deletion removes live and cold task credential
rows and the archive package; failure leaves the archive recoverable for the
existing retry flow. Common credentials are never included in task archives or
deleted with tasks.
