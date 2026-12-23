# Encrypted Task and Common Credential Vaults

ARTIFEX can store credentials as encrypted `key / value / description` entries
in two PostgreSQL vaults:

- **Task vault** (`task_credentials`): credentials available only to one task.
  Initial operator-provided credentials are accepted only during task creation.
  Agents may save credentials they create or update while executing that task.
- **Common vault** (`common_credentials`): operator-managed installation-level
  credentials. Its current entries are snapshotted into every newly created
  task. Later common-vault edits do not modify existing task snapshots.

The feature is controlled by the `credential_vault_enabled` setting (default
off). While disabled, vault APIs and agent tools are unavailable and new tasks
make no vault writes; existing tables and key material are preserved. Enabling
the flag does not create credentials, modify tasks, or start execution.

## Encryption and keys

- AES-256-GCM from the Go standard library, 32-byte key, fresh 12-byte random
  nonce per value. Stored envelope: `enc:v1:<base64(nonce||ciphertext||tag)>`.
- Additional authenticated data binds each ciphertext to its vault and record
  identity: `task_credentials:v1:<task_id>:<key>` and
  `common_credentials:v1:<key>`. Common ciphertext is never copied into a task:
  snapshots decrypt and re-encrypt under the task AAD.
- Secret values are arbitrary valid UTF-8 strings (passwords, API keys, bearer
  tokens, cookies, SSH keys, JSON blobs, etc.) bounded to 32 KiB. Plaintext
  values are never stored in PostgreSQL.
- Key resolution order: `ARTIFEX_SECRET_KEY` (base64 or hex 32-byte key), then
  `<dataDir>/keys/secret.key` (base64). The key directory must be mode `0700`
  and the key file mode `0600` with a single link; symlinked key
  directories/files and hard-link aliases are rejected. Before any key is
  generated, every retained task archive package is inventoried through
  confined managed-root I/O: package checksum/size, manifest identity, manifest
  and database row counts, credential identities, and decryptability must
  reconcile. A random key is generated only when no live encrypted rows and no
  retained cold encrypted rows exist. If any encrypted row exists live or only
  inside archived packages, and the key is missing, corrupt or cannot decrypt
  every row, startup fails closed.

### Key use and deferred rotation

Version 1 uses one active installation key for live and archived vault data.

- No `ARTIFEX_SECRET_KEY_OLD`, live-key rotation, cold-archive re-encryption or
  rotation journals are implemented in this release. `ARTIFEX_SECRET_KEY_OLD`
  is not read; startup verifies every live and archived encrypted row with the
  single installation key and fails closed on a mismatch.
- Archives retain their original ciphertext and require the same installation
  key for inventory and restore. There is no startup path that rewrites
  packages or mutates archive checksums.
- Restoring to a different task ID still decrypts each row and re-encrypts it
  under the new task AAD; that is record ownership binding, not master-key
  rotation.
- Master-key rotation is deferred to a separate future design with its own
  migration and recovery plan. Never delete the only copy of the key while
  encrypted live or archived rows remain; key loss makes those credentials
  unrecoverable.
- Rollback disables the feature flag; it does not drop tables, delete keys,
  rotate rows, mutate tasks, or start work. While disabled, restore refuses to
  write credential rows and leaves the package intact; final retention purge
  still removes the task's packed credentials. Restore uses the same active
  installation key.

## Creation, snapshots and precedence

Task creation commits the task row, initial task credentials, and the current
common snapshot in one transaction. A failure during validation, encryption,
initial insert, or snapshot insert rolls back the whole task. When both an
initial task entry and a common entry share the same `key`, the initial task
entry wins and no duplicate key is created.

Credential metadata is bounded and normalized: `key` is trimmed (max 256
characters, no control/newline characters), `description` max 2000 characters
(no NUL byte), and `value` max 32 KiB UTF-8. `origin=task` rows sort before
`origin=common` rows, then by `key`. Deleting a common entry nulls
`common_credential_id` on existing snapshots while keeping those task rows.
Deleting a task cascades all of its task credential rows; common rows are
installation-level and survive.

A user-declared initial task entry may omit its `value`. It is stored with an
empty ciphertext and returned to agents with `needs_value: true` and an
instruction to create or populate it during the task; no value is fabricated.
Common entries require a non-empty `value`.

## API and UI

All vault routes require the existing operator session; API keys are rejected.

- `POST /api/tasks` accepts an optional `credentials` array of
  `{key, value?, description?}`. The response contains task metadata and
  credential metadata only (`has_value` is a boolean); plaintext values and
  ciphertext are never returned.
- `GET /api/tasks/{id}/credentials` returns read-only metadata only. There is
  no post-creation operator endpoint to add, edit, or delete task credentials.
- `GET /api/credentials/common` lists common metadata with bounded pagination
  and search (`q` matches `key` or `description`).
- `PUT /api/credentials/common` creates/replaces a common credential by `key`,
  or updates one by `id`. On edit, a blank `value` keeps the current ciphertext
  (re-encrypting under the new AAD if `key` changed).
- `DELETE /api/credentials/common/{id}` removes a common entry for future
  tasks without deleting existing task snapshots.

The UI adds a top-level **Credentials** page (**Add credential**, edit, delete,
search, pagination) and a read-only **Credentials** tab on task detail. The
create-task sheet has optional repeatable `key / value / description` rows with
field-level validation and shows this exact notice above Description and Goal:

> Do not put usernames, passwords, tokens, cookies, or other credentials in the task description or goal. Add them to the encrypted credential vault instead.

Values remain in component memory only and are cleared on close/success.
The MCP `create_task` tool accepts the same optional `credentials` array, shows
the same notice in its description and `description`/`goal` parameter docs, and
returns credential metadata only.

## Agent tools

- `save_task_credential(key, value, description?)` is available only inside a
  task. It saves `origin=task, source=agent`, clears `common_credential_id`,
  and overrides any existing snapshot for that key.
- `list_task_credentials()` is available only inside a task and returns
  metadata only (`key`, `description`, `origin`, `source`, `has_value`, plus
  `needs_value`/`instruction` for empty initial entries) — never secret values.
- `get_task_credential(key)` is available only inside a task and returns the
  single task credential for the exact normalized key, including its decrypted
  `value`. It never reads the live common vault and never returns an unrelated
  task's credential. This is the only agent path that returns secret values.
- No agent tool can write the common vault.
- Planner/worker graph overviews include credential labels (`key`,
  `description`, `origin`, `source`, `has_value`) without plaintext values.
- Amended threat model: plaintext credentials are accepted in authorized
  task-scoped agent/LLM messages and their ordinary task records/archives
  (self-hosted or NDA-covered models). Process-global redaction and rewriting
  of stored task records/archives is intentionally not used. Vault tables
  stay encrypted; operator metadata APIs, create-task UI/MCP responses, public
  artifacts and unrelated tasks must not expose values. The vault protects
  database dumps, backups, and replicas for the vault tables, not a running
  process or an authorized agent that requests a secret.
- Oversized valid results are split into bounded content blocks before the
  SDK output cap so they stay valid JSON without SDK spill/truncation. All
  credential-schema defaults, including composed-schema and root-object
  defaults, are rejected at storage, stripped at projection/runtime, and
  blocked in the tool editor; sensitive-parameter defaults remain blocked for
  other tools, while legitimate non-secret defaults are preserved.

## Archive, restore and retention

Task archive snapshots include encrypted `task_credentials` rows and counts;
archived credential ciphertexts remain encrypted under the installation key and
must verify and decrypt under the task AAD. Archiving snapshots and serializes
against agent saves in the same transaction/lock order, so an acknowledged save
is never lost to a concurrent archive. Live rows are removed in the same
transaction that commits the archive-ready state; archive failure preserves
live rows and blocks deletion. Restoring a task decrypts and re-encrypts every
credential row into the restore transaction with the same installation key
under the restored task AAD (including a changed task ID) and preserves the
empty initial instruction. Final retention deletion stages the package, commits
metadata/live-row deletion with a cleanup callback, and removes the staged
package; filesystem removal or rollback failures leave the archive in
`delete_failed` so the retry flow can finish. Common credentials are never
included in task archives or deleted with tasks. The workspace API protects the
key directory/file and rejects symlink/hardlink aliases.
