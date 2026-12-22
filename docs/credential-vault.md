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
  `<dataDir>/keys/secret.key` (base64). The key directory must be mode `0700`
  and the key file mode `0600` with a single link; symlinked key
  directories/files and hard-link aliases are rejected. Before any key is
  generated, rotated or retired, every retained task archive package is
  inventoried through confined managed-root I/O: package checksum/size,
  manifest identity, manifest and database row counts, credential identities,
  and decryptability must reconcile. A random key is generated only when no
  live encrypted rows and no retained cold encrypted rows exist. If any
  encrypted row exists live or only inside archived packages, and the key is
  missing, corrupt or cannot decrypt every row, startup fails closed.

### Rotation and recovery runbook

1. Back up the database and the current key.
2. Generate a new 32-byte key and provide it as `ARTIFEX_SECRET_KEY`, with the
   previous key in `ARTIFEX_SECRET_KEY_OLD`.
3. Start ARTIFEX. Startup decrypts with active-then-previous and re-encrypts
   live rows and cold archive packages under the active key, then verifies
   every live and archived row decrypts with the active key. Rotation is
   resumable through a key-directory journal if interrupted; startup recovery
   is fenced by the archive-worker lock and skipped without writes while the
   feature flag is disabled or another worker holds the lock. Pending rotation
   journals remain readable/verified without mutating metadata. Rotation is
   refused while the feature flag is disabled.
4. Before removing `ARTIFEX_SECRET_KEY_OLD`, explicitly verify active-only
   decryptability of every live and archived row with only
   `ARTIFEX_SECRET_KEY` (`VerifyActiveKey`, or restart with old key unset and
   wait for verification success), and retain a backup of the rotated database.
   Startup success alone is not proof that every retained cold row decrypts
   under the active key. Never delete the only copy of the key while encrypted
   rows remain; key loss makes those credentials unrecoverable.
5. Rollback disables the feature flag; it does not drop tables, delete keys,
   rotate rows, mutate tasks, or start work. While disabled, restore refuses to
   write credential rows and leaves the package intact; final retention purge
   still removes the task's packed credentials. Restore works with the active
   key alone once rotation is complete.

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
  `assets.auth` username/password entries into the common vault. Existing
  conflicting `(domain, username)` entries are kept and reported unless the
  operator sends `{"replace":true}` from the confirmation dialog; there is no
  automatic backfill, and the assets page labels legacy asset auth as `legacy`.

The UI adds a top-level **Credentials** page (**Add credential**, edit, delete,
search, pagination, and **Import legacy auth** with explicit replace-choice
dialog) and a read-only **Credentials** tab on task detail. The create-task
sheet has optional repeatable credential rows with field-level validation and
shows this exact notice above Description and Goal:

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
  auth type, origin, source, has_secret) without plaintext secrets.
- Amended threat model: plaintext credentials are accepted in authorized
  task-scoped agent/LLM messages and their ordinary task records/archives
  (self-hosted or NDA-covered models). Process-global redaction and rewriting
  of stored task records/archives is intentionally not used. Vault tables
  stay encrypted; operator metadata APIs, create-task UI/MCP responses, public
  artifacts and unrelated tasks must not expose values. The vault protects
  database dumps, backups, and replicas for the vault tables, not a running
  process or an authorized agent that requests a secret.
- Oversized valid list results are split into bounded content blocks before the
  SDK output cap so they stay valid JSON without SDK spill/truncation. All
  credential-schema defaults, including composed-schema and root-object
  defaults, are rejected at storage, stripped at projection/runtime, and
  blocked in the tool editor; sensitive-parameter defaults remain blocked for
  other tools, while legitimate non-secret defaults are preserved.

## Archive, restore and retention

Task archive snapshots include encrypted `task_credentials` rows and counts;
archived credential ciphertexts are verified and rotated under the task AAD
like live rows. Archiving snapshots and serializes against agent saves in the
same transaction/lock order, so an acknowledged save is never lost to a
concurrent archive. Live rows are removed in the same transaction that commits
the archive-ready state; archive failure preserves live rows and blocks
deletion. Restoring a task decrypts and re-encrypts every credential row into
the restore transaction (supporting a changed task AAD and active-only keys)
and preserves the empty initial instruction. Final retention deletion stages
the package, commits metadata/live-row deletion with a cleanup callback, and
removes the staged package; filesystem removal or rollback failures leave the
archive in `delete_failed` so the retry flow can finish. Common credentials are
never included in task archives or deleted with tasks. The workspace API
protects the key directory/file and rejects symlink/hardlink aliases.
