# ARTIFEX installation prompt for AI agents

Read this file when the user asks you to install, upgrade, deploy or update ARTIFEX.

Also read `AGENTS.md`, the **Installation** and **Updating** sections of `README.md`,
`docs/sandbox-execution.md`, and `docs/credential-vault.md` before acting. This file is
the agent workflow; do not guess commands, versions, or flags.

## Non-negotiable rules

- Never print, commit, or paste `.env`, passwords, API keys, tokens, private keys,
  database DSNs, the credential-vault key, or unredacted operational output.
- Do not install Docker, change OS packages, edit firewall/NAT, or expose a public
  port without explicit operator approval.
- Deploy an exact git ref (branch, tag, or commit) or an exact image digest. Never
  deploy `latest`, a minor alias, or an assumed version. State the ref and the
  embedded `VERSION` you will build before running it.
- Change only the `artifex` service. Do not recreate or reconfigure PostgreSQL,
  host networking, or unrelated services unless separately approved.
- Back up PostgreSQL, `./data` (including `<dataDir>/keys/secret.key`), and
  `./skills` before an upgrade.
- Preserve the credential-vault key. Losing the only copy makes encrypted vault
  credentials unrecoverable; never regenerate or overwrite the key over encrypted
  live or archived rows.
- This tree has no in-app updater: `/api/update/*` routes, the settings update card
  and `update.sh` were removed. Updates are a rebuild/redeploy followed by a restart
  under `start.sh` / `start.bat`. Do not look for or call update endpoints.
- Verify the running version, `/api/health`, and `/api/ready` before reporting
  success.
- If a prerequisite is missing or a command would be destructive, stop and report it.

## 1. Intake — ask only for missing information

Collect:

1. Target host and whether ARTIFEX is already installed there.
2. Install path: source Docker build (default for a branch or commit), published
   GHCR image (tagged `main` releases only; see Option B), interactive `./install.sh`,
   or local binary build.
3. Exact git ref (branch/tag/commit) or image digest, and the `VERSION` string to
   embed. If the user says "latest", resolve the newest immutable release tag and
   confirm it before deploying.
4. Whether Docker and the Compose plugin are already installed.
5. LLM provider and endpoint. Ask for the provider name and base URL, never the key
   in chat; the operator enters secrets directly.
6. Expected URL, TLS/reverse-proxy boundary, and whether the UI may be public.
7. Whether nested-Podman containment is required.
8. Whether the encrypted credential vault should be enabled
   (`credential_vault_enabled`) and where its key comes from (`ARTIFEX_SECRET_KEY`
   or `<dataDir>/keys/secret.key`).
9. Approval to install OS/Docker prerequisites, if they are missing.

Do not ask for information you can determine safely from the host.

## 2. Preflight — inspect before changing anything

Run read-only checks:

```bash
uname -a
cat /etc/os-release 2>/dev/null || true
docker --version
docker compose version
git --version
df -h .
free -h 2>/dev/null || true
ss -ltnp 2>/dev/null | grep -E ':(8787|8788)\b' || true
```

If an installation already exists, inspect it read-only:

```bash
docker compose ps
docker inspect --format '{{.Config.Image}}' artifex 2>/dev/null || true
curl -fsS http://127.0.0.1:8787/api/health || true
```

Stop and report if:

- Docker/Compose is missing and the user has not approved installing it.
- Port `8787` or `8788` is occupied by an unrelated service.
- An existing deployment would be replaced without a backup and rollback target
  (record the current image ID/ref and tag it before replacing).
- The requested ref/version/digest is missing or ambiguous.

## 3. Install — choose the approved path

### Option A — build from source (default for a branch or commit)

Prerequisites: Docker with Compose, PostgreSQL (the bundled Compose service uses
`postgres:16-alpine`), and for local builds Go 1.27.3+ (`go.mod`) plus Node.js/npm
for the static frontend.

```bash
REF="<branch-or-tag-or-commit>"
VERSION="<VERSION>"
git clone https://github.com/sebastianmkk/ARTIFEX.git
cd ARTIFEX
git fetch --all --tags
git checkout "$REF"
cp .env.example .env
# Operator sets POSTGRES_PASSWORD (required) and any LLM configuration in .env.
docker build --network=host \
  --build-arg "VERSION=${VERSION}" \
  -t artifex:local .
docker compose up -d --no-build
```

- `--network=host` is required when the host reaches package registries through a
  VPN/tunnel: BuildKit's bridge can time out on go modules and npm. Do not substitute
  `docker compose up -d --build` on such a host.
- This branch has no checked-out `VERSION` file and its `Dockerfile` defaults
  `VERSION=2.3.0`; pass `--build-arg VERSION=<VERSION>` so `/api/health` reports
  the intended build. (Tags on `main` carry a `VERSION` file the Dockerfile falls
  back to.)
- The GitHub repository is `sebastianmkk/ARTIFEX`; the Go module path on this
  branch is still `github.com/sebastian93921/artifex`.
- The Compose app uses `network_mode: host` and listens on `:8787` (UI/API) and
  `:8788` (traffic proxy); Postgres is published on `127.0.0.1:5432` only.
  Override `ARTIFEX_BIND_ADDR` / `ARTIFEX_PROXY_ADDR` in `.env` when needed.

### Option B — published GHCR image (tagged `main` releases only)

The `v<version>` release tags on `main` (`v2.3.2` and later) are built and pushed by
`.github/workflows/release.yml` to `ghcr.io/sebastianmkk/artifex`. This branch
checkout predates that workflow, so a feature-branch or arbitrary commit build must
use Option A.

```bash
VERSION="<VERSION>"   # an exact release, for example 2.3.4
git clone https://github.com/sebastianmkk/ARTIFEX.git
cd ARTIFEX
git checkout "v${VERSION}"
cp .env.example .env
# Operator sets POSTGRES_PASSWORD and optional LLM configuration in .env.

docker pull "ghcr.io/sebastianmkk/artifex:${VERSION}"
docker tag "ghcr.io/sebastianmkk/artifex:${VERSION}" artifex:local
docker compose up -d --no-build
```

For a digest-pinned deployment, pull `ghcr.io/sebastianmkk/artifex@sha256:<index-digest>`
and tag it `artifex:local` instead. The tags published for a release are
`:<version>`, `:<major>.<minor>` and `:latest` (the aliases move only when a release
tag is pushed; a manual workflow dispatch publishes the immutable version tag only).

### Option C — interactive installer

Run only when the user approves its prompts:

```bash
git clone https://github.com/sebastianmkk/ARTIFEX.git
cd ARTIFEX
./install.sh
```

The script asks **1) all-in-Docker** or **2) local build-and-run**:
- **1** ensures Docker/Docker Compose (offering `curl -fsSL https://get.docker.com | sh`
  if missing), creates `.env` from `.env.example` when absent (prompts for the
  Postgres password, empty = random, and an optional `ANTHROPIC_API_KEY`), then runs
  `docker build --network=host -t artifex:local .` and `docker compose up -d`. It
  does not pass `--build-arg VERSION`, so `/api/health` reports the Dockerfile
  default (`2.3.0`); rebuild with `--build-arg VERSION=<VERSION>` if the reported
  version must be exact.
- **2** prompts for an existing PostgreSQL or starts a Docker `postgres:16-alpine`
  container, writes `config.json`, requires Go, builds the static frontend with
  `npm ci && npm run build:static` when npm is available (otherwise builds the
  backend without the embedded UI), produces `./artifex`, and runs `./start.sh`.

Answers are read from stdin with `read`; an empty line accepts the prompt's
default, and EOF before the last prompt exits the script under `set -e`.

### Option D — local binary (no app container; still needs PostgreSQL)

```bash
REF="<branch-or-tag-or-commit>"
VERSION="<VERSION>"
git clone https://github.com/sebastianmkk/ARTIFEX.git
cd ARTIFEX
git checkout "$REF"
# Configure PostgreSQL via config.json or ARTIFEX_PG_DSN (see README Configuration).
cd web && npm ci && npm run build:static && cd ..
mkdir -p server/webui/dist
cp -R web/out/. server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -trimpath \
  -ldflags "-s -w -X main.version=${VERSION}" -o artifex ./cmd/artifex
./start.sh
```

Once running, open `http://localhost:8787`; the first visit lands on `/setup` to
set the admin password (username `ARTIFEX`). Release archives can be produced with
`./build.sh --release` (outputs `dist/artifex-<version>-<os>-<arch>.zip` and
`dist/SHA256SUMS`; see section 8).

## 4. Verify the installation

```bash
docker compose ps
curl -fsS http://127.0.0.1:8787/api/health
curl -fsS http://127.0.0.1:8787/api/ready
docker compose logs --tail=200 artifex
```

`/api/health` returns `{"ok":true,"service":"artifex","version":"<build>"}` and
`/api/ready` returns `{"ready":true}` with HTTP 200 (or `{"ready":false}` with HTTP
503 when PostgreSQL is unreachable). Confirm the health response reports the
expected version. Open `http://127.0.0.1:8787` and complete the initial admin setup.
Do not expose the UI or traffic proxy publicly without an authentication and
reverse-proxy boundary (disable proxy buffering for SSE; see README).

## 5. Encrypted credential vault (when requested)

- `credential_vault_enabled` defaults to off. Enable it in **System settings** or
  `PUT /api/settings {"credential_vault_enabled": true}` with the operator JWT
  (vault routes reject API keys). Enabling does not create credentials, alter tasks,
  or start execution.
- At startup (even while the flag is off) the server resolves the key from
  `ARTIFEX_SECRET_KEY` (base64 or hex 32-byte) or `<dataDir>/keys/secret.key`
  (base64). If neither exists and there are no encrypted live rows and no retained
  archived encrypted rows, it generates a random 32-byte key at
  `<dataDir>/keys/secret.key` (host `./data/keys/secret.key` in Compose; directory
  mode `0700`, file `0600`, single link). If encrypted rows exist, provide the
  matching key; startup fails closed when the key is missing, corrupt, permissioned
  incorrectly, or cannot decrypt every live/archived row.
- Never print the key or place it in task descriptions, goals, chat, logs, or git.
  Back it up with `<dataDir>`. There is no master-key rotation in v1;
  `ARTIFEX_SECRET_KEY_OLD` is not read. Archived packages retain their ciphertext
  and require the same key for inventory and restore.

## 6. Coding-agent adapter (stdio MCP)

For a source checkout, install the adapter dependencies once:

```bash
cd adapters/agent
npm ci
```

Then register the stdio MCP server with the coding agent per
`adapters/agent/README.md` (Claude Code: `claude mcp add --transport stdio artifex
-- node /absolute/path/artifex/adapters/agent/src/mcp.js`; Codex likewise; Pi uses
`pi -e /absolute/path/artifex/adapters/agent/pi-extension.js`). Set `ARTIFEX_URL`
(HTTPS or loopback HTTP origin), `ARTIFEX_PASSWORD` or `ARTIFEX_TOKEN`, and
`ARTIFEX_ALLOW_WRITES=true` when task creation/control is needed. Secrets stay in
the client's environment, never in chat.

## 7. Upgrade an existing installation

Back up first:

```bash
mkdir -p backups
docker compose exec -T postgres \
  sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' \
  > "backups/artifex-$(date +%Y%m%d-%H%M%S).sql"
```

Also preserve `./data` (including `<dataDir>/keys/secret.key`), `./skills`, and record
a rollback target:

```bash
docker image inspect artifex:local --format '{{.Id}}' || true
# Or tag the current image before replacing it:
# docker tag artifex:local "artifex:rollback-$(date +%Y%m%d%H%M%S)"
```

Then deploy the exact new ref. For a branch or commit (this branch predates the GHCR
release workflow), rebuild from source:

```bash
REF="<new-ref>"
VERSION="<new-version>"
git fetch --all --tags
git checkout "$REF"
docker build --network=host \
  --build-arg "VERSION=${VERSION}" \
  -t artifex:local .
docker compose up -d --no-build artifex
curl -fsS http://127.0.0.1:8787/api/health
curl -fsS http://127.0.0.1:8787/api/ready
```

For a tagged `main` release (`v2.3.2`+), replace the build step with:
`docker pull "ghcr.io/sebastianmkk/artifex:${VERSION}"`, tag it `artifex:local`,
then `docker compose up -d --no-build artifex`.

- Database schema migration runs automatically and idempotently on start
  (`schema.sql`); back up before upgrading.
- Change only the `artifex` service; do not recreate PostgreSQL or unrelated
  services.
- Keep the same credential-vault key across upgrades. `ARTIFEX_SECRET_KEY_OLD` is
  not read in this release; restore from the backup if the key was lost.
- After the upgrade, re-check the vault flag (`credential_vault_enabled`) and
  startup logs for key/schema errors before reporting success.

## 8. Supervisor, self-update and release archive mechanics

- Always start the program through `./start.sh` (Unix) or `start.bat` (Windows),
  not `./artifex` directly. The supervisor forwards termination signals and uses
  the child exit code: `0` stops, `75` restarts immediately (the update/rollback
  hand-off), any other code restarts with exponential backoff from 1 s to 60 s.
- On every start `cmd/artifex` calls `selfupdate.Bootstrap()` before opening stores
  or listening. If an `artifex.new` file sits next to the executable, the bootstrap
  verifies it against `artifex.new.sha256` (hex SHA-256 of the staged executable;
  Windows uses the `.exe` names), runs `artifex.new -h` as a 30 s smoke test, backs
  up the current binary to `artifex.old`, swaps the new one in, writes
  `artifex.upgrade.json` and exits `75` so the supervisor relaunches it. Invalid
  staging is discarded and the current version keeps running. After replacement,
  each start increments the marker attempt count; more than three counted starts
  that fail to stabilise trigger automatic rollback to `artifex.old` on the next
  boot, keeping the failed binary as `artifex.failed`. `selfupdate.SettleDelay` is
  30 s of stable operation, after which the marker is cleared as a confirmed
  upgrade.
- Nothing in this build downloads or stages a release: `selfupdate.FetchLatest` and
  `selfupdate.Stage` have no callers, the `/api/update/*` routes and settings update
  card were removed, and `update.sh` does not exist. Update by rebuilding/replacing
  as in section 7 (or, for a tagged `main` release, pulling the GHCR image).
- `./build.sh --release` builds local release archives. It builds and embeds the
  frontend, strips debug info with the Go linker, and builds Linux amd64/arm64,
  macOS amd64/arm64 and Windows amd64 by default (override with
  `ARTIFEX_TARGETS=linux/amd64,windows/amd64`). Output is
  `dist/artifex-<version>-<os>-<arch>.zip` plus `dist/SHA256SUMS`. The version comes
  from `ARTIFEX_BUILD_VERSION` or `git describe --tags --always --dirty` (a leading
  `v` is stripped). Each archive contains `artifex` (`.exe` on Windows),
  `start.sh` (`start.bat` on Windows), `skills/`, `config.example.json`,
  `README.md`, `LICENSE`, `CHANGELOG.md`, `docs/` and the `adapters/agent/` sources.
  UPX is off by default; pass `--upx` only after confirming compatibility.
- To deploy a locally built archive: stop the running supervisor, unpack it, keep
  the existing `config.json`, `data/` and `skills/` (merge skills/extras as needed),
  replace the binary and start script, then start with `./start.sh` / `start.bat`.
  Never copy a file to `artifex.new` by hand unless it is a real build with a
  matching `artifex.new.sha256`; an invalid staged file is discarded on next start.

## 9. Rollback

Retag the previously verified image (or rebuild the previous ref) and recreate
only the app:

```bash
docker tag <previous-image-id-or-tag> artifex:local
docker compose up -d --no-build artifex
curl -fsS http://127.0.0.1:8787/api/health
curl -fsS http://127.0.0.1:8787/api/ready
```

Application rollback does not undo database migrations. Do not restore a database
backup or delete volumes without reviewing migration impact and obtaining operator
approval. Disabling `credential_vault_enabled` preserves vault tables and key
material; it does not delete data.

## 10. Nested-Podman containment

Containment is enabled by default (`ARTIFEX_SANDBOX_EXEC=podman`). The base
`docker-compose.yml` deliberately grants the app container `SYS_ADMIN`, `NET_ADMIN`,
`/dev/fuse`, `/dev/net/tun`, a writable cgroup mount, host cgroup namespace,
unconfined seccomp/AppArmor/system paths, and unlimited `memlock`. Do not remove
these settings when containment is required. `docker-compose.sandbox.yml` is only
an optional compatibility selector.

The runtime **Podman containment** toggle cannot add missing privileges to an
already-running container. Sandbox startup failures fall back to host execution and
remove containment for that run (`[sandbox] ... falling back to host execution`). To
opt out explicitly, set `ARTIFEX_SANDBOX_EXEC=host` or disable **Podman containment**
in System settings. See `docs/sandbox-execution.md`.

## 11. Troubleshooting

- **Build timeouts or module fetch failures** — use `docker build --network=host`;
  BuildKit's default bridge can time out via VPN/tunnel.
- **`/api/health` reports `2.3.0` unexpectedly** — the branch Dockerfile's default
  `VERSION` was used; rebuild with `--build-arg VERSION=<VERSION>`.
- **Frontend build** — run `npm run build:static` (the shipped static export), not
  `npm run build`.
- **Port already in use** — identify the listener; do not kill an unrelated
  service.
- **Health/readiness fails** — inspect `docker compose logs --tail=200 artifex`
  and the database connection; do not report success.
- **Vault startup fails closed** — the key is missing, corrupt, permissioned
  incorrectly, or cannot decrypt live/archived rows. Restore the original key
  (`ARTIFEX_SECRET_KEY` or `<dataDir>/keys/secret.key`, dir `0700`/file `0600`,
  single link) before restarting; never generate a new key over encrypted rows.
- **Sandbox falls back to host execution** — report the `[sandbox]` log line and
  review nested-Podman privileges/CNI with the operator.
- **MCP adapter fails** — run `cd adapters/agent && npm ci`; confirm
  `ARTIFEX_URL` is an HTTPS or loopback HTTP origin without a path.

## 12. Final report template

Report:

- Installation path and exact ref/version/digest
- Host and URL
- Files/services created or changed
- Health and readiness results
- Whether the coding-agent MCP adapter is available
- Credential vault enabled/disabled and key preserved (never print the key)
- Backup and rollback target, if upgrading
- Any approval-gated step not executed
- Any remaining operator action or residual risk

Do not claim success from a successful command alone. Success requires the verified
running version and health/readiness checks.
