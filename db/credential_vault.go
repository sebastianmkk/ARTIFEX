package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sebastian93921/artifex/locale"
	"github.com/sebastian93921/artifex/secretredact"
)

func recordCredentialAuditTx(tx *sql.Tx, action string, meta map[string]any) error {
	if meta == nil {
		meta = map[string]any{}
	}
	meta["action"] = action
	meta["at"] = time.Now().UTC().Format(time.RFC3339Nano)
	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO server_logs(level, tag, text) VALUES('info','credential-vault',$1)`, string(raw))
	return err
}

func registerSecretMap(secret map[string]string) {
	for _, value := range secret {
		if value != "" {
			secretredact.Register(value)
		}
	}
}

type TaskCredentialInput struct {
	Domain   string
	Username string
	AuthType string
	Password string
	Token    string
	Cookie   string
	Secret   string
	Note     string
}

type CommonCredentialInput struct {
	Domain   string
	Username string
	AuthType string
	Password string
	Token    string
	Cookie   string
	Secret   string
	Note     string
}

type CredentialMetadata struct {
	ID                 int64     `json:"id"`
	TaskID             int64     `json:"task_id,omitempty"`
	Domain             string    `json:"domain"`
	Username           string    `json:"username"`
	AuthType           string    `json:"auth_type"`
	Origin             string    `json:"origin,omitempty"`
	Source             string    `json:"source,omitempty"`
	HasSecret          bool      `json:"has_secret"`
	CommonCredentialID *int64    `json:"common_credential_id,omitempty"`
	Note               string    `json:"note,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type CommonCredentialPage struct {
	Items []CredentialMetadata `json:"items"`
	Total int                  `json:"total"`
	Page  int                  `json:"page"`
	Size  int                  `json:"size"`
}

type AgentCredential struct {
	ID            int64             `json:"id"`
	Domain        string            `json:"domain"`
	Username      string            `json:"username"`
	AuthType      string            `json:"auth_type"`
	Origin        string            `json:"origin"`
	Source        string            `json:"source"`
	HasSecret     bool              `json:"has_secret"`
	Note          string            `json:"note,omitempty"`
	Secret        map[string]string `json:"secret"`
	CreateAccount bool              `json:"create_account,omitempty"`
	Instruction   string            `json:"instruction,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

const emptyInitialCredentialInstruction = "No secret was stored for this account. Create it during the task, then save the generated credentials with save_task_credential."

type credentialFields struct {
	Domain   string
	Username string
	AuthType string
	Note     string
}

func normalizeCredentialFields(domain, username, authType, note string) (credentialFields, error) {
	d, err := normalizeCredentialDomain(domain)
	if err != nil {
		return credentialFields{}, err
	}
	u, err := normalizeCredentialUsername(username)
	if err != nil {
		return credentialFields{}, err
	}
	a, err := normalizeCredentialAuthType(authType)
	if err != nil {
		return credentialFields{}, err
	}
	n, err := normalizeCredentialNote(note)
	if err != nil {
		return credentialFields{}, err
	}
	return credentialFields{Domain: d, Username: u, AuthType: a, Note: n}, nil
}

type preparedTaskCredential struct {
	fields  credentialFields
	payload []byte
}

func prepareTaskCredentialInputs(inputs []TaskCredentialInput) ([]preparedTaskCredential, error) {
	if len(inputs) == 0 {
		return nil, nil
	}
	out := make([]preparedTaskCredential, 0, len(inputs))
	seen := make(map[string]bool, len(inputs))
	for _, in := range inputs {
		fields, err := normalizeCredentialFields(in.Domain, in.Username, in.AuthType, in.Note)
		if err != nil {
			return nil, err
		}
		key := fields.Domain + "\x00" + fields.Username
		if seen[key] {
			return nil, locale.Errorf("%w: duplicate credential for %s on %s", ErrCredentialInvalid, fields.Username, fields.Domain)
		}
		seen[key] = true
		payload, err := buildCredentialSecretPayload(in.Password, in.Token, in.Cookie, in.Secret)
		if err != nil {
			return nil, err
		}
		out = append(out, preparedTaskCredential{fields: fields, payload: payload})
	}
	return out, nil
}

func credentialVaultEnabledTx(tx *sql.Tx) (bool, error) {
	var value string
	err := tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, SettingCredentialVaultEnabled).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	value = strings.TrimSpace(value)
	return value == "true" || value == "1", nil
}

func insertInitialTaskCredentialsTx(tx *sql.Tx, v *CredentialVault, taskID int64, inputs []preparedTaskCredential) error {
	for _, in := range inputs {
		var ciphertext any
		if len(in.payload) > 0 {
			sealed, err := v.keys.seal(taskCredentialAAD(taskID, in.fields.Domain, in.fields.Username), in.payload)
			if err != nil {
				return err
			}
			ciphertext = sealed
		}
		if _, err := tx.Exec(`
INSERT INTO task_credentials(task_id, domain, username, auth_type, secret_ciphertext, origin, source, common_credential_id, note)
VALUES ($1,$2,$3,$4,$5,'task','user',NULL,NULLIF($6,''))`,
			taskID, in.fields.Domain, in.fields.Username, in.fields.AuthType, ciphertext, in.fields.Note); err != nil {
			return err
		}
	}
	return nil
}

type commonSnapshotRow struct {
	id, domain, username, authType, ciphertext, note string
}

func readCommonSnapshotRows(rows credentialRows) ([]commonSnapshotRow, error) {
	var common []commonSnapshotRow
	for rows.Next() {
		var r commonSnapshotRow
		if err := rows.Scan(&r.id, &r.domain, &r.username, &r.authType, &r.ciphertext, &r.note); err != nil {
			rows.Close()
			return nil, err
		}
		common = append(common, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return common, nil
}

func snapshotCommonCredentialsTx(tx *sql.Tx, v *CredentialVault, taskID int64) error {
	rows, err := tx.Query(`SELECT id::text, domain, username, auth_type, secret_ciphertext, COALESCE(note,'') FROM common_credentials ORDER BY id`)
	if err != nil {
		return err
	}
	common, err := readCommonSnapshotRows(rows)
	if err != nil {
		return err
	}
	if len(common) == 0 {
		return nil
	}
	if v == nil || v.keys == nil {
		return ErrCredentialVaultKey
	}
	for _, r := range common {
		plaintext, err := v.keys.open(commonCredentialAAD(r.domain, r.username), r.ciphertext)
		if err != nil {
			return err
		}
		var secret map[string]string
		if json.Unmarshal(plaintext, &secret) == nil {
			registerSecretMap(secret)
		}
		sealed, err := v.keys.seal(taskCredentialAAD(taskID, r.domain, r.username), plaintext)
		if err != nil {
			return err
		}
		commonID, err := strconv.ParseInt(r.id, 10, 64)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`
INSERT INTO task_credentials(task_id, domain, username, auth_type, secret_ciphertext, origin, source, common_credential_id, note)
VALUES ($1,$2,$3,$4,$5,'common','user',$6,NULLIF($7,''))
ON CONFLICT (task_id, domain, username) DO NOTHING`,
			taskID, r.domain, r.username, r.authType, sealed, commonID, r.note); err != nil {
			return err
		}
	}
	return nil
}

func scanCredentialMetadata(sc interface{ Scan(...any) error }, withTask bool) (*CredentialMetadata, error) {
	var m CredentialMetadata
	var commonID sql.NullInt64
	if withTask {
		if err := sc.Scan(&m.ID, &m.TaskID, &m.Domain, &m.Username, &m.AuthType, &m.Origin, &m.Source, &m.HasSecret, &commonID, &m.Note, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
	} else {
		if err := sc.Scan(&m.ID, &m.Domain, &m.Username, &m.AuthType, &m.HasSecret, &m.Note, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
		m.Origin = ""
		m.Source = ""
	}
	if commonID.Valid {
		id := commonID.Int64
		m.CommonCredentialID = &id
	}
	return &m, nil
}

const taskCredentialMetaCols = `id, task_id, domain, username, auth_type, origin, source,
CASE WHEN secret_ciphertext IS NOT NULL AND secret_ciphertext <> '' THEN true ELSE false END,
common_credential_id, COALESCE(note,''), created_at, updated_at`

const commonCredentialMetaCols = `id, domain, username, auth_type, true, COALESCE(note,''), created_at, updated_at`

func (v *CredentialVault) ListTaskCredentialMetadata(ctx context.Context, taskID int64, domain string) ([]CredentialMetadata, error) {
	if err := v.requireEnabled(); err != nil {
		return nil, err
	}
	var domainFilter string
	if strings.TrimSpace(domain) != "" {
		normalized, err := normalizeCredentialDomain(domain)
		if err != nil {
			return nil, err
		}
		domainFilter = normalized
	}
	rows, err := v.db.QueryContext(ctx, `SELECT `+taskCredentialMetaCols+`
FROM task_credentials WHERE task_id=$1 AND ($2='' OR domain=$2)
ORDER BY CASE origin WHEN 'task' THEN 0 ELSE 1 END, username, id`, taskID, domainFilter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CredentialMetadata{}
	for rows.Next() {
		m, err := scanCredentialMetadata(rows, true)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

func (v *CredentialVault) ListTaskCredentialsForAgent(ctx context.Context, taskID int64, domain string) ([]AgentCredential, error) {
	if err := v.requireEnabled(); err != nil {
		return nil, err
	}
	if taskID <= 0 {
		return nil, ErrCredentialTaskMissing
	}
	normalized, err := normalizeCredentialDomain(domain)
	if err != nil {
		return nil, err
	}
	rows, err := v.db.QueryContext(ctx, `SELECT id, task_id, domain, username, auth_type, origin, source,
COALESCE(secret_ciphertext,''), COALESCE(note,''), created_at, updated_at
FROM task_credentials WHERE task_id=$1 AND domain=$2
ORDER BY CASE origin WHEN 'task' THEN 0 ELSE 1 END, username, id`, taskID, normalized)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentCredential{}
	for rows.Next() {
		var id, tid int64
		var d, u, authType, origin, source, envelope, note string
		var createdAt, updatedAt time.Time
		if err := rows.Scan(&id, &tid, &d, &u, &authType, &origin, &source, &envelope, &note, &createdAt, &updatedAt); err != nil {
			return nil, err
		}
		entry := AgentCredential{
			ID: id, Domain: d, Username: u, AuthType: authType, Origin: origin, Source: source,
			HasSecret: envelope != "", Note: note, Secret: map[string]string{}, CreatedAt: createdAt, UpdatedAt: updatedAt,
		}
		if envelope != "" {
			plaintext, err := v.keys.open(taskCredentialAAD(tid, d, u), envelope)
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(plaintext, &entry.Secret); err != nil {
				return nil, ErrCredentialKeyMismatch
			}
			registerSecretMap(entry.Secret)
		} else if origin == "task" && source == "user" {
			entry.CreateAccount = true
			entry.Instruction = emptyInitialCredentialInstruction
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}

func (v *CredentialVault) ListCommonCredentialMetadata(ctx context.Context, domainFilter, q string, page, size int) (CommonCredentialPage, error) {
	if err := v.requireEnabled(); err != nil {
		return CommonCredentialPage{}, err
	}
	if page < 1 {
		page = 1
	}
	if size <= 0 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	domainFilter = strings.TrimSpace(domainFilter)
	if domainFilter != "" {
		normalized, err := normalizeCredentialDomain(domainFilter)
		if err != nil {
			return CommonCredentialPage{}, err
		}
		domainFilter = normalized
	}
	q = strings.TrimSpace(q)
	out := CommonCredentialPage{Items: []CredentialMetadata{}, Page: page, Size: size}
	tx, err := v.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM common_credentials
WHERE ($1='' OR domain=$1) AND ($2='' OR domain ILIKE '%'||$2||'%' OR username ILIKE '%'||$2||'%')`, domainFilter, q).Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+commonCredentialMetaCols+` FROM common_credentials
WHERE ($1='' OR domain=$1) AND ($2='' OR domain ILIKE '%'||$2||'%' OR username ILIKE '%'||$2||'%')
ORDER BY domain, username, id LIMIT $3 OFFSET $4`, domainFilter, q, size, (page-1)*size)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		m, err := scanCredentialMetadata(rows, false)
		if err != nil {
			rows.Close()
			return out, err
		}
		m.Origin = "common"
		out.Items = append(out.Items, *m)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	if err := rows.Close(); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	return out, nil
}

func (v *CredentialVault) UpsertCommonCredential(ctx context.Context, in CommonCredentialInput) (*CredentialMetadata, error) {
	if err := v.requireEnabled(); err != nil {
		return nil, err
	}
	fields, err := normalizeCredentialFields(in.Domain, in.Username, in.AuthType, in.Note)
	if err != nil {
		return nil, err
	}
	payload, err := buildCredentialSecretPayload(in.Password, in.Token, in.Cookie, in.Secret)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, locale.Errorf("%w: common credentials require a secret", ErrCredentialInvalid)
	}
	sealed, err := v.keys.seal(commonCredentialAAD(fields.Domain, fields.Username), payload)
	if err != nil {
		return nil, err
	}
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	m, err := scanCredentialMetadata(tx.QueryRowContext(ctx, `
INSERT INTO common_credentials(domain, username, auth_type, secret_ciphertext, note)
VALUES ($1,$2,$3,$4,NULLIF($5,''))
ON CONFLICT (domain, username) DO UPDATE
SET auth_type=EXCLUDED.auth_type, secret_ciphertext=EXCLUDED.secret_ciphertext, note=EXCLUDED.note
RETURNING `+commonCredentialMetaCols, fields.Domain, fields.Username, fields.AuthType, sealed, fields.Note), false)
	if err != nil {
		return nil, err
	}
	m.Origin = "common"
	if err := recordCredentialAuditTx(tx, "common_upsert", map[string]any{
		"credential_id": m.ID, "domain": m.Domain, "username": m.Username, "auth_type": m.AuthType, "has_secret": m.HasSecret,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return m, nil
}

func (v *CredentialVault) UpdateCommonCredential(ctx context.Context, id int64, in CommonCredentialInput) (*CredentialMetadata, error) {
	if err := v.requireEnabled(); err != nil {
		return nil, err
	}
	fields, err := normalizeCredentialFields(in.Domain, in.Username, in.AuthType, in.Note)
	if err != nil {
		return nil, err
	}
	payload, err := buildCredentialSecretPayload(in.Password, in.Token, in.Cookie, in.Secret)
	if err != nil {
		return nil, err
	}
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var oldDomain, oldUsername, oldCiphertext string
	err = tx.QueryRowContext(ctx, `SELECT domain, username, secret_ciphertext FROM common_credentials WHERE id=$1 FOR UPDATE`, id).
		Scan(&oldDomain, &oldUsername, &oldCiphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentialNotFound
	}
	if err != nil {
		return nil, err
	}
	ciphertext := oldCiphertext
	if len(payload) > 0 {
		sealed, err := v.keys.seal(commonCredentialAAD(fields.Domain, fields.Username), payload)
		if err != nil {
			return nil, err
		}
		ciphertext = sealed
	} else if fields.Domain != oldDomain || fields.Username != oldUsername {
		plaintext, err := v.keys.open(commonCredentialAAD(oldDomain, oldUsername), oldCiphertext)
		if err != nil {
			return nil, err
		}
		sealed, err := v.keys.seal(commonCredentialAAD(fields.Domain, fields.Username), plaintext)
		if err != nil {
			return nil, err
		}
		ciphertext = sealed
	}
	m, err := scanCredentialMetadata(tx.QueryRowContext(ctx, `
UPDATE common_credentials SET domain=$2, username=$3, auth_type=$4, secret_ciphertext=$5, note=NULLIF($6,'')
WHERE id=$1 RETURNING `+commonCredentialMetaCols, id, fields.Domain, fields.Username, fields.AuthType, ciphertext, fields.Note), false)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrCredentialConflict
		}
		return nil, err
	}
	m.Origin = "common"
	if err := recordCredentialAuditTx(tx, "common_update", map[string]any{
		"credential_id": m.ID, "domain": m.Domain, "username": m.Username, "auth_type": m.AuthType, "has_secret": m.HasSecret,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return m, nil
}

func (v *CredentialVault) DeleteCommonCredential(ctx context.Context, id int64) error {
	if err := v.requireEnabled(); err != nil {
		return err
	}
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var domain, username string
	err = tx.QueryRowContext(ctx, `DELETE FROM common_credentials WHERE id=$1 RETURNING domain, username`, id).Scan(&domain, &username)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCredentialNotFound
	}
	if err != nil {
		return err
	}
	if err := recordCredentialAuditTx(tx, "common_delete", map[string]any{
		"credential_id": id, "domain": domain, "username": username,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (v *CredentialVault) SaveTaskCredential(ctx context.Context, taskID int64, in TaskCredentialInput) (*CredentialMetadata, error) {
	if err := v.requireEnabled(); err != nil {
		return nil, err
	}
	if taskID <= 0 {
		return nil, ErrCredentialTaskMissing
	}
	fields, err := normalizeCredentialFields(in.Domain, in.Username, in.AuthType, in.Note)
	if err != nil {
		return nil, err
	}
	payload, err := buildCredentialSecretPayload(in.Password, in.Token, in.Cookie, in.Secret)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, locale.Errorf("%w: task credentials require a secret", ErrCredentialInvalid)
	}
	sealed, err := v.keys.seal(taskCredentialAAD(taskID, fields.Domain, fields.Username), payload)
	if err != nil {
		return nil, err
	}
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var archivedAt, deletedAt *time.Time
	err = tx.QueryRowContext(ctx, `SELECT archived_at, deleted_at FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&archivedAt, &deletedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentialTaskMissing
	}
	if err != nil {
		return nil, err
	}
	if archivedAt != nil || deletedAt != nil {
		return nil, ErrCredentialTaskMissing
	}
	var blocked bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_archives WHERE task_id=$1 AND state IN ('archive_queued','archiving','ready','restore_queued','restoring','restore_failed','delete_queued','deleting','delete_failed'))`, taskID).Scan(&blocked); err != nil {
		return nil, err
	}
	if blocked {
		return nil, ErrCredentialTaskMissing
	}
	m, err := scanCredentialMetadata(tx.QueryRowContext(ctx, `
INSERT INTO task_credentials(task_id, domain, username, auth_type, secret_ciphertext, origin, source, common_credential_id, note)
VALUES ($1,$2,$3,$4,$5,'task','agent',NULL,NULLIF($6,''))
ON CONFLICT (task_id, domain, username) DO UPDATE
SET auth_type=EXCLUDED.auth_type, secret_ciphertext=EXCLUDED.secret_ciphertext,
    origin='task', source='agent', common_credential_id=NULL, note=EXCLUDED.note
RETURNING `+taskCredentialMetaCols, taskID, fields.Domain, fields.Username, fields.AuthType, sealed, fields.Note), true)
	if err != nil {
		return nil, err
	}
	if err := recordCredentialAuditTx(tx, "task_agent_save", map[string]any{
		"task_id": taskID, "credential_id": m.ID, "domain": m.Domain, "username": m.Username, "auth_type": m.AuthType, "has_secret": m.HasSecret,
	}); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return m, nil
}

func restoreTaskCredentialsTx(tx *sql.Tx, vault *CredentialVault, targetTaskID int64, raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	rows, err := decodeArchiveRows(raw)
	if err != nil {
		return err
	}
	for _, row := range rows {
		oldTaskID, ok := jsonInt64(row["task_id"])
		if !ok || oldTaskID <= 0 {
			return locale.NewError("archived task credential has invalid task id")
		}
		domain, _ := row["domain"].(string)
		username, _ := row["username"].(string)
		authType, _ := row["auth_type"].(string)
		origin, _ := row["origin"].(string)
		source, _ := row["source"].(string)
		note, _ := row["note"].(string)
		ciphertext, _ := row["secret_ciphertext"].(string)
		norm, err := normalizeCredentialFields(domain, username, authType, note)
		if err != nil || norm.Domain != domain || norm.Username != username || norm.AuthType != authType || norm.Note != note {
			return locale.NewError("archived task credential metadata is invalid")
		}
		if (origin != "task" && origin != "common") || (source != "user" && source != "agent") {
			return locale.NewError("archived task credential metadata is invalid")
		}
		if origin == "common" && source != "user" {
			return locale.NewError("archived task credential metadata is invalid")
		}
		var stored any
		if ciphertext != "" {
			if vault == nil || vault.keys == nil {
				return ErrCredentialVaultKey
			}
			plaintext, err := vault.keys.open(taskCredentialAAD(oldTaskID, domain, username), ciphertext)
			if err != nil {
				return err
			}
			var secret map[string]string
			if json.Unmarshal(plaintext, &secret) != nil {
				return ErrCredentialKeyMismatch
			}
			registerSecretMap(secret)
			sealed, err := vault.keys.seal(taskCredentialAAD(targetTaskID, domain, username), plaintext)
			if err != nil {
				return err
			}
			stored = sealed
		} else if origin == "common" {
			return locale.NewError("archived common credential snapshot is missing its secret")
		}
		var commonID any
		if id, ok := jsonInt64(row["common_credential_id"]); ok && id > 0 {
			var exists bool
			if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM common_credentials WHERE id=$1)`, id).Scan(&exists); err != nil {
				return err
			}
			if exists {
				commonID = id
			}
		}
		createdAt, _ := row["created_at"].(string)
		updatedAt, _ := row["updated_at"].(string)
		if _, err := tx.Exec(`
INSERT INTO task_credentials(task_id, domain, username, auth_type, secret_ciphertext, origin, source, common_credential_id, note, created_at, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULLIF($9,''),COALESCE($10::timestamptz,now()),COALESCE($11::timestamptz,now()))`,
			targetTaskID, domain, username, authType, stored, origin, source, commonID, note,
			nilIfEmptyString(createdAt), nilIfEmptyString(updatedAt)); err != nil {
			return err
		}
	}
	return nil
}

type CredentialImportResult struct {
	Imported  int `json:"imported"`
	Skipped   int `json:"skipped"`
	Conflicts int `json:"conflicts"`
	Replaced  int `json:"replaced"`
}

type legacyAssetAuthRow struct{ domain, auth string }

func readLegacyAssetRows(rows credentialRows) ([]legacyAssetAuthRow, error) {
	var out []legacyAssetAuthRow
	for rows.Next() {
		var row legacyAssetAuthRow
		if err := rows.Scan(&row.domain, &row.auth); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return out, nil
}

// ImportLegacyAssetAuth is the explicit operator migration path from legacy
// assets.auth entries into the common vault. Nothing calls it automatically.
// Existing common accounts are skipped unless replace is explicitly true.
func (v *CredentialVault) ImportLegacyAssetAuth(ctx context.Context, replace ...bool) (CredentialImportResult, error) {
	var result CredentialImportResult
	if err := v.requireEnabled(); err != nil {
		return result, err
	}
	doReplace := len(replace) > 0 && replace[0]
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT COALESCE(domain,''), array_to_json(auth)::text FROM assets WHERE array_length(auth,1) IS NOT NULL ORDER BY id`)
	if err != nil {
		return result, err
	}
	assets, err := readLegacyAssetRows(rows)
	if err != nil {
		return result, err
	}
	for _, asset := range assets {
		var items []map[string]any
		if err := json.Unmarshal([]byte(asset.auth), &items); err != nil {
			result.Skipped++
			continue
		}
		for _, item := range items {
			str := func(key string) string {
				value, _ := item[key].(string)
				return value
			}
			username := str("username")
			domain := asset.domain
			authType := str("type")
			password, token, cookie, secret := str("password"), str("token"), str("cookie"), str("secret")
			if domain == "" || username == "" || (password == "" && token == "" && cookie == "" && secret == "") {
				result.Skipped++
				continue
			}
			fields, err := normalizeCredentialFields(domain, username, authType, "")
			if err != nil {
				result.Skipped++
				continue
			}
			payload, err := buildCredentialSecretPayload(password, token, cookie, secret)
			if err != nil || len(payload) == 0 {
				result.Skipped++
				continue
			}
			sealed, err := v.keys.seal(commonCredentialAAD(fields.Domain, fields.Username), payload)
			if err != nil {
				return result, err
			}
			var existingID int64
			err = tx.QueryRowContext(ctx, `SELECT id FROM common_credentials WHERE domain=$1 AND username=$2 FOR UPDATE`, fields.Domain, fields.Username).Scan(&existingID)
			switch {
			case err == nil:
				result.Conflicts++
				if !doReplace {
					result.Skipped++
					continue
				}
				if _, err := tx.ExecContext(ctx, `UPDATE common_credentials SET auth_type=$2, secret_ciphertext=$3 WHERE id=$1`, existingID, fields.AuthType, sealed); err != nil {
					return result, err
				}
				if err := recordCredentialAuditTx(tx, "legacy_import_replace", map[string]any{
					"credential_id": existingID, "domain": fields.Domain, "username": fields.Username, "auth_type": fields.AuthType,
				}); err != nil {
					return result, err
				}
				result.Replaced++
				result.Imported++
			case errors.Is(err, sql.ErrNoRows):
				var id int64
				if err := tx.QueryRowContext(ctx, `INSERT INTO common_credentials(domain, username, auth_type, secret_ciphertext)
VALUES ($1,$2,$3,$4) RETURNING id`, fields.Domain, fields.Username, fields.AuthType, sealed).Scan(&id); err != nil {
					return result, err
				}
				if err := recordCredentialAuditTx(tx, "legacy_import_create", map[string]any{
					"credential_id": id, "domain": fields.Domain, "username": fields.Username, "auth_type": fields.AuthType,
				}); err != nil {
					return result, err
				}
				result.Imported++
			default:
				return result, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return result, err
	}
	return result, nil
}
