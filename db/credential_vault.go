package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/sebastian93921/artifex/locale"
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

type TaskCredentialInput struct {
	Key         string
	Value       string
	Description string
}

type CommonCredentialInput struct {
	Key         string
	Value       string
	Description string
}

type CredentialMetadata struct {
	ID                 int64     `json:"id"`
	TaskID             int64     `json:"task_id,omitempty"`
	Key                string    `json:"key"`
	Description        string    `json:"description,omitempty"`
	Origin             string    `json:"origin,omitempty"`
	Source             string    `json:"source,omitempty"`
	HasValue           bool      `json:"has_value"`
	CommonCredentialID *int64    `json:"common_credential_id,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

type CommonCredentialPage struct {
	Items []CredentialMetadata `json:"items"`
	Total int                  `json:"total"`
	Page  int                  `json:"page"`
	Size  int                  `json:"size"`
}

type AgentCredentialMetadata struct {
	ID          int64     `json:"id"`
	Key         string    `json:"key"`
	Description string    `json:"description,omitempty"`
	Origin      string    `json:"origin"`
	Source      string    `json:"source"`
	HasValue    bool      `json:"has_value"`
	NeedsValue  bool      `json:"needs_value,omitempty"`
	Instruction string    `json:"instruction,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type AgentCredential struct {
	ID          int64     `json:"id"`
	Key         string    `json:"key"`
	Description string    `json:"description,omitempty"`
	Origin      string    `json:"origin"`
	Source      string    `json:"source"`
	HasValue    bool      `json:"has_value"`
	Value       string    `json:"value,omitempty"`
	NeedsValue  bool      `json:"needs_value,omitempty"`
	Instruction string    `json:"instruction,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

const emptyInitialCredentialInstruction = "No value was stored for this credential. Create or obtain it during the task, then save it with save_task_credential."

type credentialFields struct {
	Key         string
	Description string
}

func normalizeCredentialFields(key, description string) (credentialFields, error) {
	k, err := normalizeCredentialKey(key)
	if err != nil {
		return credentialFields{}, err
	}
	d, err := normalizeCredentialDescription(description)
	if err != nil {
		return credentialFields{}, err
	}
	return credentialFields{Key: k, Description: d}, nil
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
		fields, err := normalizeCredentialFields(in.Key, in.Description)
		if err != nil {
			return nil, err
		}
		if seen[fields.Key] {
			return nil, locale.Errorf("%w: duplicate credential key %s", ErrCredentialInvalid, fields.Key)
		}
		seen[fields.Key] = true
		payload, err := buildCredentialValuePayload(in.Value)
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
			sealed, err := v.keys.seal(taskCredentialAAD(taskID, in.fields.Key), in.payload)
			if err != nil {
				return err
			}
			ciphertext = sealed
		}
		if _, err := tx.Exec(`
INSERT INTO task_credentials(task_id, key, secret_ciphertext, origin, source, common_credential_id, description)
VALUES ($1,$2,$3,'task','user',NULL,NULLIF($4,''))`,
			taskID, in.fields.Key, ciphertext, in.fields.Description); err != nil {
			return err
		}
	}
	return nil
}

type commonSnapshotRow struct {
	id, key, ciphertext, description string
}

func readCommonSnapshotRows(rows credentialRows) ([]commonSnapshotRow, error) {
	var common []commonSnapshotRow
	for rows.Next() {
		var r commonSnapshotRow
		if err := rows.Scan(&r.id, &r.key, &r.ciphertext, &r.description); err != nil {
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
	rows, err := tx.Query(`SELECT id::text, key, secret_ciphertext, COALESCE(description,'') FROM common_credentials ORDER BY id`)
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
		plaintext, err := v.keys.open(commonCredentialAAD(r.key), r.ciphertext)
		if err != nil {
			return err
		}
		if len(plaintext) == 0 || len(plaintext) > CredentialValueMax || !utf8.Valid(plaintext) {
			return ErrCredentialKeyMismatch
		}
		sealed, err := v.keys.seal(taskCredentialAAD(taskID, r.key), plaintext)
		if err != nil {
			return err
		}
		commonID, err := strconv.ParseInt(r.id, 10, 64)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`
INSERT INTO task_credentials(task_id, key, secret_ciphertext, origin, source, common_credential_id, description)
VALUES ($1,$2,$3,'common','user',$4,NULLIF($5,''))
ON CONFLICT (task_id, key) DO NOTHING`,
			taskID, r.key, sealed, commonID, r.description); err != nil {
			return err
		}
	}
	return nil
}

func scanCredentialMetadata(sc interface{ Scan(...any) error }, withTask bool) (*CredentialMetadata, error) {
	var m CredentialMetadata
	var commonID sql.NullInt64
	if withTask {
		if err := sc.Scan(&m.ID, &m.TaskID, &m.Key, &m.Origin, &m.Source, &m.HasValue, &commonID, &m.Description, &m.CreatedAt, &m.UpdatedAt); err != nil {
			return nil, err
		}
	} else {
		if err := sc.Scan(&m.ID, &m.Key, &m.HasValue, &m.Description, &m.CreatedAt, &m.UpdatedAt); err != nil {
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

const taskCredentialMetaCols = `id, task_id, key, origin, source,
CASE WHEN secret_ciphertext IS NOT NULL AND secret_ciphertext <> '' THEN true ELSE false END,
common_credential_id, COALESCE(description,''), created_at, updated_at`

const commonCredentialMetaCols = `id, key, true, COALESCE(description,''), created_at, updated_at`

func (v *CredentialVault) ListTaskCredentialMetadata(ctx context.Context, taskID int64) ([]CredentialMetadata, error) {
	if err := v.requireEnabled(); err != nil {
		return nil, err
	}
	rows, err := v.db.QueryContext(ctx, `SELECT `+taskCredentialMetaCols+`
FROM task_credentials WHERE task_id=$1
ORDER BY CASE origin WHEN 'task' THEN 0 ELSE 1 END, key, id`, taskID)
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

// ListTaskCredentialsForAgent returns metadata only (never decrypted values) for
// all credentials scoped to taskID so agents can discover available keys and
// descriptions before calling GetTaskCredentialForAgent on demand.
func (v *CredentialVault) ListTaskCredentialsForAgent(ctx context.Context, taskID int64) ([]AgentCredentialMetadata, error) {
	if err := v.requireEnabled(); err != nil {
		return nil, err
	}
	if taskID <= 0 {
		return nil, ErrCredentialTaskMissing
	}
	items, err := v.ListTaskCredentialMetadata(ctx, taskID)
	if err != nil {
		return nil, err
	}
	out := make([]AgentCredentialMetadata, 0, len(items))
	for _, m := range items {
		entry := AgentCredentialMetadata{
			ID:          m.ID,
			Key:         m.Key,
			Description: m.Description,
			Origin:      m.Origin,
			Source:      m.Source,
			HasValue:    m.HasValue,
			CreatedAt:   m.CreatedAt,
			UpdatedAt:   m.UpdatedAt,
		}
		if !m.HasValue && m.Origin == "task" && m.Source == "user" {
			entry.NeedsValue = true
			entry.Instruction = emptyInitialCredentialInstruction
		}
		out = append(out, entry)
	}
	return out, nil
}

// GetTaskCredentialForAgent decrypts and returns a single task-scoped
// credential by exact normalized key. This is the only agent path that returns
// decrypted values.
func (v *CredentialVault) GetTaskCredentialForAgent(ctx context.Context, taskID int64, key string) (*AgentCredential, error) {
	if err := v.requireEnabled(); err != nil {
		return nil, err
	}
	if taskID <= 0 {
		return nil, ErrCredentialTaskMissing
	}
	normalized, err := normalizeCredentialKey(key)
	if err != nil {
		return nil, err
	}
	var id, tid int64
	var k, origin, source, envelope, description string
	var createdAt, updatedAt time.Time
	err = v.db.QueryRowContext(ctx, `SELECT id, task_id, key, origin, source,
COALESCE(secret_ciphertext,''), COALESCE(description,''), created_at, updated_at
FROM task_credentials WHERE task_id=$1 AND key=$2`, taskID, normalized).
		Scan(&id, &tid, &k, &origin, &source, &envelope, &description, &createdAt, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentialNotFound
	}
	if err != nil {
		return nil, err
	}
	entry := &AgentCredential{
		ID:          id,
		Key:         k,
		Description: description,
		Origin:      origin,
		Source:      source,
		HasValue:    envelope != "",
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
	}
	if envelope != "" {
		plaintext, err := v.keys.open(taskCredentialAAD(tid, k), envelope)
		if err != nil {
			return nil, err
		}
		if len(plaintext) == 0 || len(plaintext) > CredentialValueMax || !utf8.Valid(plaintext) {
			return nil, ErrCredentialKeyMismatch
		}
		entry.Value = string(plaintext)
	} else if origin == "task" && source == "user" {
		entry.NeedsValue = true
		entry.Instruction = emptyInitialCredentialInstruction
	}
	return entry, nil
}

func (v *CredentialVault) ListCommonCredentialMetadata(ctx context.Context, q string, page, size int) (CommonCredentialPage, error) {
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
	q = strings.TrimSpace(q)
	out := CommonCredentialPage{Items: []CredentialMetadata{}, Page: page, Size: size}
	tx, err := v.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM common_credentials
WHERE ($1='' OR key ILIKE '%'||$1||'%' OR COALESCE(description,'') ILIKE '%'||$1||'%')`, q).Scan(&out.Total); err != nil {
		return out, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+commonCredentialMetaCols+` FROM common_credentials
WHERE ($1='' OR key ILIKE '%'||$1||'%' OR COALESCE(description,'') ILIKE '%'||$1||'%')
ORDER BY key, id LIMIT $2 OFFSET $3`, q, size, (page-1)*size)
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
	fields, err := normalizeCredentialFields(in.Key, in.Description)
	if err != nil {
		return nil, err
	}
	payload, err := buildCredentialValuePayload(in.Value)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, locale.Errorf("%w: common credentials require a value", ErrCredentialInvalid)
	}
	sealed, err := v.keys.seal(commonCredentialAAD(fields.Key), payload)
	if err != nil {
		return nil, err
	}
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	m, err := scanCredentialMetadata(tx.QueryRowContext(ctx, `
INSERT INTO common_credentials(key, secret_ciphertext, description)
VALUES ($1,$2,NULLIF($3,''))
ON CONFLICT (key) DO UPDATE
SET secret_ciphertext=EXCLUDED.secret_ciphertext, description=EXCLUDED.description
RETURNING `+commonCredentialMetaCols, fields.Key, sealed, fields.Description), false)
	if err != nil {
		return nil, err
	}
	m.Origin = "common"
	if err := recordCredentialAuditTx(tx, "common_upsert", map[string]any{
		"credential_id": m.ID, "key": m.Key, "has_value": m.HasValue,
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
	fields, err := normalizeCredentialFields(in.Key, in.Description)
	if err != nil {
		return nil, err
	}
	payload, err := buildCredentialValuePayload(in.Value)
	if err != nil {
		return nil, err
	}
	tx, err := v.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var oldKey, oldCiphertext string
	err = tx.QueryRowContext(ctx, `SELECT key, secret_ciphertext FROM common_credentials WHERE id=$1 FOR UPDATE`, id).
		Scan(&oldKey, &oldCiphertext)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentialNotFound
	}
	if err != nil {
		return nil, err
	}
	ciphertext := oldCiphertext
	if len(payload) > 0 {
		sealed, err := v.keys.seal(commonCredentialAAD(fields.Key), payload)
		if err != nil {
			return nil, err
		}
		ciphertext = sealed
	} else if fields.Key != oldKey {
		plaintext, err := v.keys.open(commonCredentialAAD(oldKey), oldCiphertext)
		if err != nil {
			return nil, err
		}
		sealed, err := v.keys.seal(commonCredentialAAD(fields.Key), plaintext)
		if err != nil {
			return nil, err
		}
		ciphertext = sealed
	}
	m, err := scanCredentialMetadata(tx.QueryRowContext(ctx, `
UPDATE common_credentials SET key=$2, secret_ciphertext=$3, description=NULLIF($4,'')
WHERE id=$1 RETURNING `+commonCredentialMetaCols, id, fields.Key, ciphertext, fields.Description), false)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrCredentialConflict
		}
		return nil, err
	}
	m.Origin = "common"
	if err := recordCredentialAuditTx(tx, "common_update", map[string]any{
		"credential_id": m.ID, "key": m.Key, "has_value": m.HasValue,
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
	var key string
	err = tx.QueryRowContext(ctx, `DELETE FROM common_credentials WHERE id=$1 RETURNING key`, id).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCredentialNotFound
	}
	if err != nil {
		return err
	}
	if err := recordCredentialAuditTx(tx, "common_delete", map[string]any{
		"credential_id": id, "key": key,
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
	fields, err := normalizeCredentialFields(in.Key, in.Description)
	if err != nil {
		return nil, err
	}
	payload, err := buildCredentialValuePayload(in.Value)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 {
		return nil, locale.Errorf("%w: task credentials require a value", ErrCredentialInvalid)
	}
	sealed, err := v.keys.seal(taskCredentialAAD(taskID, fields.Key), payload)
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
INSERT INTO task_credentials(task_id, key, secret_ciphertext, origin, source, common_credential_id, description)
VALUES ($1,$2,$3,'task','agent',NULL,NULLIF($4,''))
ON CONFLICT (task_id, key) DO UPDATE
SET secret_ciphertext=EXCLUDED.secret_ciphertext,
    origin='task', source='agent', common_credential_id=NULL, description=EXCLUDED.description
RETURNING `+taskCredentialMetaCols, taskID, fields.Key, sealed, fields.Description), true)
	if err != nil {
		return nil, err
	}
	if err := recordCredentialAuditTx(tx, "task_agent_save", map[string]any{
		"task_id": taskID, "credential_id": m.ID, "key": m.Key, "has_value": m.HasValue,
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
		key, _ := row["key"].(string)
		origin, _ := row["origin"].(string)
		source, _ := row["source"].(string)
		description, _ := row["description"].(string)
		ciphertext, _ := row["secret_ciphertext"].(string)
		norm, err := normalizeCredentialFields(key, description)
		if err != nil || norm.Key != key || norm.Description != description {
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
			plaintext, err := vault.keys.open(taskCredentialAAD(oldTaskID, key), ciphertext)
			if err != nil {
				return err
			}
			if len(plaintext) == 0 || len(plaintext) > CredentialValueMax || !utf8.Valid(plaintext) {
				return ErrCredentialKeyMismatch
			}
			sealed, err := vault.keys.seal(taskCredentialAAD(targetTaskID, key), plaintext)
			if err != nil {
				return err
			}
			stored = sealed
		} else if origin == "common" {
			return locale.NewError("archived common credential snapshot is missing its value")
		} else if origin == "task" && source == "agent" {
			return locale.NewError("archived task credential metadata is invalid")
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
INSERT INTO task_credentials(task_id, key, secret_ciphertext, origin, source, common_credential_id, description, created_at, updated_at)
VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,''),COALESCE($8::timestamptz,now()),COALESCE($9::timestamptz,now()))`,
			targetTaskID, key, stored, origin, source, commonID, description,
			nilIfEmptyString(createdAt), nilIfEmptyString(updatedAt)); err != nil {
			return err
		}
	}
	return nil
}
