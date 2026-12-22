package db

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/sebastian93921/artifex/locale"
	"github.com/sebastian93921/artifex/secretredact"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	SettingCredentialVaultEnabled = "credential_vault_enabled"

	credentialEnvelopePrefix = "enc:v1:"
	CredentialKeySize        = 32
	credentialNonceSize      = 12

	CredentialDomainMax        = 253
	CredentialUsernameMax      = 320
	CredentialNoteMax          = 2000
	CredentialAuthTypeMax      = 64
	CredentialSecretPayloadMax = 32 * 1024
	credentialCiphertextMax    = 48000

	credentialKeyDirName  = "keys"
	credentialKeyFilename = "secret.key"
)

var (
	ErrCredentialVaultDisabled = locale.NewError("credential vault is disabled")
	ErrCredentialVaultKey      = locale.NewError("credential vault key is missing or invalid")
	ErrCredentialKeyMismatch   = locale.NewError("credential vault can not decrypt existing credentials")
	ErrCredentialNotFound      = locale.NewError("credential not found")
	ErrCredentialConflict      = locale.NewError("credential already exists")
	ErrCredentialTaskMissing   = locale.NewError("task not found or unavailable for credential storage")
	ErrCredentialInvalid       = locale.NewError("invalid credential input")
)

type CredentialKeyring struct {
	active   []byte
	previous []byte
}

func NewCredentialKeyring(active, previous []byte) (*CredentialKeyring, error) {
	if len(active) != CredentialKeySize || (len(previous) > 0 && len(previous) != CredentialKeySize) {
		return nil, ErrCredentialVaultKey
	}
	return &CredentialKeyring{active: append([]byte(nil), active...), previous: append([]byte(nil), previous...)}, nil
}

func (k *CredentialKeyring) Active() []byte { return k.active }

func ParseCredentialKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, ErrCredentialVaultKey
	}
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == CredentialKeySize {
		return decoded, nil
	}
	if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == CredentialKeySize {
		return decoded, nil
	}
	return nil, ErrCredentialVaultKey
}

func taskCredentialAAD(taskID int64, domain, username string) string {
	return fmt.Sprintf("task_credentials:v1:%d:%s:%s", taskID, domain, username)
}

func commonCredentialAAD(domain, username string) string {
	return "common_credentials:v1:" + domain + ":" + username
}

func sealSecret(key []byte, aad string, plaintext []byte) (string, error) {
	if len(key) != CredentialKeySize {
		return "", ErrCredentialVaultKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := make([]byte, 0, len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, []byte(aad))
	return credentialEnvelopePrefix + base64.StdEncoding.EncodeToString(out), nil
}

func openSecret(key []byte, aad, envelope string) ([]byte, error) {
	if len(key) != CredentialKeySize || !strings.HasPrefix(envelope, credentialEnvelopePrefix) {
		return nil, ErrCredentialVaultKey
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(envelope, credentialEnvelopePrefix))
	if err != nil {
		return nil, ErrCredentialVaultKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return nil, ErrCredentialVaultKey
	}
	plaintext, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(aad))
	if err != nil {
		return nil, ErrCredentialKeyMismatch
	}
	return plaintext, nil
}

func (k *CredentialKeyring) seal(aad string, plaintext []byte) (string, error) {
	if k == nil {
		return "", ErrCredentialVaultKey
	}
	return sealSecret(k.active, aad, plaintext)
}

func (k *CredentialKeyring) open(aad, envelope string) ([]byte, error) {
	if k == nil {
		return nil, ErrCredentialVaultKey
	}
	plaintext, err := openSecret(k.active, aad, envelope)
	if err == nil {
		return plaintext, nil
	}
	if len(k.previous) == CredentialKeySize {
		if alt, prevErr := openSecret(k.previous, aad, envelope); prevErr == nil {
			return alt, nil
		}
	}
	return nil, ErrCredentialKeyMismatch
}

func hasEncryptedCredentialRows(db *sql.DB) (bool, error) {
	var exists bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM common_credentials)
 OR EXISTS(SELECT 1 FROM task_credentials WHERE secret_ciphertext IS NOT NULL AND secret_ciphertext <> '')
 OR EXISTS(SELECT 1 FROM task_archives WHERE archive_path <> '' AND state NOT IN ('delete_queued','deleting','delete_failed')
   AND data_counts->>'task_credentials' ~ '^[0-9]+$' AND (data_counts->>'task_credentials')::bigint > 0)`).Scan(&exists); err != nil {
		return false, err
	}
	return exists, nil
}

func checkCredentialKeyDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return ErrCredentialVaultKey
	}
	return nil
}

func readCredentialKeyFile(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		return nil, true, ErrCredentialVaultKey
	}
	if err := checkCredentialKeyDir(filepath.Dir(path)); err != nil {
		return nil, true, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm() != 0o600 {
		return nil, true, ErrCredentialVaultKey
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, true, err
	}
	key, err := ParseCredentialKey(string(raw))
	if err != nil {
		return nil, true, err
	}
	return key, true, nil
}

func writeCredentialKeyFile(path string, key []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkCredentialKeyDir(dir); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	data := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
	}
	return werr
}

// InitCredentialVault loads the active/previous keys from the environment or the
// data-dir key file, generates a key only for an empty vault, and verifies that
// every existing encrypted row decrypts with the loaded keyring.
func InitCredentialVault(dataDir string, d *DB) (*CredentialVault, error) {
	return initCredentialVault(dataDir, d, os.Getenv)
}

func initCredentialVault(dataDir string, d *DB, getenv func(string) string) (*CredentialVault, error) {
	if d == nil || d.DB == nil {
		return nil, ErrCredentialVaultKey
	}
	var active, previous []byte
	keyPath := filepath.Join(dataDir, credentialKeyDirName, credentialKeyFilename)
	if err := checkCredentialKeyDir(filepath.Dir(keyPath)); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(keyPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			return nil, ErrCredentialVaultKey
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if raw := strings.TrimSpace(getenv("ARTIFEX_SECRET_KEY")); raw != "" {
		key, err := ParseCredentialKey(raw)
		if err != nil {
			return nil, err
		}
		active = key
	} else {
		key, found, err := readCredentialKeyFile(keyPath)
		if err != nil {
			return nil, err
		}
		if found {
			active = key
		}
	}
	if raw := strings.TrimSpace(getenv("ARTIFEX_SECRET_KEY_OLD")); raw != "" {
		key, err := ParseCredentialKey(raw)
		if err != nil {
			return nil, err
		}
		previous = key
	}
	if len(active) == 0 {
		exists, err := hasEncryptedCredentialRows(d.DB)
		if err != nil {
			return nil, err
		}
		if exists {
			return nil, ErrCredentialVaultKey
		}
		key := make([]byte, CredentialKeySize)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		if err := writeCredentialKeyFile(keyPath, key); err != nil {
			if errors.Is(err, os.ErrExist) {
				stored, found, readErr := readCredentialKeyFile(keyPath)
				if readErr != nil || !found {
					return nil, ErrCredentialVaultKey
				}
				key = stored
			} else {
				return nil, err
			}
		}
		active = key
	}
	keys, err := NewCredentialKeyring(active, previous)
	if err != nil {
		return nil, err
	}
	vault := &CredentialVault{db: d, keys: keys, dataDir: dataDir}
	if err := vault.recoverRotationJournals(context.Background()); err != nil {
		return nil, err
	}
	if err := vault.verifyAnyKey(context.Background()); err != nil {
		return nil, err
	}
	return vault, nil
}

type CredentialVault struct {
	db      *DB
	keys    *CredentialKeyring
	dataDir string
}

func NewCredentialVault(d *DB, keys *CredentialKeyring) (*CredentialVault, error) {
	if d == nil || d.DB == nil || keys == nil || len(keys.active) != CredentialKeySize ||
		(len(keys.previous) > 0 && len(keys.previous) != CredentialKeySize) {
		return nil, ErrCredentialVaultKey
	}
	return &CredentialVault{db: d, keys: keys}, nil
}

func (d *DB) SetCredentialVault(v *CredentialVault) {
	d.vaultMu.Lock()
	defer d.vaultMu.Unlock()
	d.vault = v
}

func (d *DB) CredentialVault() *CredentialVault {
	d.vaultMu.RLock()
	defer d.vaultMu.RUnlock()
	return d.vault
}

func (v *CredentialVault) Enabled() bool {
	if v == nil || v.db == nil {
		return false
	}
	return v.db.GetBool(SettingCredentialVaultEnabled, false)
}

func (v *CredentialVault) requireEnabled() error {
	if v == nil || v.db == nil || !v.Enabled() {
		return ErrCredentialVaultDisabled
	}
	return nil
}

type credentialRows interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
	Close() error
}

func verifyCommonCredentialRows(rows credentialRows, check func(aad, envelope string) error) error {
	for rows.Next() {
		var domain, username, envelope string
		if err := rows.Scan(&domain, &username, &envelope); err != nil {
			rows.Close()
			return err
		}
		if err := check(commonCredentialAAD(domain, username), envelope); err != nil {
			rows.Close()
			return err
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	return rows.Close()
}

func verifyTaskCredentialRows(rows credentialRows, check func(aad, envelope string) error) error {
	for rows.Next() {
		var taskID int64
		var domain, username, envelope string
		if err := rows.Scan(&taskID, &domain, &username, &envelope); err != nil {
			rows.Close()
			return err
		}
		if envelope == "" {
			continue
		}
		if err := check(taskCredentialAAD(taskID, domain, username), envelope); err != nil {
			rows.Close()
			return err
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	return rows.Close()
}

type rotationRow struct {
	id                       int64
	taskID, domain, username string
	envelope                 string
}

func readRotationRows(rows credentialRows, taskTable bool) ([]rotationRow, error) {
	var batch []rotationRow
	for rows.Next() {
		var r rotationRow
		if taskTable {
			if err := rows.Scan(&r.id, &r.taskID, &r.domain, &r.username, &r.envelope); err != nil {
				rows.Close()
				return nil, err
			}
		} else {
			if err := rows.Scan(&r.id, &r.domain, &r.username, &r.envelope); err != nil {
				rows.Close()
				return nil, err
			}
		}
		batch = append(batch, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return batch, nil
}

func (v *CredentialVault) verifyRows(ctx context.Context, allowPrevious bool) error {
	if v == nil || v.keys == nil {
		return ErrCredentialVaultKey
	}
	check := func(aad, envelope string) error {
		var err error
		if allowPrevious {
			_, err = v.keys.open(aad, envelope)
		} else {
			_, err = openSecret(v.keys.active, aad, envelope)
		}
		if err != nil {
			return ErrCredentialKeyMismatch
		}
		return nil
	}
	rows, err := v.db.QueryContext(ctx, `SELECT domain, username, secret_ciphertext FROM common_credentials`)
	if err != nil {
		return err
	}
	if err := verifyCommonCredentialRows(rows, check); err != nil {
		return err
	}
	rows, err = v.db.QueryContext(ctx, `SELECT task_id, domain, username, COALESCE(secret_ciphertext,'') FROM task_credentials`)
	if err != nil {
		return err
	}
	if err := verifyTaskCredentialRows(rows, check); err != nil {
		return err
	}
	return v.verifyColdPackages(ctx, allowPrevious)
}

func (v *CredentialVault) verifyAnyKey(ctx context.Context) error {
	return v.verifyRows(ctx, true)
}

func (v *CredentialVault) VerifyActiveKey(ctx context.Context) error {
	return v.verifyRows(ctx, false)
}

type CredentialRotationStats struct {
	CommonRotated  int
	TaskRotated    int
	AlreadyActive  int
	TotalEncrypted int
}

// Rotate re-encrypts rows that still decrypt with the previous key under the
// active key. Progress is durable row by row, so a retry resumes after failure.
// VerifyActiveKey succeeds only after every encrypted row decrypts with active.
func (v *CredentialVault) Rotate(ctx context.Context, batchSize int) (CredentialRotationStats, error) {
	var stats CredentialRotationStats
	if v == nil || v.keys == nil {
		return stats, ErrCredentialVaultKey
	}
	if err := v.requireEnabled(); err != nil {
		return stats, err
	}
	if batchSize <= 0 {
		batchSize = 100
	}
	if batchSize > 1000 {
		batchSize = 1000
	}
	locked, lockErr := v.db.WithTaskArchiveWorkerLock(ctx, func() error {
		var err error
		stats, err = v.rotateLocked(ctx, batchSize)
		return err
	})
	if lockErr != nil {
		return stats, lockErr
	}
	if !locked {
		return stats, locale.NewError("credential vault rotation requires the exclusive task archive worker lock")
	}
	return stats, nil
}

func (v *CredentialVault) rotateLocked(ctx context.Context, batchSize int) (CredentialRotationStats, error) {
	var stats CredentialRotationStats
	if err := v.recoverRotationJournals(ctx); err != nil {
		return stats, err
	}
	rotateTable := func(table string, aadFor func(aadArgs []string) string) error {
		var lastID int64
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			query := `SELECT id, domain, username, secret_ciphertext FROM common_credentials WHERE id>$1 ORDER BY id LIMIT $2`
			if table == "task_credentials" {
				query = `SELECT id, COALESCE(task_id::text,''), domain, username, COALESCE(secret_ciphertext,'') FROM task_credentials WHERE id>$1 ORDER BY id LIMIT $2`
			}
			rows, err := v.db.QueryContext(ctx, query, lastID, batchSize)
			if err != nil {
				return err
			}
			batch, err := readRotationRows(rows, table == "task_credentials")
			if err != nil {
				return err
			}
			if len(batch) == 0 {
				return nil
			}
			for _, r := range batch {
				lastID = r.id
				if r.envelope == "" {
					continue
				}
				stats.TotalEncrypted++
				aad := aadFor([]string{r.taskID, r.domain, r.username})
				if _, err := openSecret(v.keys.active, aad, r.envelope); err == nil {
					stats.AlreadyActive++
					continue
				}
				var plaintext []byte
				if len(v.keys.previous) == 0 {
					return ErrCredentialKeyMismatch
				}
				plaintext, err = openSecret(v.keys.previous, aad, r.envelope)
				if err != nil {
					return ErrCredentialKeyMismatch
				}
				sealed, err := sealSecret(v.keys.active, aad, plaintext)
				if err != nil {
					return err
				}
				res, err := v.db.ExecContext(ctx, `UPDATE `+table+` SET secret_ciphertext=$1 WHERE id=$2 AND secret_ciphertext=$3`, sealed, r.id, r.envelope)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n == 0 {
					return ErrCredentialVaultKey
				}
				if table == "task_credentials" {
					stats.TaskRotated++
				} else {
					stats.CommonRotated++
				}
			}
		}
	}
	if err := rotateTable("common_credentials", func(args []string) string {
		return commonCredentialAAD(args[1], args[2])
	}); err != nil {
		return stats, err
	}
	if err := rotateTable("task_credentials", func(args []string) string {
		var taskID int64
		_, _ = fmt.Sscan(args[0], &taskID)
		return taskCredentialAAD(taskID, args[1], args[2])
	}); err != nil {
		return stats, err
	}
	if err := v.rotateColdPackages(ctx, &stats); err != nil {
		return stats, err
	}
	if err := v.verifyRows(ctx, false); err != nil {
		return stats, err
	}
	return stats, nil
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func validCredentialHostPort(domain string) bool {
	if host, port, err := net.SplitHostPort(domain); err == nil {
		if host == "" || port == "" {
			return false
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return false
		}
		return true
	}
	if ip := net.ParseIP(domain); ip != nil {
		return strings.Contains(domain, ":")
	}
	return false
}

func normalizeCredentialDomain(raw string) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(raw))
	if domain == "" || utf8.RuneCountInString(domain) > CredentialDomainMax || hasControlOrSpace(domain) ||
		strings.ContainsAny(domain, "/\\?#@\x00") {
		return "", locale.Errorf("%w: domain is required and must be a valid bounded domain", ErrCredentialInvalid)
	}
	if strings.Contains(domain, ":") && !validCredentialHostPort(domain) {
		return "", locale.Errorf("%w: domain host:port is invalid", ErrCredentialInvalid)
	}
	return domain, nil
}

func normalizeCredentialUsername(raw string) (string, error) {
	username := strings.TrimSpace(raw)
	if username == "" || utf8.RuneCountInString(username) > CredentialUsernameMax ||
		hasControlOrSpace(username) || strings.ContainsAny(username, ":") {
		return "", locale.Errorf("%w: username is required and must be bounded", ErrCredentialInvalid)
	}
	return username, nil
}

func normalizeCredentialAuthType(raw string) (string, error) {
	authType := strings.TrimSpace(raw)
	if authType == "" {
		authType = "basic"
	}
	if utf8.RuneCountInString(authType) > CredentialAuthTypeMax || hasControlOrSpace(authType) {
		return "", locale.Errorf("%w: auth_type must be bounded", ErrCredentialInvalid)
	}
	return authType, nil
}

func normalizeCredentialNote(raw string) (string, error) {
	if utf8.RuneCountInString(raw) > CredentialNoteMax || strings.ContainsRune(raw, 0) {
		return "", locale.Errorf("%w: note must be bounded", ErrCredentialInvalid)
	}
	return raw, nil
}

func buildCredentialSecretPayload(password, token, cookie, secret string) ([]byte, error) {
	values := map[string]string{}
	for key, value := range map[string]string{"password": password, "token": token, "cookie": cookie, "secret": secret} {
		if value != "" {
			values[key] = value
			secretredact.Register(value)
		}
	}
	if len(values) == 0 {
		return nil, nil
	}
	payload, err := json.Marshal(values)
	if err != nil {
		return nil, err
	}
	if len(payload) > CredentialSecretPayloadMax {
		return nil, locale.Errorf("%w: secret payload exceeds 32 KiB", ErrCredentialInvalid)
	}
	return payload, nil
}
