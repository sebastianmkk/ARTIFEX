package db

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/sebastian93921/artifex/locale"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	SettingCredentialVaultEnabled = "credential_vault_enabled"

	credentialEnvelopePrefix = "enc:v1:"
	CredentialKeySize        = 32
	credentialNonceSize      = 12

	CredentialKeyMax         = 256
	CredentialDescriptionMax = 2000
	CredentialValueMax       = 32 * 1024
	credentialCiphertextMax  = 48000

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
	active []byte
}

func NewCredentialKeyring(active []byte) (*CredentialKeyring, error) {
	if len(active) != CredentialKeySize {
		return nil, ErrCredentialVaultKey
	}
	return &CredentialKeyring{active: append([]byte(nil), active...)}, nil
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

func taskCredentialAAD(taskID int64, key string) string {
	return fmt.Sprintf("task_credentials:v1:%d:%s", taskID, key)
}

func commonCredentialAAD(key string) string {
	return "common_credentials:v1:" + key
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
	if err != nil {
		return nil, ErrCredentialKeyMismatch
	}
	return plaintext, nil
}

func hasLiveEncryptedCredentialRows(db *sql.DB) (bool, error) {
	var exists bool
	if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM common_credentials)
 OR EXISTS(SELECT 1 FROM task_credentials WHERE secret_ciphertext IS NOT NULL AND secret_ciphertext <> '')`).Scan(&exists); err != nil {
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

func fileLinkCount(info os.FileInfo) uint64 {
	if info == nil || info.Sys() == nil {
		return 0
	}
	v := reflect.ValueOf(info.Sys())
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return 0
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return 0
	}
	field := v.FieldByName("Nlink")
	if !field.IsValid() {
		return 0
	}
	switch field.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return field.Uint()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if n := field.Int(); n > 0 {
			return uint64(n)
		}
	}
	return 0
}

func readCredentialKeyFile(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || fileLinkCount(info) != 1 {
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
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm() != 0o600 || fileLinkCount(opened) != 1 {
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

// InitCredentialVault loads the single installation key from the environment or
// the data-dir key file, generates a key only for an empty vault, and verifies
// that every existing encrypted live and archived row decrypts with it.
func InitCredentialVault(dataDir string, d *DB) (*CredentialVault, error) {
	return initCredentialVault(dataDir, d, os.Getenv)
}

func initCredentialVault(dataDir string, d *DB, getenv func(string) string) (*CredentialVault, error) {
	if d == nil || d.DB == nil || strings.TrimSpace(dataDir) == "" {
		return nil, ErrCredentialVaultKey
	}
	var active []byte
	if absDir, err := filepath.Abs(dataDir); err == nil {
		if info, statErr := os.Lstat(absDir); statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return nil, ErrCredentialVaultKey
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, statErr
		}
	}
	keyPath := filepath.Join(dataDir, credentialKeyDirName, credentialKeyFilename)
	if err := checkCredentialKeyDir(filepath.Dir(keyPath)); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(keyPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || fileLinkCount(info) != 1 {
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
	vault := &CredentialVault{db: d, dataDir: dataDir}
	if len(active) == 0 {
		exists, err := hasLiveEncryptedCredentialRows(d.DB)
		if err != nil {
			return nil, err
		}
		if !exists {
			// Inspect every retained package (including delete/restore states and
			// stale metadata) before generating a key.
			exists, err = vault.coldHasEncryptedMaterial(context.Background())
			if err != nil {
				return nil, err
			}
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
	keys, err := NewCredentialKeyring(active)
	if err != nil {
		return nil, err
	}
	vault.keys = keys
	if err := vault.verifyRows(context.Background()); err != nil {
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
	if d == nil || d.DB == nil || keys == nil || len(keys.active) != CredentialKeySize {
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
		var key, envelope string
		if err := rows.Scan(&key, &envelope); err != nil {
			rows.Close()
			return err
		}
		if err := check(commonCredentialAAD(key), envelope); err != nil {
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
		var key, envelope string
		if err := rows.Scan(&taskID, &key, &envelope); err != nil {
			rows.Close()
			return err
		}
		if envelope == "" {
			continue
		}
		if err := check(taskCredentialAAD(taskID, key), envelope); err != nil {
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

func (v *CredentialVault) verifyRows(ctx context.Context) error {
	if v == nil || v.keys == nil {
		return ErrCredentialVaultKey
	}
	check := func(aad, envelope string) error {
		plaintext, err := openSecret(v.keys.active, aad, envelope)
		if err != nil {
			return ErrCredentialKeyMismatch
		}
		if len(plaintext) == 0 || len(plaintext) > CredentialValueMax || !utf8.Valid(plaintext) {
			return ErrCredentialKeyMismatch
		}
		return nil
	}
	rows, err := v.db.QueryContext(ctx, `SELECT key, secret_ciphertext FROM common_credentials`)
	if err != nil {
		return err
	}
	if err := verifyCommonCredentialRows(rows, check); err != nil {
		return err
	}
	rows, err = v.db.QueryContext(ctx, `SELECT task_id, key, COALESCE(secret_ciphertext,'') FROM task_credentials`)
	if err != nil {
		return err
	}
	if err := verifyTaskCredentialRows(rows, check); err != nil {
		return err
	}
	return v.verifyColdPackages(ctx)
}

func (v *CredentialVault) VerifyActiveKey(ctx context.Context) error {
	return v.verifyRows(ctx)
}

func hasCredentialKeyInvalidChar(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\uFEFF' {
			return true
		}
	}
	return false
}

func normalizeCredentialKey(raw string) (string, error) {
	key := strings.TrimSpace(raw)
	if key == "" || !utf8.ValidString(key) || utf8.RuneCountInString(key) > CredentialKeyMax || hasCredentialKeyInvalidChar(key) {
		return "", locale.Errorf("%w: key is required and must be bounded", ErrCredentialInvalid)
	}
	return key, nil
}

func normalizeCredentialDescription(raw string) (string, error) {
	if !utf8.ValidString(raw) || utf8.RuneCountInString(raw) > CredentialDescriptionMax || strings.ContainsRune(raw, 0) {
		return "", locale.Errorf("%w: description must be bounded", ErrCredentialInvalid)
	}
	return raw, nil
}

func buildCredentialValuePayload(value string) ([]byte, error) {
	if value == "" {
		return nil, nil
	}
	if !utf8.ValidString(value) {
		return nil, locale.Errorf("%w: value must be valid UTF-8", ErrCredentialInvalid)
	}
	if len(value) > CredentialValueMax {
		return nil, locale.Errorf("%w: credential value exceeds 32 KiB", ErrCredentialInvalid)
	}
	return []byte(value), nil
}
