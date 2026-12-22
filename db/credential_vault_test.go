package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testVaultKeyB64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

func vaultTestKey(t *testing.T) []byte {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(testVaultKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func openVaultTestDB(t *testing.T) *DB {
	t.Helper()
	t.Setenv("ARTIFEX_SECRET_KEY", testVaultKeyB64)
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", "")
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_credentials WHERE domain LIKE 'vault-%' OR domain LIKE 'snap-%' OR domain LIKE 'perf-%'`)
		_, _ = d.Exec(`DELETE FROM common_credentials WHERE domain LIKE 'vault-%' OR domain LIKE 'snap-%' OR domain LIKE 'perf-%'`)
		_ = d.SetBool(SettingCredentialVaultEnabled, false)
		_ = d.Close()
	})
	vault, err := InitCredentialVault(t.TempDir(), d)
	if err != nil {
		t.Fatal(err)
	}
	d.SetCredentialVault(vault)
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	return d
}

func openFreshVaultDBWithDSN(t *testing.T) (*DB, string) {
	t.Helper()
	base := testDSN(t)
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("artifex_vaulttest_%d", time.Now().UnixNano())
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(`CREATE DATABASE "` + name + `"`); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(`DROP DATABASE IF EXISTS "` + name + `" WITH (FORCE)`)
		admin.Close()
	})
	u.Path = "/" + name
	d, err := Open(u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d, u.String()
}

func openFreshVaultDB(t *testing.T) *DB {
	t.Helper()
	d, _ := openFreshVaultDBWithDSN(t)
	return d
}

func TestCredentialVaultAESGCMRoundTripAndAAD(t *testing.T) {
	key := make([]byte, CredentialKeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	cases := [][]byte{
		[]byte(`{"password":"synthetic-password"}`),
		[]byte(`{"token":"synthetic-token"}`),
		[]byte(`{"cookie":"synthetic-cookie=1"}`),
		[]byte(`{"password":"合成-秘密-Ω"}`),
		{},
	}
	for _, plaintext := range cases {
		aad := taskCredentialAAD(7, "app.example.test", "alice")
		envelope, err := sealSecret(key, aad, plaintext)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(envelope, "enc:v1:") {
			t.Fatalf("envelope prefix missing: %q", envelope)
		}
		got, err := openSecret(key, aad, envelope)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("round trip mismatch: %q vs %q", got, plaintext)
		}
	}
	// CRY-02: 1,000 encryptions of the same value produce unique nonces/ciphertexts.
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		env, err := sealSecret(key, "common_credentials:v1:app.example.test:alice", []byte(`{"password":"same"}`))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(env, "enc:v1:"))
		nonce := string(raw[:credentialNonceSize])
		if seen[nonce] || seen[env] {
			t.Fatal("reused nonce or ciphertext")
		}
		seen[nonce] = true
		seen[env] = true
	}
	// CRY-03/04: tampering, truncation and cross-owner/cross-record AAD swaps fail.
	original, _ := sealSecret(key, taskCredentialAAD(7, "app.example.test", "alice"), []byte(`{"password":"synthetic-password"}`))
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(original, "enc:v1:"))
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0x01
	if _, err := openSecret(key, taskCredentialAAD(7, "app.example.test", "alice"), "enc:v1:"+base64.StdEncoding.EncodeToString(tampered)); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, err := openSecret(key, taskCredentialAAD(7, "app.example.test", "alice"), "enc:v1:"+base64.StdEncoding.EncodeToString(raw[:credentialNonceSize+4])); err == nil {
		t.Fatal("truncated ciphertext accepted")
	}
	otherKey := make([]byte, CredentialKeySize)
	_, _ = rand.Read(otherKey)
	if _, err := openSecret(otherKey, taskCredentialAAD(7, "app.example.test", "alice"), original); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := openSecret(key, taskCredentialAAD(8, "app.example.test", "alice"), original); err == nil {
		t.Fatal("cross-task AAD swap accepted")
	}
	if _, err := openSecret(key, taskCredentialAAD(7, "app.example.test", "bob"), original); err == nil {
		t.Fatal("cross-account AAD swap accepted")
	}
	if _, err := openSecret(key, taskCredentialAAD(7, "other.example.test", "alice"), original); err == nil {
		t.Fatal("modified domain metadata accepted")
	}
	if _, err := openSecret(key, commonCredentialAAD("app.example.test", "alice"), original); err == nil {
		t.Fatal("cross-vault AAD swap accepted")
	}
	if _, err := openSecret(key, taskCredentialAAD(7, "app.example.test", "alice"), "plain-text"); err == nil {
		t.Fatal("missing envelope accepted")
	}
	if _, err := sealSecret(make([]byte, 16), "aad", []byte("x")); err == nil {
		t.Fatal("non-32-byte key accepted")
	}
}

func TestCredentialKeyParsingAndFileMode(t *testing.T) {
	key := make([]byte, CredentialKeySize)
	_, _ = rand.Read(key)
	for _, encoded := range []string{
		base64.StdEncoding.EncodeToString(key),
		hex.EncodeToString(key),
		" \n" + base64.StdEncoding.EncodeToString(key) + "\n",
	} {
		parsed, err := ParseCredentialKey(encoded)
		if err != nil || !bytes.Equal(parsed, key) {
			t.Fatalf("parse %q: %v", encoded, err)
		}
	}
	for _, bad := range []string{"", "short", base64.StdEncoding.EncodeToString(make([]byte, 16)), strings.Repeat("z", 100)} {
		if _, err := ParseCredentialKey(bad); err == nil {
			t.Fatalf("invalid key accepted: %q", bad)
		}
	}

	d := openFreshVaultDB(t)
	dir := t.TempDir()
	getenvEmpty := func(string) string { return "" }
	vault, err := initCredentialVault(dir, d, getenvEmpty)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "keys", "secret.key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %o, want 0600", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(keyPath)
	if _, err := ParseCredentialKey(string(raw)); err != nil {
		t.Fatalf("key file is not valid base64/hex 32-byte key: %v", err)
	}
	loaded, err := initCredentialVault(dir, d, getenvEmpty)
	if err != nil || loaded == nil {
		t.Fatalf("reload key file: %v", err)
	}
	// Env key takes precedence and validates length.
	envDir := t.TempDir()
	envKey := base64.StdEncoding.EncodeToString(key)
	fromEnv, err := initCredentialVault(envDir, d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return envKey
		}
		return ""
	})
	if err != nil || fromEnv == nil {
		t.Fatalf("env key init: %v", err)
	}
	if _, err := os.Stat(filepath.Join(envDir, "keys", "secret.key")); !os.IsNotExist(err) {
		t.Fatal("env key unexpectedly wrote a key file")
	}
	if _, err := initCredentialVault(t.TempDir(), d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return "invalid-key"
		}
		return ""
	}); err == nil {
		t.Fatal("invalid env key accepted")
	}
	_ = vault
}

func TestCredentialVaultStartupFailsClosedOnMissingOrWrongKey(t *testing.T) {
	d := openFreshVaultDB(t)
	t.Setenv("ARTIFEX_SECRET_KEY", "")
	dir := t.TempDir()
	emptyEnv := func(string) string { return "" }
	vault, err := initCredentialVault(dir, d, emptyEnv)
	if err != nil {
		t.Fatal(err)
	}
	d.SetCredentialVault(vault)
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.UpsertCommonCredential(context.Background(), CommonCredentialInput{
		Domain: "vault-key.example.test", Username: "synthetic-user", Password: "synthetic-pass",
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM common_credentials WHERE domain='vault-key.example.test'`) })

	// Missing key with existing rows: must not generate a new key file.
	missingDir := t.TempDir()
	if _, err := initCredentialVault(missingDir, d, emptyEnv); !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("missing key error = %v, want %v", err, ErrCredentialVaultKey)
	}
	if _, err := os.Stat(filepath.Join(missingDir, "keys", "secret.key")); !os.IsNotExist(err) {
		t.Fatal("missing-key startup generated a replacement key file beside encrypted rows")
	}

	// Wrong but valid-length key fails verification.
	wrongKey := make([]byte, CredentialKeySize)
	_, _ = rand.Read(wrongKey)
	wrongB64 := base64.StdEncoding.EncodeToString(wrongKey)
	if _, err := initCredentialVault(t.TempDir(), d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return wrongB64
		}
		return ""
	}); !errors.Is(err, ErrCredentialKeyMismatch) && !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("wrong key error = %v", err)
	}

	// The original key still loads and decrypts the row.
	reloaded, err := initCredentialVault(dir, d, emptyEnv)
	if err != nil {
		t.Fatalf("reload original: %v", err)
	}
	page, err := reloaded.ListCommonCredentialMetadata(context.Background(), "vault-key.example.test", "", 1, 20)
	if err != nil || page.Total != 1 || !page.Items[0].HasSecret {
		t.Fatalf("reloaded list = %+v err=%v", page, err)
	}
}

func TestCredentialVaultRotationResumesAfterFailure(t *testing.T) {
	d := openVaultTestDB(t)
	ctx := context.Background()
	vault1 := d.CredentialVault()
	for i := 0; i < 4; i++ {
		if _, err := vault1.UpsertCommonCredential(ctx, CommonCredentialInput{
			Domain: fmt.Sprintf("vault-rotate-%d.example.test", i), Username: "synthetic-user", Password: fmt.Sprintf("synthetic-pass-%d", i),
		}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM common_credentials WHERE domain LIKE 'vault-rotate-%'`)
	})
	oldKey := vaultTestKey(t)
	newKey := make([]byte, CredentialKeySize)
	_, _ = rand.Read(newKey)
	// Corrupt the third row so rotation fails after rotating earlier rows.
	var thirdID int64
	var thirdCipher string
	if err := d.QueryRow(`SELECT id, secret_ciphertext FROM common_credentials WHERE domain='vault-rotate-2.example.test'`).Scan(&thirdID, &thirdCipher); err != nil {
		t.Fatal(err)
	}
	broken, _ := sealSecret(newKey, "wrong:aad", []byte(`{"password":"x"}`))
	if _, err := d.Exec(`UPDATE common_credentials SET secret_ciphertext=$2 WHERE id=$1`, thirdID, broken); err != nil {
		t.Fatal(err)
	}
	ring2, err := NewCredentialKeyring(newKey, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	vault2, err := NewCredentialVault(d, ring2)
	if err != nil {
		t.Fatal(err)
	}
	d.SetCredentialVault(vault2)
	t.Cleanup(func() { d.SetCredentialVault(vault1) })
	if _, err := vault2.Rotate(ctx, 1); err == nil {
		t.Fatal("rotation succeeded despite undecryptable row")
	}
	// Rows before the failed row are durable under the new key; the failure is resumable.
	var firstCipher string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE domain='vault-rotate-0.example.test'`).Scan(&firstCipher); err != nil {
		t.Fatal(err)
	}
	if _, err := openSecret(newKey, commonCredentialAAD("vault-rotate-0.example.test", "synthetic-user"), firstCipher); err != nil {
		t.Fatalf("row before failure not rotated: %v", err)
	}
	if _, err := d.Exec(`UPDATE common_credentials SET secret_ciphertext=$2 WHERE id=$1`, thirdID, thirdCipher); err != nil {
		t.Fatal(err)
	}
	if _, err := vault2.Rotate(ctx, 1); err != nil {
		t.Fatalf("resumed rotation failed: %v", err)
	}
	if err := vault2.VerifyActiveKey(ctx); err != nil {
		t.Fatalf("active key verification failed after rotation: %v", err)
	}
	// All rows now decrypt with the active key and no longer with the old key.
	rows, err := d.Query(`SELECT domain, username, secret_ciphertext FROM common_credentials WHERE domain LIKE 'vault-rotate-%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var domain, username, cipher string
		if err := rows.Scan(&domain, &username, &cipher); err != nil {
			t.Fatal(err)
		}
		if _, err := openSecret(newKey, commonCredentialAAD(domain, username), cipher); err != nil {
			t.Fatalf("row %s not under active key: %v", domain, err)
		}
		if _, err := openSecret(oldKey, commonCredentialAAD(domain, username), cipher); err == nil {
			t.Fatalf("row %s still decrypts with old key", domain)
		}
	}
}

func TestCredentialSchemaTablesConstraintsAndLegacyIsolation(t *testing.T) {
	d, dsn := openFreshVaultDBWithDSN(t)
	var commonCount, taskCount, companyCount int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='common_credentials'`).Scan(&commonCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name='task_credentials'`).Scan(&taskCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_schema='public' AND table_name LIKE '%company%credential%'`).Scan(&companyCount); err != nil {
		t.Fatal(err)
	}
	if commonCount != 1 || taskCount != 1 || companyCount != 0 {
		t.Fatalf("vault tables common=%d task=%d company=%d", commonCount, taskCount, companyCount)
	}
	for _, index := range []string{"idx_common_credentials_domain", "idx_task_credentials_task_domain"} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND indexname=$1`, index).Scan(&n); err != nil || n != 1 {
			t.Fatalf("index %s missing (n=%d err=%v)", index, n, err)
		}
	}
	var fkCount int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.table_constraints WHERE table_name='task_credentials' AND constraint_type='FOREIGN KEY'`).Scan(&fkCount); err != nil || fkCount < 2 {
		t.Fatalf("task_credentials FK count=%d err=%v", fkCount, err)
	}
	// DB layer rejects plaintext/empty common secrets, invalid origins, and overlong fields.
	for _, stmt := range []string{
		`INSERT INTO common_credentials(domain, username, secret_ciphertext) VALUES('raw.example.test','u','plaintext-secret')`,
		`INSERT INTO common_credentials(domain, username, secret_ciphertext) VALUES('raw.example.test','u','')`,
		`INSERT INTO common_credentials(domain, username, secret_ciphertext) VALUES(' UPPER.example.test ',' u ','enc:v1:AAAA')`,
		`INSERT INTO common_credentials(domain, username, secret_ciphertext) VALUES('raw.example.test','u','enc:v1:AAAA')`,
	} {
		if _, err := d.Exec(stmt); err == nil {
			// The last statement is valid; remove it before asserting failures below.
			if strings.Contains(stmt, "VALUES('raw.example.test','u','enc:v1:AAAA')") {
				_, _ = d.Exec(`DELETE FROM common_credentials WHERE domain='raw.example.test' AND username='u'`)
				continue
			}
			t.Fatalf("invalid DB row accepted: %s", stmt)
		}
	}
	longDomain := strings.Repeat("a", 254) + ".test"
	if _, err := d.Exec(`INSERT INTO common_credentials(domain, username, secret_ciphertext) VALUES($1,'u','enc:v1:AAAA')`, longDomain); err == nil {
		t.Fatal("overlong domain accepted at DB layer")
	}
	if _, err := d.Exec(`INSERT INTO task_credentials(task_id,domain,username,origin,source) VALUES(999999,'x.example.test','u','bad','user')`); err == nil {
		t.Fatal("invalid origin accepted at DB layer")
	}

	// Baseline-like legacy asset auth stays untouched; schema re-application adds
	// empty vault tables and never backfills legacy asset auth into either vault.
	if _, err := d.Exec(`DELETE FROM task_credentials; DELETE FROM common_credentials; DROP TABLE task_credentials, common_credentials`); err != nil {
		t.Fatal(err)
	}
	legacyAuth := `[{"type":"basic","username":"legacy-user","password":"legacy-synthetic"}]`
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type, domain, auth) VALUES('root_domain', 'legacy-vault.example.test', ARRAY[$1::jsonb]) RETURNING id`, legacyAuth).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	legacyTask, err := d.CreateTaskWithOptions("legacy fixture", "verify isolation", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(legacyTask.ID) })
	reopened, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var commonRows, taskRows int
	if err := reopened.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&commonRows); err != nil {
		t.Fatal(err)
	}
	if err := reopened.QueryRow(`SELECT count(*) FROM task_credentials`).Scan(&taskRows); err != nil {
		t.Fatal(err)
	}
	if commonRows != 0 || taskRows != 0 {
		t.Fatalf("legacy upgrade backfilled vault rows: common=%d task=%d", commonRows, taskRows)
	}
	var authText string
	if err := reopened.QueryRow(`SELECT auth::text FROM assets WHERE id=$1`, assetID).Scan(&authText); err != nil || !strings.Contains(authText, "legacy-user") {
		t.Fatalf("legacy asset auth changed: %q err=%v", authText, err)
	}
}
