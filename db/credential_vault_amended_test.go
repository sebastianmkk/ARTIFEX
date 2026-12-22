package db

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestColdInventoryIntegrityBeforeKeyLifecycle(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	_, archive, snapshot, path := archiveColdOnlyTask(t, d, dir, "inventory-integrity")
	_ = snapshot
	var originalCounts string
	if err := d.QueryRow(`SELECT data_counts::text FROM task_archives WHERE id=$1`, archive.ID).Scan(&originalCounts); err != nil {
		t.Fatal(err)
	}
	emptyEnv := func(string) string { return "" }

	// Stale DB count omitted while the manifest still carries encrypted rows:
	// missing key must fail before creating a key file.
	if _, err := d.Exec(`UPDATE task_archives SET data_counts = data_counts - 'task_credentials' WHERE id=$1`, archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(dir, d, emptyEnv); !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("stale credential count init error = %v, want ErrCredentialVaultKey", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "keys", "secret.key")); !os.IsNotExist(err) {
		t.Fatalf("stale cold inventory generated a replacement key: %v", err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET data_counts = $2::jsonb WHERE id=$1`, archive.ID, originalCounts); err != nil {
		t.Fatal(err)
	}

	// Corrupted recorded checksum must fail startup/verification and
	// never be silently replaced with the real digest.
	realSHA, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	badSHA := "0000000000000000000000000000000000000000000000000000000000000000"
	if realSHA == badSHA {
		badSHA = "1111111111111111111111111111111111111111111111111111111111111111"
	}
	if _, err := d.Exec(`UPDATE task_archives SET sha256=$2 WHERE id=$1`, archive.ID, badSHA); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(dir, d, testVaultGetenv); !errors.Is(err, ErrCredentialVaultKey) && !errors.Is(err, ErrCredentialKeyMismatch) {
		t.Fatalf("corrupt archive digest init error = %v", err)
	}
	if err := d.CredentialVault().VerifyActiveKey(ctx); !errors.Is(err, ErrCredentialVaultKey) && !errors.Is(err, ErrCredentialKeyMismatch) {
		t.Fatalf("corrupt archive digest VerifyActiveKey error = %v", err)
	}
	var recorded string
	if err := d.QueryRow(`SELECT sha256 FROM task_archives WHERE id=$1`, archive.ID).Scan(&recorded); err != nil || recorded != badSHA {
		t.Fatalf("failed startup replaced corrupt digest: sha=%s err=%v", recorded, err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET sha256=$2 WHERE id=$1`, archive.ID, realSHA); err != nil {
		t.Fatal(err)
	}
	if err := d.CredentialVault().VerifyActiveKey(ctx); err != nil {
		t.Fatalf("same-key verification after restoring digest failed: %v", err)
	}

	// A retained delete_queued package still holding encrypted rows must block
	// key generation before the key directory is written.
	if _, err := d.Exec(`UPDATE task_archives SET state='delete_queued' WHERE id=$1`, archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(dir, d, emptyEnv); !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("delete_queued package missing-key init error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "keys", "secret.key")); !os.IsNotExist(err) {
		t.Fatalf("delete_queued package generated a replacement key: %v", err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state='ready' WHERE id=$1`, archive.ID); err != nil {
		t.Fatal(err)
	}
}

func TestColdArchiveSingleKeyBindingAndDisabledStartup(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	taskID, archive, snapshot, path := archiveColdOnlyTask(t, d, dir, "single-key-binding")
	root := readTestColdManifest(t, path)
	var tables map[string]json.RawMessage
	if err := json.Unmarshal(root["tables"], &tables); err != nil {
		t.Fatal(err)
	}
	rows, err := decodeArchiveRows(tables["task_credentials"])
	if err != nil || len(rows) != 1 {
		t.Fatalf("fixture archived credential rows=%d err=%v", len(rows), err)
	}
	domain, _ := rows[0]["domain"].(string)
	username, _ := rows[0]["username"].(string)
	archivedCipher, _ := rows[0]["secret_ciphertext"].(string)
	aad := taskCredentialAAD(taskID, domain, username)
	plaintext, err := openSecret(testVaultKeyBytes(t), aad, archivedCipher)
	if err != nil {
		t.Fatalf("fixture archived row does not decrypt with installation key: %v", err)
	}
	newKey, newKeyB64 := newTestVaultKey(t)
	if _, err := openSecret(newKey, aad, archivedCipher); err == nil {
		t.Fatal("fixture archived row unexpectedly decrypts with another key")
	}
	beforeBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var beforeSHA string
	var beforeOriginal, beforeCompressed int64
	if err := d.QueryRow(`SELECT sha256, original_size, compressed_size FROM task_archives WHERE id=$1`, archive.ID).Scan(&beforeSHA, &beforeOriginal, &beforeCompressed); err != nil {
		t.Fatal(err)
	}
	if err := d.SetBool(SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	// A mismatched active key with the retired key supplied via
	// ARTIFEX_SECRET_KEY_OLD must fail closed without mutating archive state.
	if _, err := initCredentialVault(dir, d, func(name string) string {
		switch name {
		case "ARTIFEX_SECRET_KEY":
			return newKeyB64
		case "ARTIFEX_SECRET_KEY_OLD":
			return testVaultKeyB64
		}
		return ""
	}); !errors.Is(err, ErrCredentialKeyMismatch) && !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("wrong active key with retired key env error = %v", err)
	}
	// Same-key disabled startup verifies and preserves every byte.
	vault, err := initCredentialVault(dir, d, testVaultGetenv)
	if err != nil {
		t.Fatalf("disabled same-key startup failed: %v", err)
	}
	if err := vault.VerifyActiveKey(ctx); err != nil {
		t.Fatalf("same-key verification failed: %v", err)
	}
	afterBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBytes) != string(beforeBytes) {
		t.Fatal("disabled startup rewrote archived package")
	}
	var afterSHA string
	var afterOriginal, afterCompressed int64
	if err := d.QueryRow(`SELECT sha256, original_size, compressed_size FROM task_archives WHERE id=$1`, archive.ID).Scan(&afterSHA, &afterOriginal, &afterCompressed); err != nil {
		t.Fatal(err)
	}
	if afterSHA != beforeSHA || afterOriginal != beforeOriginal || afterCompressed != beforeCompressed {
		t.Fatal("disabled startup mutated archive metadata")
	}
	// Enabled restore with the same installation key recovers the plaintext and
	// writes fresh task-AAD ciphertext.
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	d.SetCredentialVault(vault)
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim failed: %v", err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatalf("same-key restore failed: %v", err)
	}
	entries, err := vault.ListTaskCredentialsForAgent(ctx, taskID, domain)
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "cold-synthetic-pw" {
		t.Fatalf("restored credential readback failed (count=%d err=%v)", len(entries), err)
	}
	var restoredCipher string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM task_credentials WHERE task_id=$1`, taskID).Scan(&restoredCipher); err != nil {
		t.Fatal(err)
	}
	if restoredCipher == archivedCipher {
		t.Fatal("restore reused archived ciphertext")
	}
	if _, err := openSecret(testVaultKeyBytes(t), aad, restoredCipher); err != nil {
		t.Fatalf("restored row does not decrypt with installation key: %v", err)
	}
	if _, err := openSecret(newKey, aad, restoredCipher); err == nil {
		t.Fatal("restored row decrypts with an unrelated key")
	}
	_ = plaintext
}

func TestRestoredTaskWithConsumedPackageAcceptedAfterRestart(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	taskID, archive, snapshot, path := archiveColdOnlyTask(t, d, dir, "restored-restart")
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim failed: %v", err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatalf("restore failed: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := d.FailTaskArchiveJob(archive.ID, Restoring, errors.New("fixture metadata cleanup failure")); err != nil {
		t.Fatal(err)
	}
	vault, err := initCredentialVault(dir, d, testVaultGetenv)
	if err != nil {
		t.Fatalf("restart rejected verified restored task with consumed package: %v", err)
	}
	if err := vault.VerifyActiveKey(ctx); err != nil {
		t.Fatalf("verified restored task active key check failed: %v", err)
	}
	restored, err := d.IsTaskArchiveRestored(archive.ID)
	if err != nil || !restored {
		t.Fatalf("restored verification state = %v err=%v", restored, err)
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatalf("restore metadata retry failed: %v", err)
	}
	entries, err := vault.ListTaskCredentialsForAgent(ctx, taskID, "restored-restart.example.test")
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "cold-synthetic-pw" {
		t.Fatalf("restored credential readback count=%d err=%v", len(entries), err)
	}
}

func TestCredentialVaultDisabledRestoreRefusesWithoutConsumingPackage(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	taskID, archive, snapshot, path := archiveColdOnlyTask(t, d, dir, "disabled-restore")
	if err := d.SetBool(SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ClaimTaskArchiveJob(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); !errors.Is(err, ErrCredentialVaultDisabled) {
		t.Fatalf("disabled restore error = %v, want ErrCredentialVaultDisabled", err)
	}
	var live int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("disabled restore wrote live credentials=%d err=%v", live, err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("disabled restore consumed package: %v", err)
	}
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatalf("enabled restore retry failed: %v", err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&live); err != nil || live != 1 {
		t.Fatalf("enabled restore rows=%d err=%v", live, err)
	}
}

func TestPreexistingVaultlessArchiveAcceptedWithoutBackfill(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	taskID, queuedArchive, _, path := archiveColdOnlyTask(t, d, dir, "vaultless-archive")
	archive, err := d.GetTaskArchive(queuedArchive.ID)
	if err != nil || archive == nil {
		t.Fatal(err)
	}
	vaultless := &TaskArchiveSnapshot{
		FormatVersion: TaskArchiveFormatVersion,
		TaskID:        taskID,
		Tables:        map[string]json.RawMessage{},
		DataCounts:    map[string]int64{},
	}
	sha, original, compressed := encodeTestColdPackage(t, path, vaultless)
	if _, err := d.Exec(`UPDATE task_archives SET sha256=$2, original_size=$3, compressed_size=$4, data_counts='{}' WHERE id=$1`,
		archive.ID, sha, original, compressed); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(dir, d, func(string) string { return "" }); err != nil {
		t.Fatalf("genuine pre-vault archive rejected: %v", err)
	}
	var commonRows, taskRows int
	if err := d.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&commonRows); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&taskRows); err != nil {
		t.Fatal(err)
	}
	if commonRows != 0 || taskRows != 0 {
		t.Fatalf("pre-vault archive backfilled vault rows common=%d task=%d", commonRows, taskRows)
	}
}

func TestCredentialKeyFileHardLinkAliasRejectedAtInit(t *testing.T) {
	d := openFreshVaultDB(t)
	key := base64.StdEncoding.EncodeToString(make([]byte, CredentialKeySize))
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "keys", "secret.key")
	if err := os.WriteFile(keyPath, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyEnv := func(string) string { return "" }
	if _, err := initCredentialVault(dir, d, emptyEnv); err != nil {
		t.Fatalf("secure fixture key rejected: %v", err)
	}
	alias := filepath.Join(t.TempDir(), "alias.key")
	if err := os.Link(keyPath, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(dir, d, emptyEnv); !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("hard-linked key file accepted: %v", err)
	}
}

func itoa64(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestCredentialIdentityGrammarAlignedAcrossGoAndSQL(t *testing.T) {
	d := openFreshVaultDB(t)
	for _, good := range []string{"2001:db8:0:0:0:0:0:1", "2001:db8::1", "[2001:db8::1]:8443", "::ffff:192.0.2.1"} {
		if _, err := normalizeCredentialDomain(good); err != nil {
			t.Fatalf("Go rejected valid domain %q: %v", good, err)
		}
		cipher := "enc:v1:AAAA"
		if _, err := d.Exec(`INSERT INTO common_credentials(domain,username,secret_ciphertext) VALUES($1,$2,$3)`, good, "user", cipher); err != nil {
			t.Fatalf("SQL rejected valid domain %q: %v", good, err)
		}
	}
	badDomains := []string{"2001:db8::1::2", "bad_host!:8443", "app.example.test:08443", "app.example.test:0",
		"1.2.3.4::", "1.2.3.4::1", "[1.2.3.4::]:8080", "2001:db8::1.2.3"}
	task, err := d.CreateTaskWithOptions("identity parity", "sql identity fixture", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID := task.ID
	for _, bad := range badDomains {
		if _, err := normalizeCredentialDomain(bad); !errors.Is(err, ErrCredentialInvalid) {
			t.Fatalf("Go accepted invalid domain %q: %v", bad, err)
		}
		if _, err := d.Exec(`INSERT INTO common_credentials(domain,username,secret_ciphertext) VALUES($1,$2,$3)`, bad, "user", "enc:v1:AAAA"); err == nil {
			t.Fatalf("SQL common_credentials accepted invalid domain %q", bad)
		}
		if _, err := d.Exec(`INSERT INTO task_credentials(task_id,domain,username,origin,source,secret_ciphertext) VALUES($1,$2,'user','task','user','enc:v1:AAAA')`, taskID, bad); err == nil {
			t.Fatalf("SQL task_credentials accepted invalid domain %q", bad)
		}
	}
	if _, err := d.Exec(`INSERT INTO common_credentials(domain,username,secret_ciphertext) VALUES('nbsp.example.test',$1,'enc:v1:AAAA')`, "\u00a0"); err == nil {
		t.Fatal("SQL accepted non-breaking-space-only username")
	}
	if _, err := normalizeCredentialUsername("\u00a0"); !errors.Is(err, ErrCredentialInvalid) {
		t.Fatalf("Go accepted non-breaking-space username: %v", err)
	}
}
