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

	// Corrupted recorded checksum must fail startup/verification/rotation and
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
	newKey, _ := newTestVaultKey(t)
	ring, err := NewCredentialKeyring(newKey, testVaultKeyBytes(t))
	if err != nil {
		t.Fatal(err)
	}
	rot := &CredentialVault{db: d, keys: ring, dataDir: dir}
	if _, err := rot.Rotate(ctx, 100); err == nil {
		t.Fatal("rotation succeeded despite corrupt archive digest")
	}
	var recorded string
	if err := d.QueryRow(`SELECT sha256 FROM task_archives WHERE id=$1`, archive.ID).Scan(&recorded); err != nil || recorded != badSHA {
		t.Fatalf("failed rotation replaced corrupt digest: sha=%s err=%v", recorded, err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET sha256=$2 WHERE id=$1`, archive.ID, realSHA); err != nil {
		t.Fatal(err)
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

func TestColdRotationInterruptedRewriteRecoveryDisabledLockAndActiveOnly(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	oldKey := testVaultKeyBytes(t)
	newKey, newKeyB64 := newTestVaultKey(t)
	taskID, queuedArchive, snapshot, path := archiveColdOnlyTask(t, d, dir, "interrupted-rewrite")
	archive, err := d.GetTaskArchive(queuedArchive.ID)
	if err != nil || archive == nil || archive.SHA256 == "" {
		t.Fatalf("read completed archive fixture: %v", err)
	}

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
	oldCipher, _ := rows[0]["secret_ciphertext"].(string)
	aad := taskCredentialAAD(taskID, domain, username)
	plaintext, err := openSecret(oldKey, aad, oldCipher)
	if err != nil {
		t.Fatal(err)
	}
	rotatedCipher, err := sealSecret(newKey, aad, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	rows[0]["secret_ciphertext"] = rotatedCipher
	rotatedRows, _ := json.Marshal(rows)
	rotatedTables := map[string]json.RawMessage{}
	for k, v := range snapshot.Tables {
		rotatedTables[k] = v
	}
	rotatedTables["task_credentials"] = rotatedRows
	rotatedSnapshot := *snapshot
	rotatedSnapshot.Tables = rotatedTables
	temp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".rotating-fixture")
	newSHA, newOriginal, newCompressed := encodeTestColdPackage(t, temp, &rotatedSnapshot)
	oldInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	journal := coldRotationJournal{
		ArchiveID: archive.ID, Path: path, Temp: temp,
		OldSHA: archive.SHA256, OldOriginal: archive.OriginalSize, OldCompressed: oldInfo.Size(),
		NewSHA: newSHA, NewOriginal: newOriginal, NewCompressed: newCompressed,
	}
	journalRaw, _ := json.Marshal(journal)
	keysDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(keysDir, "rotation-"+itoa64(archive.ID)+".json")
	if err := os.WriteFile(journalPath, journalRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Disabled startup must not mutate metadata, package, journal or temp.
	if err := d.SetBool(SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	disabledEnv := func(name string) string {
		switch name {
		case "ARTIFEX_SECRET_KEY":
			return newKeyB64
		case "ARTIFEX_SECRET_KEY_OLD":
			return testVaultKeyB64
		}
		return ""
	}
	if _, err := initCredentialVault(dir, d, disabledEnv); err != nil {
		t.Fatalf("disabled startup with pending journal failed: %v", err)
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("disabled startup removed rotation journal: %v", err)
	}
	if _, err := os.Stat(temp); err != nil {
		t.Fatalf("disabled startup removed rotation temp: %v", err)
	}
	var recordedSHA string
	if err := d.QueryRow(`SELECT sha256 FROM task_archives WHERE id=$1`, archive.ID).Scan(&recordedSHA); err != nil || recordedSHA != archive.SHA256 {
		t.Fatalf("disabled startup mutated archive checksum: %s err=%v", recordedSHA, err)
	}

	// Enabled startup while another worker holds the archive lock must defer
	// recovery without rewriting.
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	locked, lockErr := d.WithTaskArchiveWorkerLock(ctx, func() error {
		if _, err := initCredentialVault(dir, d, disabledEnv); err != nil {
			return err
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("lock-held startup removed rotation journal: %v", err)
		}
		if err := d.QueryRow(`SELECT sha256 FROM task_archives WHERE id=$1`, archive.ID).Scan(&recordedSHA); err != nil || recordedSHA != archive.SHA256 {
			t.Fatalf("lock-held startup mutated archive checksum: %s err=%v", recordedSHA, err)
		}
		return nil
	})
	if lockErr != nil || !locked {
		t.Fatalf("lock-held init check locked=%v err=%v", locked, lockErr)
	}

	// Active-only restart completes the interrupted rewrite and verifies all
	// live/cold rows under the new key.
	activeOnlyEnv := func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return newKeyB64
		}
		return ""
	}
	vault, err := initCredentialVault(dir, d, activeOnlyEnv)
	if err != nil {
		t.Fatalf("active-only recovery failed: %v", err)
	}
	if err := vault.VerifyActiveKey(ctx); err != nil {
		t.Fatalf("active-only verification after recovery failed: %v", err)
	}
	if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("rotation journal remained after recovery: %v", err)
	}
	if _, err := os.Stat(temp); !os.IsNotExist(err) {
		t.Fatalf("rotation temp remained after recovery: %v", err)
	}
	if err := d.QueryRow(`SELECT sha256 FROM task_archives WHERE id=$1`, archive.ID).Scan(&recordedSHA); err != nil || recordedSHA != newSHA {
		t.Fatalf("archive checksum not reconciled: got=%s want=%s err=%v", recordedSHA, newSHA, err)
	}
	actualSHA, err := fileSHA256(path)
	if err != nil || actualSHA != newSHA {
		t.Fatalf("package file not replaced by recovery: sha=%s err=%v", actualSHA, err)
	}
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
