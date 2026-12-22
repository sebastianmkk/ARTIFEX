package db

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestColdRotationPostRenameCrashDisabledAndLockHeldStartup(t *testing.T) {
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
	taskID, queuedArchive, snapshot, path := archiveColdOnlyTask(t, d, dir, "post-rename-rotation")
	archive, err := d.GetTaskArchive(queuedArchive.ID)
	if err != nil || archive == nil || archive.SHA256 == "" {
		t.Fatalf("read completed archive fixture: %v", err)
	}
	oldInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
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
	rotatedTables := map[string]json.RawMessage{}
	for k, v := range snapshot.Tables {
		rotatedTables[k] = v
	}
	temp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".rotating-fixture")
	var newSHA string
	var newOriginal, newCompressed int64
	padding := ""
	for attempt := 0; ; attempt++ {
		rows[0]["note"] = padding
		rotatedRows, err := json.Marshal(rows)
		if err != nil {
			t.Fatal(err)
		}
		rotatedTables["task_credentials"] = rotatedRows
		rotatedSnapshot := *snapshot
		rotatedSnapshot.Tables = rotatedTables
		newSHA, newOriginal, newCompressed = encodeTestColdPackage(t, temp, &rotatedSnapshot)
		if newCompressed != oldInfo.Size() {
			break
		}
		if attempt >= 8 {
			t.Fatal("could not create a distinct compressed size for post-rename fixture")
		}
		padding += strings.Repeat("p", 64)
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
	// Crash after rename: the package path now holds the rotated package while
	// the DB still records the old digest/size and the journal references the
	// now-absent temp path.
	if err := os.Rename(temp, path); err != nil {
		t.Fatal(err)
	}
	envWithBoth := func(name string) string {
		switch name {
		case "ARTIFEX_SECRET_KEY":
			return newKeyB64
		case "ARTIFEX_SECRET_KEY_OLD":
			return testVaultKeyB64
		}
		return ""
	}
	if err := d.SetBool(SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(dir, d, envWithBoth); err != nil {
		t.Fatalf("disabled startup after post-rename rotation: %v", err)
	}
	if _, err := os.Stat(journalPath); err != nil {
		t.Fatalf("disabled startup removed rotation journal: %v", err)
	}
	var recordedSHA string
	var recordedCompressed int64
	if err := d.QueryRow(`SELECT sha256, compressed_size FROM task_archives WHERE id=$1`, archive.ID).Scan(&recordedSHA, &recordedCompressed); err != nil {
		t.Fatal(err)
	}
	if recordedSHA != archive.SHA256 || recordedCompressed != archive.CompressedSize {
		t.Fatalf("disabled startup mutated archive metadata: sha=%s size=%d", recordedSHA, recordedCompressed)
	}
	if actual, err := fileSHA256(path); err != nil || actual != newSHA {
		t.Fatalf("post-rename package changed: sha=%s err=%v", actual, err)
	}

	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	locked, lockErr := d.WithTaskArchiveWorkerLock(ctx, func() error {
		if _, err := initCredentialVault(dir, d, envWithBoth); err != nil {
			return err
		}
		if _, err := os.Stat(journalPath); err != nil {
			t.Fatalf("lock-held startup removed rotation journal: %v", err)
		}
		var sha string
		if err := d.QueryRow(`SELECT sha256 FROM task_archives WHERE id=$1`, archive.ID).Scan(&sha); err != nil {
			return err
		}
		if sha != archive.SHA256 {
			t.Fatalf("lock-held startup mutated archive checksum: %s", sha)
		}
		return nil
	})
	if lockErr != nil || !locked {
		t.Fatalf("lock-held init check locked=%v err=%v", locked, lockErr)
	}

	activeOnlyEnv := func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return newKeyB64
		}
		return ""
	}
	vault, err := initCredentialVault(dir, d, activeOnlyEnv)
	if err != nil {
		t.Fatalf("enabled recovery after post-rename crash: %v", err)
	}
	if err := vault.VerifyActiveKey(ctx); err != nil {
		t.Fatalf("active verification after recovery: %v", err)
	}
	if _, err := os.Stat(journalPath); !os.IsNotExist(err) {
		t.Fatalf("rotation journal remained after recovery: %v", err)
	}
	if err := d.QueryRow(`SELECT sha256, compressed_size FROM task_archives WHERE id=$1`, archive.ID).Scan(&recordedSHA, &recordedCompressed); err != nil {
		t.Fatal(err)
	}
	if recordedSHA != newSHA || recordedCompressed != newCompressed {
		t.Fatalf("archive metadata not reconciled: sha=%s size=%d want=%s/%d", recordedSHA, recordedCompressed, newSHA, newCompressed)
	}
}

func TestColdTempReconcilePurgesStagedDeletingTempAndPreservesJournaled(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	_, archive, _, path := archiveColdOnlyTask(t, d, dir, "temp-reconcile")
	root := filepath.Dir(path)
	staged := path + ".deleting-" + itoa64(archive.ID)
	stagedTemp := filepath.Join(root, "."+filepath.Base(staged)+".rotating-deadbeef")
	baseTemp := filepath.Join(root, "."+filepath.Base(path)+".rotating-cafebabe")
	journalTemp := filepath.Join(root, "."+filepath.Base(path)+".rotating-journaled")
	unrelated := filepath.Join(root, "keep.txt")
	for _, file := range []string{stagedTemp, baseTemp, journalTemp, unrelated} {
		if err := os.WriteFile(file, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	journal, _ := json.Marshal(coldRotationJournal{
		ArchiveID: archive.ID, Path: path, Temp: journalTemp,
		OldSHA: archive.SHA256, OldOriginal: archive.OriginalSize, OldCompressed: archive.CompressedSize,
		NewSHA: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", NewOriginal: 1, NewCompressed: 1,
	})
	keysDir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keysDir, 0o700); err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(keysDir, "rotation-"+itoa64(archive.ID)+".json")
	if err := os.WriteFile(journalPath, journal, 0o600); err != nil {
		t.Fatal(err)
	}
	vault := &CredentialVault{db: d, dataDir: dir}
	f, err := vault.openColdFS()
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.reconcileColdTempFiles(context.Background(), f); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	for _, gone := range []string{stagedTemp, baseTemp} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("reconcile kept owned temp %s: %v", filepath.Base(gone), err)
		}
	}
	if _, err := os.Stat(journalTemp); err != nil {
		t.Fatalf("reconcile removed journaled temp: %v", err)
	}
	if raw, err := os.ReadFile(unrelated); err != nil || string(raw) != "fixture" {
		t.Fatalf("reconcile touched unrelated file: %q err=%v", raw, err)
	}

	// PurgeColdRemnants removes both base and staged-delete rotation temps and
	// clears the archive's rotation journal/temp after permanent deletion.
	if err := os.WriteFile(stagedTemp, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(baseTemp, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := vault.purgeColdRemnantsForArchive(context.Background(), archive.ID, path); err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{stagedTemp, baseTemp, journalTemp, journalPath} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("purge kept owned remnant %s: %v", filepath.Base(gone), err)
		}
	}
	if raw, err := os.ReadFile(unrelated); err != nil || string(raw) != "fixture" {
		t.Fatalf("purge touched unrelated file: %q err=%v", raw, err)
	}
}
