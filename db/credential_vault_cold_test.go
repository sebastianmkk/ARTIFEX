package db

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func testVaultKeyBytes(t *testing.T) []byte {
	t.Helper()
	key, err := base64.StdEncoding.DecodeString(testVaultKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func encodeTestColdPackage(t *testing.T, path string, snapshot *TaskArchiveSnapshot) (string, int64, int64) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	manifest, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("fixture payload")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	hasher := sha256.New()
	encoder, err := zstd.NewWriter(io.MultiWriter(file, hasher),
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(10)), zstd.WithEncoderCRC(true))
	if err != nil {
		t.Fatal(err)
	}
	writer := tar.NewWriter(encoder)
	for _, entry := range []struct {
		name string
		data []byte
	}{{"manifest.json", manifest}, {"notes.txt", payload}} {
		if err := writer.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o600, Size: int64(len(entry.data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := encoder.Close(); err != nil {
		t.Fatal(err)
	}
	if err := file.Sync(); err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(hasher.Sum(nil)), int64(len(manifest) + len(payload)), info.Size()
}

func readTestColdManifest(t *testing.T, path string) map[string]json.RawMessage {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	decoder, err := zstd.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	reader := tar.NewReader(decoder)
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			t.Fatal("manifest missing")
		}
		if err != nil {
			t.Fatal(err)
		}
		if filepath.ToSlash(filepath.Clean(header.Name)) != "manifest.json" {
			continue
		}
		raw, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		var root map[string]json.RawMessage
		if err := json.Unmarshal(raw, &root); err != nil {
			t.Fatal(err)
		}
		return root
	}
}

func coldSnapshotWithRotatedCredentials(t *testing.T, path string, base *TaskArchiveSnapshot) *TaskArchiveSnapshot {
	t.Helper()
	root := readTestColdManifest(t, path)
	var tables map[string]json.RawMessage
	if err := json.Unmarshal(root["tables"], &tables); err != nil {
		t.Fatal(err)
	}
	out := *base
	out.Tables = map[string]json.RawMessage{}
	for k, v := range base.Tables {
		out.Tables[k] = v
	}
	out.Tables["task_credentials"] = tables["task_credentials"]
	return &out
}

func archiveColdOnlyTask(t *testing.T, d *DB, dir, name string) (int64, *TaskArchive, *TaskArchiveSnapshot, string) {
	t.Helper()
	task, err := d.CreateTaskWithOptions("cold archive", "cold key lifecycle", TaskCreateOptions{
		Credentials: []TaskCredentialInput{{Domain: name + ".example.test", Username: "cold-user", Password: "cold-synthetic-pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(context.Background())
	if err != nil || claimed == nil || claimed.State != Archiving {
		t.Fatalf("archive claim failed: %v", err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "archives", "tasks", name+".tar.zst")
	sha, original, compressed := encodeTestColdPackage(t, path, snapshot)
	if err := d.CompleteTaskArchive(archive.ID, snapshot, path, sha, original, compressed); err != nil {
		t.Fatal(err)
	}
	return task.ID, archive, snapshot, path
}

func newTestVaultKey(t *testing.T) ([]byte, string) {
	t.Helper()
	key := make([]byte, CredentialKeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	return key, base64.StdEncoding.EncodeToString(key)
}

func TestCredentialVaultColdOnlyKeyLifecycleAndActiveRestore(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	oldKey := testVaultKeyBytes(t)
	oldKeyB64 := base64.StdEncoding.EncodeToString(oldKey)
	newKey, newKeyB64 := newTestVaultKey(t)
	taskID, archive, snapshot, path := archiveColdOnlyTask(t, d, dir, "cold-only")
	var live int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("cold archive left live credential rows: %d err=%v", live, err)
	}
	if _, err := initCredentialVault(t.TempDir(), d, func(string) string { return "" }); !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("missing key with cold-only credentials error = %v", err)
	}
	if _, err := initCredentialVault(t.TempDir(), d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return newKeyB64
		}
		return ""
	}); !errors.Is(err, ErrCredentialKeyMismatch) && !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("wrong key with cold-only credentials error = %v", err)
	}
	vaultNew, err := initCredentialVault(dir, d, func(name string) string {
		switch name {
		case "ARTIFEX_SECRET_KEY":
			return newKeyB64
		case "ARTIFEX_SECRET_KEY_OLD":
			return oldKeyB64
		}
		return ""
	})
	if err != nil {
		t.Fatalf("active+previous init failed: %v", err)
	}
	d.SetCredentialVault(vaultNew)
	if err := vaultNew.VerifyActiveKey(ctx); !errors.Is(err, ErrCredentialKeyMismatch) {
		t.Fatalf("active verification before rotation error = %v, want mismatch", err)
	}
	stats, err := vaultNew.Rotate(ctx, 100)
	if err != nil {
		t.Fatalf("cold rotation failed: %v", err)
	}
	if stats.TaskRotated != 1 || stats.TotalEncrypted != 1 {
		t.Fatalf("cold rotation stats = %+v, want one rotated task credential", stats)
	}
	if err := vaultNew.VerifyActiveKey(ctx); err != nil {
		t.Fatalf("active verification after cold rotation: %v", err)
	}
	updated, err := d.GetTaskArchive(archive.ID)
	if err != nil || updated == nil {
		t.Fatal(err)
	}
	actualSHA, err := fileSHA256(path)
	if err != nil || updated.SHA256 != actualSHA {
		t.Fatalf("archive checksum not updated after rotation (want match=%v)", err == nil && updated.SHA256 == actualSHA)
	}
	rotated := coldSnapshotWithRotatedCredentials(t, path, snapshot)
	vaultActiveOnly, err := initCredentialVault(dir, d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return newKeyB64
		}
		return ""
	})
	if err != nil {
		t.Fatalf("active-only init after cold rotation failed: %v", err)
	}
	d.SetCredentialVault(vaultActiveOnly)
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim failed: %v", err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, rotated, 0); err != nil {
		t.Fatalf("active-only restore failed: %v", err)
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	entries, err := vaultActiveOnly.ListTaskCredentialsForAgent(ctx, taskID, "cold-only.example.test")
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "cold-synthetic-pw" {
		t.Fatalf("restored active-only credential readback failed (count=%d err=%v)", len(entries), err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&live); err != nil || live != 1 {
		t.Fatalf("restored live rows = %d err=%v", live, err)
	}
	var cipher string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM task_credentials WHERE task_id=$1`, taskID).Scan(&cipher); err != nil {
		t.Fatal(err)
	}
	aad := taskCredentialAAD(taskID, "cold-only.example.test", "cold-user")
	if _, err := openSecret(newKey, aad, cipher); err != nil {
		t.Fatalf("restored ciphertext does not use active key: %v", err)
	}
	if _, err := openSecret(oldKey, aad, cipher); err == nil {
		t.Fatal("restored ciphertext still decrypts with retired key")
	}
}

func TestCredentialVaultColdRotationResumesAfterInterruptedRestart(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	oldKeyB64 := testVaultKeyB64
	_, newKeyB64 := newTestVaultKey(t)
	_, archive, snapshot, path := archiveColdOnlyTask(t, d, dir, "cold-resume")
	if _, err := d.Exec(`CREATE OR REPLACE FUNCTION vault_rotation_update_fail() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'injected archive checksum update failure'; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	_, _ = d.Exec(`DROP TRIGGER IF EXISTS vault_rotation_update_fail ON task_archives`)
	if _, err := d.Exec(`CREATE TRIGGER vault_rotation_update_fail BEFORE UPDATE ON task_archives FOR EACH ROW WHEN (OLD.id = ` + strconv.FormatInt(archive.ID, 10) + `) EXECUTE FUNCTION vault_rotation_update_fail()`); err != nil {
		t.Fatal(err)
	}
	vaultNew, err := initCredentialVault(dir, d, func(name string) string {
		switch name {
		case "ARTIFEX_SECRET_KEY":
			return newKeyB64
		case "ARTIFEX_SECRET_KEY_OLD":
			return oldKeyB64
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	d.SetCredentialVault(vaultNew)
	if _, err := vaultNew.Rotate(ctx, 100); err == nil {
		t.Fatal("rotation succeeded despite injected archive update failure")
	}
	journal := vaultNew.rotationJournalPath(archive.ID)
	if _, err := os.Stat(journal); err != nil {
		t.Fatalf("rotation journal missing after interrupted commit: %v", err)
	}
	_, _ = d.Exec(`DROP TRIGGER IF EXISTS vault_rotation_update_fail ON task_archives`)
	activeOnly, err := initCredentialVault(dir, d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return newKeyB64
		}
		return ""
	})
	if err != nil {
		t.Fatalf("active-only restart failed to recover interrupted rotation: %v", err)
	}
	d.SetCredentialVault(activeOnly)
	if _, err := os.Stat(journal); !os.IsNotExist(err) {
		t.Fatalf("rotation journal remained after recovery: %v", err)
	}
	actualSHA, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := d.GetTaskArchive(archive.ID)
	if err != nil || updated == nil || updated.SHA256 != actualSHA {
		t.Fatalf("archive checksum not reconciled after rotation recovery (match=%v)", err == nil && updated != nil && updated.SHA256 == actualSHA)
	}
	if err := activeOnly.VerifyActiveKey(ctx); err != nil {
		t.Fatalf("active-only verification after recovery: %v", err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim failed: %v", err)
	}
	rotated := coldSnapshotWithRotatedCredentials(t, path, snapshot)
	if _, err := d.RestoreTaskArchive(archive.ID, rotated, 0); err != nil {
		t.Fatalf("active-only restore after interrupted rotation: %v", err)
	}
}

func TestCredentialVaultMixedLiveAndColdRotation(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	oldKeyB64 := testVaultKeyB64
	_, newKeyB64 := newTestVaultKey(t)
	vault := d.CredentialVault()
	if _, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "mixed-common.example.test", Username: "mixed-user", Password: "mixed-common-pw"}); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("mixed archive", "live and cold", TaskCreateOptions{
		Credentials: []TaskCredentialInput{{Domain: "mixed-task.example.test", Username: "mixed-user", Password: "mixed-task-pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Archiving {
		t.Fatalf("archive claim failed: %v", err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DataCounts["task_credentials"] != 2 {
		t.Fatalf("mixed archive credential count = %d, want 2", snapshot.DataCounts["task_credentials"])
	}
	path := filepath.Join(dir, "archives", "tasks", "mixed.tar.zst")
	sha, original, compressed := encodeTestColdPackage(t, path, snapshot)
	if err := d.CompleteTaskArchive(archive.ID, snapshot, path, sha, original, compressed); err != nil {
		t.Fatal(err)
	}
	vaultNew, err := initCredentialVault(dir, d, func(name string) string {
		switch name {
		case "ARTIFEX_SECRET_KEY":
			return newKeyB64
		case "ARTIFEX_SECRET_KEY_OLD":
			return oldKeyB64
		}
		return ""
	})
	if err != nil {
		t.Fatal(err)
	}
	d.SetCredentialVault(vaultNew)
	stats, err := vaultNew.Rotate(ctx, 100)
	if err != nil {
		t.Fatalf("mixed rotation failed: %v", err)
	}
	if stats.CommonRotated != 1 || stats.TaskRotated != 2 || stats.TotalEncrypted != 3 {
		t.Fatalf("mixed rotation stats = %+v, want common=1 task=2 total=3", stats)
	}
	if err := vaultNew.VerifyActiveKey(ctx); err != nil {
		t.Fatalf("mixed verification after rotation: %v", err)
	}
	if _, err := initCredentialVault(dir, d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return newKeyB64
		}
		return ""
	}); err != nil {
		t.Fatalf("mixed active-only restart failed: %v", err)
	}
	root := readTestColdManifest(t, path)
	var tables map[string]json.RawMessage
	if err := json.Unmarshal(root["tables"], &tables); err != nil {
		t.Fatal(err)
	}
	rows, err := decodeArchiveRows(tables["task_credentials"])
	if err != nil || len(rows) != 2 {
		t.Fatalf("rotated cold rows=%d err=%v", len(rows), err)
	}
	_, newKeyRaw := newTestVaultKeyFromB64(t, newKeyB64)
	for _, row := range rows {
		taskID, _ := jsonInt64(row["task_id"])
		domain, _ := row["domain"].(string)
		username, _ := row["username"].(string)
		cipher, _ := row["secret_ciphertext"].(string)
		aad := taskCredentialAAD(taskID, domain, username)
		if _, err := openSecret(newKeyRaw, aad, cipher); err != nil {
			t.Fatalf("rotated cold row does not decrypt with active key: %v", err)
		}
		if _, err := openSecret(testVaultKeyBytes(t), aad, cipher); err == nil {
			t.Fatal("rotated cold row still decrypts with retired key")
		}
	}
}

func newTestVaultKeyFromB64(t *testing.T, encoded string) (string, []byte) {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return encoded, raw
}
