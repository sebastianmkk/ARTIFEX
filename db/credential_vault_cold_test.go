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
	"strings"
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

func TestCredentialVaultColdOnlySingleKeyArchiveRestore(t *testing.T) {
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
	if _, err := initCredentialVault(dir, d, func(name string) string {
		switch name {
		case "ARTIFEX_SECRET_KEY":
			return newKeyB64
		case "ARTIFEX_SECRET_KEY_OLD":
			return testVaultKeyB64
		}
		return ""
	}); !errors.Is(err, ErrCredentialKeyMismatch) && !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("wrong active key with matching retired key env error = %v", err)
	}
	sameKeyVault, err := initCredentialVault(dir, d, testVaultGetenv)
	if err != nil {
		t.Fatalf("same-key init failed: %v", err)
	}
	d.SetCredentialVault(sameKeyVault)
	if err := sameKeyVault.VerifyActiveKey(ctx); err != nil {
		t.Fatalf("same-key verification failed: %v", err)
	}
	archiveRows, err := decodeArchiveRows(snapshot.Tables["task_credentials"])
	if err != nil || len(archiveRows) != 1 {
		t.Fatalf("archived credential rows=%d err=%v", len(archiveRows), err)
	}
	archivedCipher, _ := archiveRows[0]["secret_ciphertext"].(string)
	archiveAAD := taskCredentialAAD(taskID, "cold-only.example.test", "cold-user")
	if _, err := openSecret(oldKey, archiveAAD, archivedCipher); err != nil {
		t.Fatalf("archived ciphertext does not decrypt under the same installation key: %v", err)
	}
	fileSHA, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := d.GetTaskArchive(archive.ID)
	if err != nil || updated == nil || updated.SHA256 != fileSHA {
		t.Fatalf("archive checksum mismatch before restore (match=%v err=%v)", err == nil && updated != nil && updated.SHA256 == fileSHA, err)
	}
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
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	entries, err := sameKeyVault.ListTaskCredentialsForAgent(ctx, taskID, "cold-only.example.test")
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "cold-synthetic-pw" {
		t.Fatalf("restored same-key credential readback failed (count=%d err=%v)", len(entries), err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&live); err != nil || live != 1 {
		t.Fatalf("restored live rows = %d err=%v", live, err)
	}
	var cipher string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM task_credentials WHERE task_id=$1`, taskID).Scan(&cipher); err != nil {
		t.Fatal(err)
	}
	if cipher == archivedCipher {
		t.Fatal("restore reused archived ciphertext instead of re-encrypting under task AAD")
	}
	if _, err := openSecret(oldKey, archiveAAD, cipher); err != nil {
		t.Fatalf("restored ciphertext does not decrypt under the same installation key: %v", err)
	}
	if _, err := openSecret(oldKey, taskCredentialAAD(taskID+1, "cold-only.example.test", "cold-user"), cipher); err == nil {
		t.Fatal("restored ciphertext decrypts under a different task AAD")
	}
	// The retired-key env value never becomes an alternate decrypt key.
	if _, err := openSecret(newKey, archiveAAD, archivedCipher); err == nil {
		t.Fatal("archived ciphertext unexpectedly decrypts with an unrelated key")
	}
}

func TestColdArchiveStartupDoesNotRewriteMetadataOrReadOldKey(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	_, archive, _, path := archiveColdOnlyTask(t, d, dir, "single-key-startup")
	beforeBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var beforeSHA string
	var beforeOriginal, beforeCompressed int64
	var beforeCounts string
	if err := d.QueryRow(`SELECT sha256, original_size, compressed_size, data_counts::text FROM task_archives WHERE id=$1`, archive.ID).Scan(&beforeSHA, &beforeOriginal, &beforeCompressed, &beforeCounts); err != nil {
		t.Fatal(err)
	}
	if _, unusedKeyB64 := newTestVaultKey(t); unusedKeyB64 != "" {
		// A mismatched active key with the retired-key env set must fail closed
		// without rewriting the package or metadata.
		if _, err := initCredentialVault(dir, d, func(name string) string {
			switch name {
			case "ARTIFEX_SECRET_KEY":
				return unusedKeyB64
			case "ARTIFEX_SECRET_KEY_OLD":
				return testVaultKeyB64
			}
			return ""
		}); !errors.Is(err, ErrCredentialKeyMismatch) && !errors.Is(err, ErrCredentialVaultKey) {
			t.Fatalf("wrong active key error = %v", err)
		}
	}
	if err := d.SetBool(SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	vault, err := initCredentialVault(dir, d, func(name string) string {
		switch name {
		case "ARTIFEX_SECRET_KEY":
			return testVaultKeyB64
		case "ARTIFEX_SECRET_KEY_OLD":
			return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		}
		return ""
	})
	if err != nil {
		t.Fatalf("disabled same-key startup failed: %v", err)
	}
	if err := vault.VerifyActiveKey(context.Background()); err != nil {
		t.Fatalf("disabled same-key verification failed: %v", err)
	}
	afterBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBytes) != string(beforeBytes) {
		t.Fatal("startup rewrote archived credential package")
	}
	var afterSHA string
	var afterOriginal, afterCompressed int64
	var afterCounts string
	if err := d.QueryRow(`SELECT sha256, original_size, compressed_size, data_counts::text FROM task_archives WHERE id=$1`, archive.ID).Scan(&afterSHA, &afterOriginal, &afterCompressed, &afterCounts); err != nil {
		t.Fatal(err)
	}
	if afterSHA != beforeSHA || afterOriginal != beforeOriginal || afterCompressed != beforeCompressed || afterCounts != beforeCounts {
		t.Fatal("startup mutated archive metadata")
	}
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	if _, err := initCredentialVault(dir, d, testVaultGetenv); err != nil {
		t.Fatalf("enabled same-key startup failed: %v", err)
	}
	if entries, err := os.ReadDir(filepath.Join(dir, "keys")); err == nil {
		for _, entry := range entries {
			if entry.Name() != "secret.key" {
				t.Fatalf("unexpected key directory artifact %q created by startup", entry.Name())
			}
		}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestCredentialVaultMixedLiveAndColdSameKeyRetention(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	vault := d.CredentialVault()
	commonRow, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "mixed-common.example.test", Username: "mixed-user", Password: "mixed-common-pw"})
	if err != nil {
		t.Fatal(err)
	}
	taskID, archive, snapshot, path := archiveColdOnlyTask(t, d, dir, "mixed-cold")
	if snapshot.DataCounts["task_credentials"] != 2 {
		t.Fatalf("mixed archive credential count = %d, want 2", snapshot.DataCounts["task_credentials"])
	}
	var live int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("live rows after mixed archive = %d err=%v", live, err)
	}
	_, otherKeyB64 := newTestVaultKey(t)
	if _, err := initCredentialVault(dir, d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return otherKeyB64
		}
		return ""
	}); !errors.Is(err, ErrCredentialKeyMismatch) && !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("wrong key with live common and cold rows error = %v", err)
	}
	sameKey, err := initCredentialVault(dir, d, testVaultGetenv)
	if err != nil {
		t.Fatalf("single-key verification with live and cold rows failed: %v", err)
	}
	d.SetCredentialVault(sameKey)
	rows, err := decodeArchiveRows(snapshot.Tables["task_credentials"])
	if err != nil || len(rows) != 2 {
		t.Fatalf("archived rows=%d err=%v", len(rows), err)
	}
	for _, row := range rows {
		domain, _ := row["domain"].(string)
		username, _ := row["username"].(string)
		cipher, _ := row["secret_ciphertext"].(string)
		if !strings.HasPrefix(cipher, credentialEnvelopePrefix) {
			t.Fatal("archived row lacks encrypted envelope")
		}
		if _, err := openSecret(testVaultKeyBytes(t), taskCredentialAAD(taskID, domain, username), cipher); err != nil {
			t.Fatalf("archived row does not decrypt under single installation key: %v", err)
		}
	}
	var storedCommon string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, commonRow.ID).Scan(&storedCommon); err != nil {
		t.Fatal(err)
	}
	if _, err := openSecret(testVaultKeyBytes(t), commonCredentialAAD("mixed-common.example.test", "mixed-user"), storedCommon); err != nil {
		t.Fatalf("live common row does not decrypt under single installation key: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("archive package missing before restore: %v", err)
	}

	// Final retention deletion removes the cold task and all credential rows
	// while the installation-level common source row remains.
	if _, err := d.QueueTaskArchiveDelete(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Deleting {
		t.Fatalf("delete claim failed: %v", err)
	}
	purge, err := d.DeleteTaskArchiveStubWithPurge(archive.ID, nil)
	if err != nil || purge == nil || purge.ArchiveID != archive.ID {
		t.Fatalf("final retention delete failed: purge=%+v err=%v", purge, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("final delete left task credential rows=%d err=%v", live, err)
	}
	var archiveRowsCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, archive.ID).Scan(&archiveRowsCount); err != nil || archiveRowsCount != 0 {
		t.Fatalf("final delete left archive metadata=%d err=%v", archiveRowsCount, err)
	}
	var purgeCount int
	if err := d.QueryRow(`SELECT count(*) FROM task_archive_purges WHERE archive_id=$1`, archive.ID).Scan(&purgeCount); err != nil || purgeCount != 1 {
		t.Fatalf("final delete did not record durable purge outbox rows=%d err=%v", purgeCount, err)
	}
	var commonSurvives int
	if err := d.QueryRow(`SELECT count(*) FROM common_credentials WHERE id=$1`, commonRow.ID).Scan(&commonSurvives); err != nil || commonSurvives != 1 {
		t.Fatalf("final delete removed common source row=%d err=%v", commonSurvives, err)
	}
}
