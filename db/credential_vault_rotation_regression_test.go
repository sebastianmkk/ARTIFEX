package db

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestColdArchiveRecoveryOnlySingleKeyFailsClosedAndPreservesPackage(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	_, archive, snapshot, path := archiveColdOnlyTask(t, d, dir, "recovery-only")
	staged := path + ".deleting-" + itoa64(archive.ID)
	recovery := staged + ".recovery"
	if err := os.Rename(path, staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(staged, recovery); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(staged); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state='deleting' WHERE id=$1`, archive.ID); err != nil {
		t.Fatal(err)
	}
	beforeBytes, err := os.ReadFile(recovery)
	if err != nil {
		t.Fatal(err)
	}
	var beforeSHA string
	if err := d.QueryRow(`SELECT sha256 FROM task_archives WHERE id=$1`, archive.ID).Scan(&beforeSHA); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "keys", "secret.key")
	if err := os.Remove(keyPath); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	emptyEnv := func(string) string { return "" }
	if _, err := initCredentialVault(dir, d, emptyEnv); !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("missing-key init with recovery-only package error = %v", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("missing-key init generated a replacement key: %v", err)
	}
	_, otherKeyB64 := newTestVaultKey(t)
	if _, err := initCredentialVault(dir, d, func(name string) string {
		switch name {
		case "ARTIFEX_SECRET_KEY":
			return otherKeyB64
		case "ARTIFEX_SECRET_KEY_OLD":
			return testVaultKeyB64
		}
		return ""
	}); !errors.Is(err, ErrCredentialKeyMismatch) && !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("wrong-key init with recovery-only package error = %v", err)
	}
	if err := d.SetBool(SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	vault, err := initCredentialVault(dir, d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return testVaultKeyB64
		}
		return ""
	})
	if err != nil {
		t.Fatalf("same-key init with recovery-only package failed: %v", err)
	}
	if err := vault.VerifyActiveKey(context.Background()); err != nil {
		t.Fatalf("same-key verification with recovery-only package failed: %v", err)
	}
	afterBytes, err := os.ReadFile(recovery)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBytes) != string(beforeBytes) {
		t.Fatal("same-key startup rewrote recovery package")
	}
	var afterSHA string
	if err := d.QueryRow(`SELECT sha256 FROM task_archives WHERE id=$1`, archive.ID).Scan(&afterSHA); err != nil {
		t.Fatal(err)
	}
	if afterSHA != beforeSHA {
		t.Fatal("same-key startup mutated archive metadata")
	}
	rows, err := decodeArchiveRows(snapshot.Tables["task_credentials"])
	if err != nil || len(rows) != 1 {
		t.Fatalf("recovery package credential rows=%d err=%v", len(rows), err)
	}
	domain, _ := rows[0]["domain"].(string)
	username, _ := rows[0]["username"].(string)
	cipher, _ := rows[0]["secret_ciphertext"].(string)
	if _, err := openSecret(testVaultKeyBytes(t), taskCredentialAAD(archive.TaskID, domain, username), cipher); err != nil {
		t.Fatalf("recovery package ciphertext does not decrypt with same key: %v", err)
	}
}

func TestCredentialVaultSingleKeyArchiveRestoreRearchiveAndRetentionDelete(t *testing.T) {
	d, dir := openVaultTestDBWithDir(t)
	ctx := context.Background()
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("single-key lifecycle", "archive restore retention", TaskCreateOptions{
		Credentials: []TaskCredentialInput{{Domain: "lifecycle.example.test", Username: "lifecycle-user", Password: "lifecycle-secret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	archiveOnce := func(name string) (*TaskArchive, *TaskArchiveSnapshot, string) {
		t.Helper()
		if err := d.SetPaused(task.ID, true); err != nil {
			t.Fatal(err)
		}
		queued, err := d.QueueTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := d.ClaimTaskArchiveJob(ctx)
		if err != nil || claimed == nil || claimed.ID != queued.ID || claimed.State != Archiving {
			t.Fatalf("archive claim failed: %v", err)
		}
		snapshot, err := d.SnapshotTaskArchive(task.ID)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "archives", "tasks", name+".tar.zst")
		sha, original, compressed := encodeTestColdPackage(t, path, snapshot)
		if err := d.CompleteTaskArchive(queued.ID, snapshot, path, sha, original, compressed); err != nil {
			t.Fatal(err)
		}
		ready, err := d.GetTaskArchive(queued.ID)
		if err != nil || ready == nil || ready.State != ArchiveReady {
			t.Fatalf("archive not ready: %+v err=%v", ready, err)
		}
		return ready, snapshot, path
	}

	archive, snapshot, path := archiveOnce("lifecycle-one")
	var live int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("live rows after archive=%d err=%v", live, err)
	}
	coldRows, err := decodeArchiveRows(snapshot.Tables["task_credentials"])
	if err != nil || len(coldRows) != 1 {
		t.Fatalf("cold credential rows=%d err=%v", len(coldRows), err)
	}
	coldCipher, _ := coldRows[0]["secret_ciphertext"].(string)
	aad := taskCredentialAAD(task.ID, "lifecycle.example.test", "lifecycle-user")
	if _, err := openSecret(testVaultKeyBytes(t), aad, coldCipher); err != nil {
		t.Fatalf("cold ciphertext does not decrypt with installation key: %v", err)
	}
	_, otherKeyB64 := newTestVaultKey(t)
	if _, err := initCredentialVault(dir, d, func(name string) string {
		if name == "ARTIFEX_SECRET_KEY" {
			return otherKeyB64
		}
		return ""
	}); !errors.Is(err, ErrCredentialKeyMismatch) && !errors.Is(err, ErrCredentialVaultKey) {
		t.Fatalf("wrong-key init with cold credential error=%v", err)
	}
	if _, err := initCredentialVault(dir, d, testVaultGetenv); err != nil {
		t.Fatalf("same-key init failed: %v", err)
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
	entries, err := d.CredentialVault().ListTaskCredentialsForAgent(ctx, task.ID, "lifecycle.example.test")
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "lifecycle-secret" {
		t.Fatalf("restored credential readback count=%d err=%v", len(entries), err)
	}
	var restoredCipher string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&restoredCipher); err != nil {
		t.Fatal(err)
	}
	if restoredCipher == coldCipher {
		t.Fatal("restore reused archived ciphertext")
	}
	if _, err := openSecret(testVaultKeyBytes(t), aad, restoredCipher); err != nil {
		t.Fatalf("restored ciphertext does not decrypt with installation key: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("archive package missing before final deletion: %v", err)
	}

	archive2, snapshot2, _ := archiveOnce("lifecycle-two")
	if snapshot2.DataCounts["task_credentials"] != 1 {
		t.Fatalf("second archive credential count=%d", snapshot2.DataCounts["task_credentials"])
	}
	if _, err := d.QueueTaskArchiveDelete(archive2.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Deleting {
		t.Fatalf("delete claim failed: %v", err)
	}
	purge, err := d.DeleteTaskArchiveStubWithPurge(archive2.ID, nil)
	if err != nil || purge == nil || purge.ArchiveID != archive2.ID {
		t.Fatalf("final retention delete failed: purge=%+v err=%v", purge, err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("final retention delete left task credential rows=%d err=%v", live, err)
	}
	var archives int
	if err := d.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, archive2.ID).Scan(&archives); err != nil || archives != 0 {
		t.Fatalf("final retention delete left archive metadata=%d err=%v", archives, err)
	}
	var purges int
	if err := d.QueryRow(`SELECT count(*) FROM task_archive_purges WHERE archive_id=$1`, archive2.ID).Scan(&purges); err != nil || purges != 1 {
		t.Fatalf("durable purge outbox rows=%d err=%v", purges, err)
	}
}
