package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func archiveAndCompleteTask(t *testing.T, d *DB, taskID int64) (*TaskArchive, *TaskArchiveSnapshot) {
	t.Helper()
	archive, err := d.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.vault.SaveTaskCredential(context.Background(), taskID, TaskCredentialInput{Domain: "vault-arc-queued.example.test", Username: "queued", Password: "queued-pw"}); !errors.Is(err, ErrCredentialTaskMissing) {
		t.Fatalf("save while archive queued err=%v, want ErrCredentialTaskMissing", err)
	}
	claimed, err := d.ClaimTaskArchiveJob(context.Background())
	if err != nil || claimed == nil || claimed.ID != archive.ID || claimed.State != Archiving {
		t.Fatalf("claim = %+v err=%v", claimed, err)
	}
	snapshot, err := d.SnapshotTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/vault-cred-test.tar.zst", "fixture-checksum", 10, 5); err != nil {
		t.Fatal(err)
	}
	updated, err := d.GetTaskArchive(archive.ID)
	if err != nil || updated == nil {
		t.Fatalf("updated archive = %+v err=%v", updated, err)
	}
	return updated, snapshot
}

func TestTaskCredentialsArchiveRestoreDeleteAndFaultInjection(t *testing.T) {
	d := openVaultTestDB(t)
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	vault := d.CredentialVault()
	commonRow, err := vault.UpsertCommonCredential(ctx, CommonCredentialInput{Domain: "vault-arc.example.test", Username: "common-user", Password: "arc-common-pw"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM common_credentials WHERE id=$1`, commonRow.ID) })

	task, err := d.CreateTaskWithOptions("vault archive", "verify restore", TaskCreateOptions{
		Credentials: []TaskCredentialInput{
			{Domain: "vault-arc-init.example.test", Username: "init-user", Password: "arc-initial-pw"},
			{Domain: "vault-arc-empty.example.test", Username: "empty-user"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, task.ID)
	if _, err := vault.SaveTaskCredential(ctx, task.ID, TaskCredentialInput{Domain: "vault-arc-agent.example.test", Username: "agent-user", Password: "arc-agent-pw"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, snapshot := archiveAndCompleteTask(t, d, task.ID)
	if snapshot.DataCounts["task_credentials"] != 4 {
		t.Fatalf("archived credential count = %d, want 4", snapshot.DataCounts["task_credentials"])
	}
	rawCreds := string(snapshot.Tables["task_credentials"])
	if !strings.Contains(rawCreds, "enc:v1:") || strings.Contains(rawCreds, "arc-common-pw") || strings.Contains(rawCreds, "arc-initial-pw") || strings.Contains(rawCreds, "arc-agent-pw") {
		t.Fatal("archive snapshot credential payload missing envelope or leaked plaintext")
	}
	var liveRows int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&liveRows); err != nil || liveRows != 0 {
		t.Fatalf("live credential rows after archive = %d err=%v", liveRows, err)
	}
	if archive.State != ArchiveReady {
		t.Fatalf("archive state = %s", archive.State)
	}
	if _, err := vault.SaveTaskCredential(ctx, task.ID, TaskCredentialInput{Domain: "vault-arc-late.example.test", Username: "late", Password: "late-pw"}); !errors.Is(err, ErrCredentialTaskMissing) {
		t.Fatalf("save on archived task err=%v, want ErrCredentialTaskMissing", err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&liveRows); err != nil || liveRows != 0 {
		t.Fatalf("orphan credential after archived save: %d err=%v", liveRows, err)
	}

	// Restore recovers all encrypted rows and re-encrypts them in the transaction.
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore claim = %+v err=%v", claimed, err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&liveRows); err != nil || liveRows != 4 {
		t.Fatalf("restored credential rows = %d err=%v", liveRows, err)
	}
	entries, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, "vault-arc-init.example.test")
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "arc-initial-pw" {
		t.Fatalf("restored initial secret = %+v err=%v", entries, err)
	}
	commonEntries, err := vault.ListTaskCredentialsForAgent(ctx, task.ID, "vault-arc.example.test")
	if err != nil || len(commonEntries) != 1 || commonEntries[0].Secret["password"] != "arc-common-pw" || commonEntries[0].Origin != "common" {
		t.Fatalf("restored common snapshot = %+v err=%v", commonEntries, err)
	}
	restoredCipher := ""
	if err := d.QueryRow(`SELECT secret_ciphertext FROM task_credentials WHERE task_id=$1 AND username='init-user'`, task.ID).Scan(&restoredCipher); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawCreds, restoredCipher) {
		t.Fatal("restore reused archived ciphertext instead of re-encrypting")
	}

	// Changed task ID re-encrypts under the new task AAD in the same transaction.
	target, err := d.CreateTaskWithOptions("vault restore target", "changed task id", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanupTaskOnDB(t, d, target.ID)
	if _, err := d.Exec(`DELETE FROM task_credentials WHERE task_id=$1`, target.ID); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := restoreTaskCredentialsTx(tx, vault, target.ID, snapshot.Tables["task_credentials"]); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	targetEntries, err := vault.ListTaskCredentialsForAgent(ctx, target.ID, "vault-arc-init.example.test")
	if err != nil || len(targetEntries) != 1 || targetEntries[0].Secret["password"] != "arc-initial-pw" {
		t.Fatalf("new-task-id restore = %+v err=%v", targetEntries, err)
	}
	var targetCipher string
	if err := d.QueryRow(`SELECT secret_ciphertext FROM task_credentials WHERE task_id=$1 AND username='init-user'`, target.ID).Scan(&targetCipher); err != nil {
		t.Fatal(err)
	}
	if targetCipher == restoredCipher {
		t.Fatal("changed task id restore reused ciphertext")
	}
	if _, err := openSecret(vault.keys.active, taskCredentialAAD(target.ID, "vault-arc-init.example.test", "init-user"), targetCipher); err != nil {
		t.Fatalf("changed task id ciphertext does not decrypt under new AAD: %v", err)
	}
	if _, err := openSecret(vault.keys.active, taskCredentialAAD(task.ID, "vault-arc-init.example.test", "init-user"), targetCipher); err == nil {
		t.Fatal("changed task id ciphertext decrypts under old task AAD")
	}

	// Restore failure during AAD re-encryption rolls back the whole restore transaction.
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive2, snapshot2 := archiveAndCompleteTask(t, d, task.ID)
	rows, err := decodeArchiveRows(snapshot2.Tables["task_credentials"])
	if err != nil {
		t.Fatal(err)
	}
	origRows, err := decodeArchiveRows(snapshot2.Tables["task_credentials"])
	if err != nil {
		t.Fatal(err)
	}
	rows[0]["secret_ciphertext"] = "enc:v1:AAAA"
	corrupted, _ := json.Marshal(rows)
	snapshot2.Tables["task_credentials"] = corrupted
	if _, err := d.QueueTaskArchiveRestore(archive2.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore2 claim = %+v err=%v", claimed, err)
	}
	if _, err := d.RestoreTaskArchive(archive2.ID, snapshot2, 0); err == nil {
		t.Fatal("corrupted archived credential restored")
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&liveRows); err != nil || liveRows != 0 {
		t.Fatalf("failed restore left partial credential rows: %d err=%v", liveRows, err)
	}
	if err := d.FailTaskArchiveJob(archive2.ID, Restoring, errors.New("fixture restore failure")); err != nil {
		t.Fatal(err)
	}
	// Retrying restore with the intact snapshot recovers the task.
	if _, err := d.QueueTaskArchiveRestore(archive2.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Restoring {
		t.Fatalf("restore2 retry claim = %+v err=%v", claimed, err)
	}
	rows[0]["secret_ciphertext"] = origRows[0]["secret_ciphertext"]
	fixed, _ := json.Marshal(rows)
	snapshot2.Tables["task_credentials"] = fixed
	if _, err := d.RestoreTaskArchive(archive2.ID, snapshot2, 0); err != nil {
		t.Fatalf("retry restore after repair: %v", err)
	}
	if err := d.CompleteTaskArchiveRestore(archive2.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&liveRows); err != nil || liveRows != 4 {
		t.Fatalf("retry restore rows = %d err=%v", liveRows, err)
	}

	// Archive failure before live credential deletion preserves rows and blocks deletion.
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive3, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Archiving {
		t.Fatalf("archive3 claim = %+v err=%v", claimed, err)
	}
	snapshot3, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`CREATE OR REPLACE FUNCTION vault_archive_fail() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'injected archive delete failure'; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	_, _ = d.Exec(`DROP TRIGGER IF EXISTS vault_archive_fail ON task_credentials`)
	if _, err := d.Exec(`CREATE TRIGGER vault_archive_fail BEFORE DELETE ON task_credentials FOR EACH ROW EXECUTE FUNCTION vault_archive_fail()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DROP TRIGGER IF EXISTS vault_archive_fail ON task_credentials`)
		_, _ = d.Exec(`DROP FUNCTION IF EXISTS vault_archive_fail()`)
	})
	if err := d.CompleteTaskArchive(archive3.ID, snapshot3, "/tmp/vault-cred-test3.tar.zst", "fixture-checksum", 10, 5); err == nil {
		t.Fatal("archive completed despite injected credential cleanup failure")
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&liveRows); err != nil || liveRows != 4 {
		t.Fatalf("failed archive deleted live credentials: %d err=%v", liveRows, err)
	}
	if err := d.FailTaskArchiveJob(archive3.ID, Archiving, errors.New("injected archive failure")); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveDelete(archive3.ID); !errors.Is(err, ErrTaskArchiveState) {
		t.Fatalf("failed archive delete err=%v, want ErrTaskArchiveState", err)
	}
	_, _ = d.Exec(`DROP TRIGGER vault_archive_fail ON task_credentials`)
	retried, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatalf("requeue archive: %v", err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.ID != retried.ID || claimed.State != Archiving {
		t.Fatalf("archive retry claim = %+v err=%v", claimed, err)
	}
	if err := d.CompleteTaskArchive(archive3.ID, snapshot3, "/tmp/vault-cred-test3.tar.zst", "fixture-checksum", 10, 5); err != nil {
		t.Fatalf("archive retry: %v", err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&liveRows); err != nil || liveRows != 0 {
		t.Fatalf("successful archive left %d live credential rows", liveRows)
	}

	// Final deletion failure leaves the archive recoverable and a retry removes all rows.
	if _, err := d.QueueTaskArchiveDelete(archive3.ID); err != nil {
		t.Fatal(err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Deleting {
		t.Fatalf("delete claim = %+v err=%v", claimed, err)
	}
	if _, err := d.Exec(`CREATE OR REPLACE FUNCTION vault_task_fail_delete() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'injected final delete failure'; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	_, _ = d.Exec(`DROP TRIGGER IF EXISTS vault_task_fail_delete ON tasks`)
	if _, err := d.Exec(`CREATE TRIGGER vault_task_fail_delete BEFORE DELETE ON tasks FOR EACH ROW EXECUTE FUNCTION vault_task_fail_delete()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DROP TRIGGER IF EXISTS vault_task_fail_delete ON tasks`)
		_, _ = d.Exec(`DROP FUNCTION IF EXISTS vault_task_fail_delete()`)
	})
	if err := d.DeleteTaskArchiveStub(archive3.ID); err == nil {
		t.Fatal("final delete succeeded despite injected failure")
	}
	var archiveStillExists bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_archives WHERE id=$1)`, archive3.ID).Scan(&archiveStillExists); err != nil || !archiveStillExists {
		t.Fatalf("archive lost after final delete failure: %v err=%v", archiveStillExists, err)
	}
	if err := d.FailTaskArchiveJob(archive3.ID, Deleting, errors.New("injected delete failure")); err != nil {
		t.Fatal(err)
	}
	_, _ = d.Exec(`DROP TRIGGER vault_task_fail_delete ON tasks`)
	if _, err := d.QueueTaskArchiveDelete(archive3.ID); err != nil {
		t.Fatalf("retry queue delete: %v", err)
	}
	claimed, err = d.ClaimTaskArchiveJob(ctx)
	if err != nil || claimed == nil || claimed.State != Deleting {
		t.Fatalf("delete retry claim = %+v err=%v", claimed, err)
	}
	if err := d.DeleteTaskArchiveStub(archive3.ID); err != nil {
		t.Fatalf("final delete retry: %v", err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, task.ID).Scan(&liveRows); err != nil || liveRows != 0 {
		t.Fatalf("final delete left %d task credential rows", liveRows)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, archive3.ID).Scan(&liveRows); err != nil || liveRows != 0 {
		t.Fatalf("final delete left archive metadata: %d err=%v", liveRows, err)
	}
	var commonSurvives int
	if err := d.QueryRow(`SELECT count(*) FROM common_credentials WHERE id=$1`, commonRow.ID).Scan(&commonSurvives); err != nil || commonSurvives != 1 {
		t.Fatalf("common credential deleted with task: %d err=%v", commonSurvives, err)
	}

	// Direct permanent task deletion cascades all task credential rows.
	direct, err := d.CreateTaskWithOptions("vault direct delete", "cascade", TaskCreateOptions{
		Credentials: []TaskCredentialInput{{Domain: "vault-direct.example.test", Username: "direct-user", Password: "direct-pw"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.SaveTaskCredential(ctx, direct.ID, TaskCredentialInput{Domain: "vault-direct-agent.example.test", Username: "agent", Password: "direct-agent-pw"}); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(direct.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, direct.ID).Scan(&liveRows); err != nil || liveRows != 0 {
		t.Fatalf("direct deletion left %d credential rows", liveRows)
	}
	if err := d.QueryRow(`SELECT count(*) FROM common_credentials WHERE id=$1`, commonRow.ID).Scan(&commonSurvives); err != nil || commonSurvives != 1 {
		t.Fatalf("direct deletion removed common credential: %d err=%v", commonSurvives, err)
	}
}
