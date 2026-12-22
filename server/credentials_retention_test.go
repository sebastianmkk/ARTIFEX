package server

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	pgdb "github.com/sebastian93921/artifex/db"
)

func credentialRetentionServer(t *testing.T) *Server {
	t.Helper()
	s := keyTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s.ctx = ctx
	s.archiveWake = make(chan struct{}, 1)
	s.taskAgents = map[string]*taskAgentBundle{}
	s.initSideQuestions()
	return s
}

func TestCredentialVaultRetentionWorkerPackageRestoreAndFinalDelete(t *testing.T) {
	s := credentialRetentionServer(t)
	ctx := s.ctx
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	vault := s.m.pg.CredentialVault()
	if _, err := vault.UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{Domain: "vault-ret-common.example.test", Username: "common-user", Password: "ret-common-secret"}); err != nil {
		t.Fatal(err)
	}
	commonRow, err := vault.ListCommonCredentialMetadata(ctx, "vault-ret-common.example.test", "", 1, 20)
	if err != nil || commonRow.Total != 1 {
		t.Fatalf("common lookup = %+v err=%v", commonRow, err)
	}

	completed := time.Now().UTC().Add(-60 * 24 * time.Hour).Truncate(time.Microsecond)
	makeCredentialTask := func(name string, extraTaskCred bool) (int64, string) {
		opts := pgdb.TaskCreateOptions{Credentials: []pgdb.TaskCredentialInput{
			{Domain: "vault-ret-init.example.test", Username: "init-user", Password: "ret-initial-secret"},
			{Domain: "vault-ret-empty.example.test", Username: "create-me"},
		}}
		task, err := s.m.CreateTaskWithOptions(name, "retention credential fixture", opts)
		if err != nil {
			t.Fatal(err)
		}
		taskID, _ := strconv.ParseInt(task.ID, 10, 64)
		if _, err := vault.SaveTaskCredential(ctx, taskID, pgdb.TaskCredentialInput{Domain: "vault-ret-agent.example.test", Username: "agent-user", Password: "ret-agent-secret"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.m.pg.Exec(`UPDATE tasks SET created_at=$2,status='done',completed_at=$3 WHERE id=$1`, taskID, completed.Add(-time.Hour), completed); err != nil {
			t.Fatal(err)
		}
		s.engine.StopTask(task.ID)
		return taskID, task.ID
	}

	// Manual archive through the real server worker writes the credential rows
	// into the package, then removes the live rows after archive commit.
	taskA, taskAStr := makeCredentialTask("vault retention restore", true)
	jobA, err := s.m.pg.QueueTaskArchive(taskA)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("archive task A: %v", err)
	}
	jobA, err = s.m.pg.GetTaskArchive(jobA.ID)
	if err != nil || jobA == nil || jobA.State != pgdb.ArchiveReady {
		t.Fatalf("archive A = %+v err=%v", jobA, err)
	}
	var live int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskA).Scan(&live); err != nil || live != 0 {
		t.Fatalf("live credentials after archive A = %d err=%v", live, err)
	}
	if _, err := os.Stat(jobA.ArchivePath); err != nil {
		t.Fatalf("archive package missing: %v", err)
	}
	extracted := filepath.Join(s.m.dir, "test-extract-a")
	if err := extractTaskArchivePackage(s.m.dir, jobA.ArchivePath, jobA.SHA256, extracted); err != nil {
		t.Fatal(err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(extracted, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest pgdb.TaskArchiveSnapshot
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.DataCounts["task_credentials"] != 4 {
		t.Fatalf("archived credential count=%d want 4", manifest.DataCounts["task_credentials"])
	}
	err = filepath.Walk(extracted, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return walkErr
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(raw), "ret-initial-secret") || strings.Contains(string(raw), "ret-common-secret") || strings.Contains(string(raw), "ret-agent-secret") {
			t.Fatalf("archive file %s leaked plaintext credential", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Restore through the worker recovers encrypted credentials.
	if _, err := s.m.pg.QueueTaskArchiveRestore(jobA.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("restore task A: %v", err)
	}
	entries, err := vault.ListTaskCredentialsForAgent(ctx, taskA, "vault-ret-init.example.test")
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "ret-initial-secret" {
		t.Fatalf("restored worker credentials = %+v err=%v", entries, err)
	}
	restoredTask, err := s.m.pg.GetTask(taskA)
	if err != nil || restoredTask == nil || restoredTask.Status != "done" {
		t.Fatalf("restored task = %+v err=%v", restoredTask, err)
	}
	_ = taskAStr
	if _, err := s.m.pg.Exec(`UPDATE tasks SET created_at=now(),completed_at=now() WHERE id=$1`, taskA); err != nil {
		t.Fatal(err)
	}

	// Retention archive + final deletion of a cold task removes all credential data.
	taskB, taskBStr := makeCredentialTask("vault retention delete", true)
	cfg := taskRetentionConfig{Enabled: true, ArchiveAfter: 7 * 24 * time.Hour, DeleteAfter: 30 * 24 * time.Hour, Interval: time.Hour, CycleTimeout: time.Minute, BatchSize: 10}
	now := time.Now().UTC()
	first, err := s.runTaskRetentionCycle(ctx, cfg, now)
	if err != nil || first.ArchiveQueued < 1 {
		t.Fatalf("retention archive queue = %+v err=%v", first, err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("retention archive job: %v", err)
	}
	jobB, err := s.m.pg.GetTaskArchiveByTask(taskB)
	if err != nil || jobB == nil || jobB.State != pgdb.ArchiveReady || jobB.ArchiveCleanupAt == nil {
		t.Fatalf("retention archive B = %+v err=%v", jobB, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskB).Scan(&live); err != nil || live != 0 {
		t.Fatalf("live credentials after retention archive B = %d err=%v", live, err)
	}
	packagePath := jobB.ArchivePath
	if _, err := os.Stat(packagePath); err != nil {
		t.Fatalf("retention package missing: %v", err)
	}
	// Age the confirmed archive as the retention clock would.
	archived := now.Add(-31 * 24 * time.Hour).Truncate(time.Microsecond)
	done := archived.Add(-8 * 24 * time.Hour)
	if _, err := s.m.pg.Exec(`UPDATE tasks SET created_at=$2,completed_at=$3,archived_at=$4,deleted_at=$4 WHERE id=$1`, taskB, done.Add(-time.Hour), done, archived); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE task_archives SET task_completed_at=$2,archived_at=$3,archive_cleanup_at=$3,retention_archive_at=$4,retention_delete_at=$5 WHERE id=$1`, jobB.ID, done, archived, done.Add(7*24*time.Hour), archived.Add(30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Inject final delete failure: archive remains recoverable and retry succeeds.
	if _, err := s.m.pg.Exec(`CREATE OR REPLACE FUNCTION vault_srv_fail_task_delete() RETURNS trigger AS $$
BEGIN IF OLD.id = ` + strconv.FormatInt(taskB, 10) + ` THEN RAISE EXCEPTION 'injected server final delete failure'; END IF; RETURN OLD; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS vault_srv_fail_task_delete ON tasks`)
	if _, err := s.m.pg.Exec(`CREATE TRIGGER vault_srv_fail_task_delete BEFORE DELETE ON tasks FOR EACH ROW EXECUTE FUNCTION vault_srv_fail_task_delete()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS vault_srv_fail_task_delete ON tasks`)
		_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS vault_srv_fail_task_delete()`)
	})
	second, err := s.runTaskRetentionCycle(ctx, cfg, time.Now().UTC())
	if err != nil || second.DeleteQueued < 1 {
		t.Fatalf("retention delete queue = %+v err=%v", second, err)
	}
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("final retention deletion unexpectedly succeeded despite injected failure")
	}
	jobB, err = s.m.pg.GetTaskArchive(jobB.ID)
	if err != nil || jobB == nil || jobB.State != pgdb.DeleteFailed {
		t.Fatalf("failed final delete archive state = %+v err=%v", jobB, err)
	}
	if _, err := os.Stat(packagePath); err != nil {
		t.Fatalf("failed final delete did not restore recoverable package: %v", err)
	}
	_, _ = s.m.pg.Exec(`DROP TRIGGER vault_srv_fail_task_delete ON tasks`)
	third, err := s.runTaskRetentionCycle(ctx, cfg, time.Now().UTC())
	if err != nil || third.DeleteQueued < 1 {
		t.Fatalf("retention delete retry queue = %+v err=%v", third, err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("final retention deletion retry: %v", err)
	}
	if job, err := s.m.pg.GetTaskArchiveByTask(taskB); err != nil || job != nil {
		t.Fatalf("archive metadata remained after final delete: %+v err=%v", job, err)
	}
	if _, err := os.Stat(packagePath); !os.IsNotExist(err) {
		t.Fatalf("archive package remained after final delete: %v", err)
	}
	var remaining int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskB).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("task credential rows after final delete = %d err=%v", remaining, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskB).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("task row after final delete = %d err=%v", remaining, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM common_credentials WHERE id=$1`, commonRow.Items[0].ID).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("common credential affected by task deletion = %d err=%v", remaining, err)
	}
	_ = taskBStr
}

func TestCredentialVaultArchiveFailurePreservesLiveRowsAndBlocksDeletion(t *testing.T) {
	s := credentialRetentionServer(t)
	ctx := s.ctx
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	vault := s.m.pg.CredentialVault()
	task, err := s.m.CreateTaskWithOptions("vault archive fail", "fault injection", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Domain: "vault-fail-arc.example.test", Username: "user", Password: "fail-arc-secret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	completed := time.Now().UTC().Add(-8 * 24 * time.Hour).Truncate(time.Microsecond)
	if _, err := s.m.pg.Exec(`UPDATE tasks SET created_at=$2,status='done',completed_at=$3 WHERE id=$1`, taskID, completed.Add(-time.Hour), completed); err != nil {
		t.Fatal(err)
	}
	s.engine.StopTask(task.ID)
	job, err := s.m.pg.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`CREATE OR REPLACE FUNCTION vault_srv_fail_cred_delete() RETURNS trigger AS $$
BEGIN IF NEW.username='user' OR OLD.username='user' THEN RAISE EXCEPTION 'injected credential archive delete failure'; END IF; RETURN COALESCE(NEW,OLD); END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS vault_srv_fail_cred_delete ON task_credentials`)
	if _, err := s.m.pg.Exec(`CREATE TRIGGER vault_srv_fail_cred_delete BEFORE DELETE ON task_credentials FOR EACH ROW EXECUTE FUNCTION vault_srv_fail_cred_delete()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS vault_srv_fail_cred_delete ON task_credentials`)
		_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS vault_srv_fail_cred_delete()`)
	})
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("archive job unexpectedly succeeded despite injected credential deletion failure")
	}
	failed, err := s.m.pg.GetTaskArchive(job.ID)
	if err != nil || failed == nil || failed.State != pgdb.ArchiveFailed {
		t.Fatalf("failed archive state = %+v err=%v", failed, err)
	}
	var live int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&live); err != nil || live != 1 {
		t.Fatalf("failed archive removed live credentials: %d err=%v", live, err)
	}
	if _, err := s.m.pg.QueueTaskArchiveDelete(job.ID); !errors.Is(err, pgdb.ErrTaskArchiveState) {
		t.Fatalf("failed archive delete queue err=%v", err)
	}
	entries, err := vault.ListTaskCredentialsForAgent(ctx, taskID, "vault-fail-arc.example.test")
	if err != nil || len(entries) != 1 || entries[0].Secret["password"] != "fail-arc-secret" {
		t.Fatalf("live credential unreadable after failed archive: %+v err=%v", entries, err)
	}
	_, _ = s.m.pg.Exec(`DROP TRIGGER vault_srv_fail_cred_delete ON task_credentials`)
	retried, err := s.m.pg.QueueTaskArchive(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("archive retry job: %v", err)
	}
	doneJob, err := s.m.pg.GetTaskArchive(retried.ID)
	if err != nil || doneJob == nil || doneJob.State != pgdb.ArchiveReady {
		t.Fatalf("retried archive = %+v err=%v", doneJob, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("successful retry archive left %d credential rows", live)
	}
}
