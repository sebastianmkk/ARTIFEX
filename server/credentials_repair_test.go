package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/sebastian93921/artifex/agent"
	pgdb "github.com/sebastian93921/artifex/db"
)

func TestTaskArchiveFinalDeleteFilesystemFailureAndRetry(t *testing.T) {
	s := credentialRetentionServer(t)
	ctx := s.ctx
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	makeReadyArchive := func(name string) (int64, *pgdb.TaskArchive) {
		task, err := s.m.CreateTaskWithOptions(name, "final purge fixture", pgdb.TaskCreateOptions{
			Credentials: []pgdb.TaskCredentialInput{{Domain: "purge-" + name + ".example.test", Username: "u", Password: "purge-secret"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		taskID, _ := strconvParseInt(t, task.ID)
		completed := time.Now().UTC().Add(-8 * 24 * time.Hour).Truncate(time.Microsecond)
		if _, err := s.m.pg.Exec(`UPDATE tasks SET created_at=$2,status='done',completed_at=$3 WHERE id=$1`, taskID, completed.Add(-time.Hour), completed); err != nil {
			t.Fatal(err)
		}
		s.engine.StopTask(task.ID)
		if _, err := s.m.pg.QueueTaskArchive(taskID); err != nil {
			t.Fatal(err)
		}
		if err := s.runOneTaskArchiveJob(); err != nil {
			t.Fatal(err)
		}
		job, err := s.m.pg.GetTaskArchiveByTask(taskID)
		if err != nil || job == nil || job.State != pgdb.ArchiveReady || job.ArchivePath == "" {
			t.Fatalf("archive not ready: state=%v err=%v", job, err)
		}
		return taskID, job
	}

	// Removal failure before unlink: metadata transaction rolls back, original
	// package is restored and the job can be retried to completion.
	taskID, job := makeReadyArchive("unlink")
	original, staged := job.ArchivePath, job.ArchivePath+".deleting-"+strconv.FormatInt(job.ID, 10)
	if _, err := s.m.pg.QueueTaskArchiveDelete(job.ID); err != nil {
		t.Fatal(err)
	}
	prevRemove := removeTaskArchiveFile
	removeTaskArchiveFile = func(*taskArchiveFS, string) error { return os.ErrPermission }
	t.Cleanup(func() { removeTaskArchiveFile = prevRemove })
	if err := s.runOneTaskArchiveJob(); err == nil {
		removeTaskArchiveFile = prevRemove
		t.Fatal("final deletion reported success despite package unlink failure")
	}
	failed, err := s.m.pg.GetTaskArchive(job.ID)
	if err != nil || failed == nil || failed.State != pgdb.DeleteFailed {
		t.Fatalf("failed delete state = %v err=%v", failed, err)
	}
	if _, err := os.Stat(original); err != nil {
		removeTaskArchiveFile = prevRemove
		t.Fatalf("original package not restored after failed unlink: %v", err)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		removeTaskArchiveFile = prevRemove
		t.Fatalf("staged package remained after rollback: %v", err)
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		removeTaskArchiveFile = prevRemove
		t.Fatalf("archived credential rows unexpectedly live=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, job.ID).Scan(&rows); err != nil || rows != 1 {
		removeTaskArchiveFile = prevRemove
		t.Fatalf("failed unlink lost archive metadata rows=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskID).Scan(&rows); err != nil || rows != 1 {
		removeTaskArchiveFile = prevRemove
		t.Fatalf("failed unlink lost task row=%d err=%v", rows, err)
	}
	removeTaskArchiveFile = prevRemove
	if _, err := s.m.pg.QueueTaskArchiveDelete(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("delete retry after unlink failure: %v", err)
	}
	if _, err := os.Stat(original); !os.IsNotExist(err) {
		t.Fatalf("original package remained after retry: %v", err)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("staged package remained after retry: %v", err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, job.ID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("archive metadata remained after retry rows=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("credential rows remained after retry rows=%d err=%v", rows, err)
	}

	// Failure reported after unlink is recovered from the dedicated hard-link
	// recovery copy, so the archive package stays restorable until retry.
	taskID2, job2 := makeReadyArchive("postunlink")
	original2, staged2 := job2.ArchivePath, job2.ArchivePath+".deleting-"+strconv.FormatInt(job2.ID, 10)
	if _, err := s.m.pg.QueueTaskArchiveDelete(job2.ID); err != nil {
		t.Fatal(err)
	}
	removeTaskArchiveFile = func(f *taskArchiveFS, path string) error {
		if err := f.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return os.ErrPermission
	}
	if err := s.runOneTaskArchiveJob(); err == nil {
		removeTaskArchiveFile = prevRemove
		t.Fatal("final deletion reported success despite post-unlink failure")
	}
	failed2, err := s.m.pg.GetTaskArchive(job2.ID)
	if err != nil || failed2 == nil || failed2.State != pgdb.DeleteFailed {
		removeTaskArchiveFile = prevRemove
		t.Fatalf("post-unlink delete state = %v err=%v", failed2, err)
	}
	if _, err := os.Stat(original2); err != nil {
		t.Fatalf("recovery copy did not restore original package after unlink error: %v", err)
	}
	if _, err := os.Stat(staged2); !os.IsNotExist(err) {
		t.Fatalf("staged package unexpectedly present after unlink rollback: %v", err)
	}
	if _, err := os.Stat(staged2 + ".recovery"); !os.IsNotExist(err) {
		t.Fatalf("recovery copy unexpectedly present after unlink rollback: %v", err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskID2).Scan(&rows); err != nil || rows != 1 {
		removeTaskArchiveFile = prevRemove
		t.Fatalf("post-unlink rollback failure lost task row=%d err=%v", rows, err)
	}
	removeTaskArchiveFile = prevRemove
	if _, err := s.m.pg.QueueTaskArchiveDelete(job2.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("delete retry after unlink rollback failure: %v", err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, job2.ID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("archive metadata remained after post-unlink retry rows=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskID2).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("task row remained after post-unlink retry rows=%d err=%v", rows, err)
	}
	_ = ctx
}

func TestManagerDisabledStartupSingleKeyFailsClosedAndPreservesRows(t *testing.T) {
	dsn := freshCredentialTestDSN(t)
	t.Setenv("ARTIFEX_PG_DSN", dsn)
	t.Setenv("ARTIFEX_SECRET_KEY", "")
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", "")
	dir := t.TempDir()
	m1, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := m1.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := m1.pg.CredentialVault().UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{
		Domain: "disabled-startup.example.test", Username: "u", Password: "disabled-startup-secret",
	}); err != nil {
		t.Fatal(err)
	}
	var before string
	if err := m1.pg.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE domain='disabled-startup.example.test'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := m1.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	oldRaw, err := os.ReadFile(filepath.Join(dir, "keys", "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	oldKey := string(oldRaw)
	if err := m1.Close(); err != nil {
		t.Fatal(err)
	}
	newKeyBytes := make([]byte, pgdb.CredentialKeySize)
	if _, err := rand.Read(newKeyBytes); err != nil {
		t.Fatal(err)
	}
	newKey := base64.StdEncoding.EncodeToString(newKeyBytes)
	t.Setenv("ARTIFEX_SECRET_KEY", newKey)
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", oldKey)
	if m, err := NewManager(dir, ""); err == nil {
		_ = m.Close()
		t.Fatal("disabled startup accepted mismatched active key with retired key env")
	}
	// Same key from the key file succeeds while disabled; the retired-key env
	// value is ignored and no row is rewritten.
	t.Setenv("ARTIFEX_SECRET_KEY", "")
	m2, err := NewManager(dir, "")
	if err != nil {
		t.Fatalf("disabled same-key startup failed: %v", err)
	}
	defer m2.Close()
	var after string
	if err := m2.pg.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE domain='disabled-startup.example.test'`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("disabled startup rewrote a common credential row")
	}
	if _, err := m2.pg.CredentialVault().ListCommonCredentialMetadata(ctx, "disabled-startup.example.test", "", 1, 20); !errors.Is(err, pgdb.ErrCredentialVaultDisabled) {
		t.Fatalf("disabled read error = %v", err)
	}
	if _, err := m2.pg.CredentialVault().UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{Domain: "disabled-write.example.test", Username: "u", Password: "p"}); !errors.Is(err, pgdb.ErrCredentialVaultDisabled) {
		t.Fatalf("disabled write error = %v", err)
	}
}

func TestCredentialWorkspaceKeyAliasesProtected(t *testing.T) {
	s, _ := credentialAPIServer(t)
	base := s.m.dir
	keysDir := filepath.Join(base, "keys")
	if _, err := os.Stat(filepath.Join(keysDir, "secret.key")); err != nil {
		t.Fatalf("fixture key missing: %v", err)
	}
	if err := os.Symlink(filepath.Join(keysDir, "secret.key"), filepath.Join(base, "alias-key")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keysDir, filepath.Join(base, "alias-keys")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(keysDir, "secret.key"), filepath.Join(base, "hard-key")); err != nil {
		t.Fatal(err)
	}
	keyArtifact := filepath.Join(keysDir, "artifact.json")
	if err := os.WriteFile(keyArtifact, []byte(`{"fixture":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(keyArtifact, filepath.Join(base, "hard-artifact")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "ordinary.txt"), []byte("ordinary workspace file"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"alias-key", "alias-keys", "alias-keys/secret.key", "hard-key", "hard-artifact", "keys", "keys/secret.key", "keys/artifact.json"} {
		if _, ok := s.wsResolve(rel); ok {
			t.Fatalf("workspace resolved protected key alias %q", rel)
		}
	}
	if abs, ok := s.wsResolve("ordinary.txt"); !ok || abs != filepath.Join(base, "ordinary.txt") {
		t.Fatal("workspace rejected ordinary file")
	}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/workspace/read?path=alias-key",
		"/api/workspace/download?path=alias-key",
		"/api/workspace/download?path=hard-key",
		"/api/workspace/read?path=alias-keys/secret.key",
		"/api/workspace/delete?path=alias-key",
	} {
		method := "GET"
		if strings.Contains(path, "delete") {
			method = "DELETE"
		}
		rec := keyRequest(t, h, method, path, token, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("protected workspace route %s status=%d", path, rec.Code)
		}
	}
	listRec := keyRequest(t, h, "GET", "/api/workspace/list?path=", token, "")
	if listRec.Code != http.StatusOK {
		t.Fatalf("workspace list status=%d", listRec.Code)
	}
	for _, hidden := range []string{"alias-key", "alias-keys", "hard-key", "hard-artifact", "keys"} {
		if strings.Contains(listRec.Body.String(), `"name":"`+hidden+`"`) {
			t.Fatalf("workspace list exposed protected key alias %q", hidden)
		}
	}
}

func TestCredentialVaultManagersWithOverlappingTaskIDsStayIsolated(t *testing.T) {
	dsn1 := freshCredentialTestDSN(t)
	dsn2 := freshCredentialTestDSN(t)
	t.Setenv("ARTIFEX_PG_DSN", dsn1)
	t.Setenv("ARTIFEX_SECRET_KEY", "")
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", "")
	m1, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Close()
	if err := m1.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	task1, err := m1.CreateTaskWithOptions("manager one", "isolation", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Domain: "shared-manager.example.test", Username: "same-user", Password: "manager-one-secret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTIFEX_PG_DSN", dsn2)
	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if err := m2.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	task2, err := m2.CreateTaskWithOptions("manager two", "isolation", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Domain: "shared-manager.example.test", Username: "same-user", Password: "manager-two-secret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if task1.ID != task2.ID {
		t.Fatalf("fixture task ids did not overlap: %s vs %s", task1.ID, task2.ID)
	}
	id1, _ := strconvParseInt(t, task1.ID)
	id2, _ := strconvParseInt(t, task2.ID)
	if id1 != id2 {
		t.Fatalf("fixture numeric task ids did not overlap")
	}
	ts1 := agent.NewToolSet(task1.Store, "worker")
	ts1.SetTaskID(id1)
	ts1.SetCredentialVault(m1.pg.CredentialVault())
	ts2 := agent.NewToolSet(task2.Store, "worker")
	ts2.SetTaskID(id2)
	ts2.SetCredentialVault(m2.pg.CredentialVault())
	read := func(ts *agent.ToolSet) string {
		t.Helper()
		var tool actool.CoreTool
		for _, candidate := range ts.WorkerTools() {
			if candidate.Name() == "list_task_credentials" {
				tool = candidate
				break
			}
		}
		if tool == nil {
			t.Fatal("list_task_credentials tool missing")
		}
		raw, _ := json.Marshal(map[string]any{"domain": "shared-manager.example.test"})
		res, err := tool.Call(context.Background(), raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			Credentials []struct {
				Secret map[string]string `json:"secret"`
			} `json:"credentials"`
		}
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil || len(out.Credentials) != 1 {
			t.Fatalf("credential tool result invalid (count=%d err=%v)", len(out.Credentials), err)
		}
		return out.Credentials[0].Secret["password"]
	}
	if got := read(ts1); got != "manager-one-secret" {
		t.Fatal("manager one resolved the wrong vault secret")
	}
	if got := read(ts2); got != "manager-two-secret" {
		t.Fatal("manager two resolved the wrong vault secret")
	}
}

func TestLegacyCredentialImportAPIExplicitReplaceAndConflicts(t *testing.T) {
	s, token := credentialAPIServer(t)
	ctx := context.Background()
	vault := s.m.pg.CredentialVault()
	if _, err := vault.UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{Domain: "api-legacy-conflict.example.test", Username: "existing", Password: "synthetic-current"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`INSERT INTO assets(type, domain, auth) VALUES ('root_domain','api-legacy-conflict.example.test', ARRAY[
		'{"type":"basic","username":"existing","password":"synthetic-legacy-replacement"}'::jsonb,
		'{"type":"basic","username":"fresh","password":"synthetic-legacy-new"}'::jsonb
	])`); err != nil {
		t.Fatal(err)
	}
	h := s.Handler()
	w := keyRequest(t, h, "POST", "/api/credentials/common/import-legacy", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("default import status=%d", w.Code)
	}
	var first pgdb.CredentialImportResult
	decodeJSONBody(t, w.Body.Bytes(), &first)
	if first.Imported != 1 || first.Conflicts != 1 || first.Skipped != 1 || first.Replaced != 0 {
		t.Fatalf("default import result counts imported=%d conflicts=%d skipped=%d replaced=%d", first.Imported, first.Conflicts, first.Skipped, first.Replaced)
	}
	w = keyRequest(t, h, "POST", "/api/credentials/common/import-legacy", token, `{"replace":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("replace import status=%d", w.Code)
	}
	var replaced pgdb.CredentialImportResult
	decodeJSONBody(t, w.Body.Bytes(), &replaced)
	if replaced.Replaced != 2 || replaced.Imported != 2 || replaced.Conflicts != 2 {
		t.Fatalf("replace import result counts replaced=%d imported=%d conflicts=%d", replaced.Replaced, replaced.Imported, replaced.Conflicts)
	}
	w = keyRequest(t, h, "POST", "/api/credentials/common/import-legacy", token, `{"replace":"yes"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("malformed import options status=%d", w.Code)
	}
	task, err := s.m.CreateTaskWithOptions("legacy api readback", "read", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconvParseInt(t, task.ID)
	entries, err := vault.ListTaskCredentialsForAgent(ctx, taskID, "api-legacy-conflict.example.test")
	if err != nil || len(entries) != 2 {
		t.Fatalf("readback entries count=%d", len(entries))
	}
	for _, entry := range entries {
		if entry.Username == "existing" && entry.Secret["password"] != "synthetic-legacy-replacement" {
			t.Fatal("explicit replace did not update conflicting common credential")
		}
	}
}
