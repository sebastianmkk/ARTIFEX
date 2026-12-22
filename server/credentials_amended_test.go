package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sebastian93921/artifex/agent"
	pgdb "github.com/sebastian93921/artifex/db"
	"github.com/sebastian93921/artifex/toolpolicy"
)

func makeReadyCredentialArchive(t *testing.T, s *Server, name string) (int64, *pgdb.TaskArchive) {
	t.Helper()
	task, err := s.m.CreateTaskWithOptions(name, "amended archive fixture", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Domain: "amended-" + name + ".example.test", Username: "fixture-user", Password: "amended-synthetic-secret"}},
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
	if _, err := s.m.pg.QueueTaskArchive(taskID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("archive fixture job: %v", err)
	}
	job, err := s.m.pg.GetTaskArchiveByTask(taskID)
	if err != nil || job == nil || job.State != pgdb.ArchiveReady || job.ArchivePath == "" {
		t.Fatalf("archive fixture not ready: %+v err=%v", job, err)
	}
	return taskID, job
}

func TestTaskArchiveFinalDeleteDeferredCommitFailureRestoresPackageAndRetries(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	taskID, job := makeReadyCredentialArchive(t, s, "deferred-commit")
	original := job.ArchivePath
	staged := original + ".deleting-" + strconv.FormatInt(job.ID, 10)
	recovery := staged + ".recovery"

	fn := "vault_deferred_delete_fail"
	if _, err := s.m.pg.Exec(`CREATE OR REPLACE FUNCTION ` + fn + `() RETURNS trigger AS $$
BEGIN IF OLD.id = ` + strconv.FormatInt(taskID, 10) + ` THEN RAISE EXCEPTION 'injected deferred final delete failure'; END IF; RETURN OLD; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS vault_deferred_delete_fail ON tasks`)
	if _, err := s.m.pg.Exec(`CREATE CONSTRAINT TRIGGER vault_deferred_delete_fail AFTER DELETE ON tasks DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION ` + fn + `()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS vault_deferred_delete_fail ON tasks`)
		_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS ` + fn + `()`)
	})
	if _, err := s.m.pg.QueueTaskArchiveDelete(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("final delete reported success despite deferred COMMIT failure")
	}
	failed, err := s.m.pg.GetTaskArchive(job.ID)
	if err != nil || failed == nil || failed.State != pgdb.DeleteFailed {
		t.Fatalf("deferred failure state=%v err=%v", failed, err)
	}
	if _, err := os.Stat(original); err != nil {
		t.Fatalf("original package not restored after deferred COMMIT failure: %v", err)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatalf("staged package remained after deferred COMMIT failure: %v", err)
	}
	if _, err := os.Stat(recovery); !os.IsNotExist(err) {
		t.Fatalf("recovery copy remained after deferred COMMIT failure: %v", err)
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskID).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("deferred failure lost task row=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, job.ID).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("deferred failure lost archive metadata=%d err=%v", rows, err)
	}

	_, _ = s.m.pg.Exec(`DROP TRIGGER vault_deferred_delete_fail ON tasks`)
	if _, err := s.m.pg.QueueTaskArchiveDelete(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("delete retry after deferred failure: %v", err)
	}
	if _, err := os.Stat(original); !os.IsNotExist(err) {
		t.Fatalf("package remained after successful retry: %v", err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, job.ID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("archive metadata remained after retry=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("task row remained after retry=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("credential rows remained after retry=%d err=%v", rows, err)
	}
}

func TestTaskArchiveFinalDeleteRemovesStagedPackageAndRecoveryCopy(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	taskID, job := makeReadyCredentialArchive(t, s, "staged-recovery-purge")
	original := job.ArchivePath
	staged := original + ".deleting-" + strconv.FormatInt(job.ID, 10)
	recovery := staged + ".recovery"
	if err := os.Rename(original, staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(staged, recovery); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(original)
	unrelated := filepath.Join(dir, "unrelated.txt")
	if err := os.WriteFile(unrelated, []byte("unrelated keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(unrelated) })
	if _, err := s.m.pg.QueueTaskArchiveDelete(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("final delete with staged package and recovery copy: %v", err)
	}
	for _, path := range []string{original, staged, recovery} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("archive package remnant %s remained after expiry: %v", filepath.Base(path), err)
		}
	}
	if raw, err := os.ReadFile(unrelated); err != nil || string(raw) != "unrelated keep" {
		t.Fatalf("unrelated file was modified: %q err=%v", raw, err)
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("task credential rows remained after expiry=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("task row remained after expiry=%d err=%v", rows, err)
	}
}

func TestTaskArchivePackageExcludesCredentialKeyHardLinkAlias(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(s.m.dir, "keys", "secret.key")
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("fixture key missing: %v", err)
	}
	task, err := s.m.CreateTaskWithOptions("key alias archive", "amended key fixture", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Domain: "key-alias.example.test", Username: "fixture-user", Password: "key-alias-synthetic"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	workspace := filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10))
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(keyPath, filepath.Join(workspace, "key-alias.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "ordinary.txt"), []byte("ordinary workspace payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	completed := time.Now().UTC().Add(-8 * 24 * time.Hour).Truncate(time.Microsecond)
	if _, err := s.m.pg.Exec(`UPDATE tasks SET created_at=$2,status='done',completed_at=$3 WHERE id=$1`, taskID, completed.Add(-time.Hour), completed); err != nil {
		t.Fatal(err)
	}
	s.engine.StopTask(task.ID)
	if _, err := s.m.pg.QueueTaskArchive(taskID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("archive with key alias fixture: %v", err)
	}
	job, err := s.m.pg.GetTaskArchiveByTask(taskID)
	if err != nil || job == nil || job.State != pgdb.ArchiveReady {
		t.Fatalf("archive job not ready: %+v err=%v", job, err)
	}
	extracted := filepath.Join(s.m.dir, "extract-key-alias-test")
	t.Cleanup(func() { _ = os.RemoveAll(extracted) })
	if err := extractTaskArchivePackage(s.m.dir, job.ArchivePath, job.SHA256, extracted); err != nil {
		t.Fatal(err)
	}
	aliasFound, ordinaryFound := false, false
	err = filepath.Walk(extracted, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		switch filepath.Base(path) {
		case "key-alias.txt":
			aliasFound = true
		case "ordinary.txt":
			ordinaryFound = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if aliasFound {
		t.Fatal("credential key hard-link alias was included in archive package")
	}
	if !ordinaryFound {
		t.Fatal("ordinary task file missing from archive package")
	}
}

func TestToolSchemaComposedAndRootDefaultsBlockedAtStorageProjectionRuntime(t *testing.T) {
	s, token := credentialAPIServer(t)
	var seedSchema json.RawMessage
	found := false
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != "save_task_credential" {
			continue
		}
		raw, _ := json.Marshal(seed.Schema)
		seedSchema = raw
		agents, _ := json.Marshal(seed.Agents)
		if err := s.m.pg.SeedTool(seed.Key, seed.Desc, raw, agents); err != nil {
			t.Fatal(err)
		}
		found = true
		break
	}
	if !found {
		t.Fatal("save_task_credential seed missing")
	}
	h := s.Handler()
	var base map[string]any
	if err := json.Unmarshal(seedSchema, &base); err != nil {
		t.Fatal(err)
	}
	for name, badSchema := range map[string]map[string]any{
		"root-default": {
			"type": "object", "properties": base["properties"], "required": base["required"],
			"default": map[string]any{"username": "root-default-marker"},
		},
		"composed-default": {
			"type": "object", "properties": base["properties"], "required": base["required"],
			"$defs": map[string]any{"cred": map[string]any{"type": "object", "properties": map[string]any{"password": map[string]any{"type": "string", "default": "composed-default-marker"}}}},
		},
	} {
		body, _ := json.Marshal(map[string]any{"description": "fixture desc", "schema": badSchema, "agents": []string{"worker"}, "enabled": true})
		w := keyRequest(t, h, "PUT", "/api/tools/save_task_credential", token, string(body))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("credential tool %s schema update status=%d body marker-present=%v", name, w.Code, strings.Contains(w.Body.String(), "default-marker"))
		}
	}
	// Simulate a polluted stored row; projection and runtime must strip defaults.
	polluted := map[string]any{
		"type": "object", "properties": base["properties"], "required": base["required"],
		"default": map[string]any{"username": "stored-root-marker"},
		"$defs":   map[string]any{"cred": map[string]any{"default": "stored-composed-marker"}},
	}
	pollutedRaw, _ := json.Marshal(polluted)
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema=$2 WHERE key=$1`, "save_task_credential", pollutedRaw); err != nil {
		t.Fatal(err)
	}
	w := keyRequest(t, h, "GET", "/api/tools", token, "")
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "stored-root-marker") || strings.Contains(w.Body.String(), "stored-composed-marker") {
		t.Fatalf("tools projection exposed or retained credential defaults: status=%d", w.Code)
	}
	stored, err := s.m.pg.GetTool("save_task_credential")
	if err != nil || stored == nil || strings.Contains(string(stored.Schema), "stored-root-marker") ||
		strings.Contains(string(stored.Schema), "stored-composed-marker") || strings.Contains(string(stored.Schema), `"default":`) {
		t.Fatalf("storage projection retained credential defaults: %v", err)
	}
	var runtimeSchema map[string]any
	if err := json.Unmarshal(pollutedRaw, &runtimeSchema); err != nil {
		t.Fatal(err)
	}
	var credentialToolIndex = -1
	baseTools := agent.NewToolSet(nil, "worker").WorkerTools()
	for i, tool := range baseTools {
		if tool.Name() == "save_task_credential" {
			credentialToolIndex = i
			break
		}
	}
	if credentialToolIndex < 0 {
		t.Fatal("save_task_credential missing from worker tools")
	}
	decorated := agent.DecorateTool(baseTools[credentialToolIndex], "fixture desc", runtimeSchema)
	runtimeRaw, _ := json.Marshal(decorated.InputSchema())
	if strings.Contains(string(runtimeRaw), "stored-root-marker") || strings.Contains(string(runtimeRaw), "stored-composed-marker") {
		t.Fatal("runtime decorated credential schema retained a default")
	}
	if err := toolpolicy.RejectSecretDefaults("save_task_credential", decorated.InputSchema()); err != nil {
		t.Fatalf("runtime schema still rejected after sanitize: %v", err)
	}
}

func TestTaskArchiveDisabledRestorePreservesPackageAndWritesNoCredentials(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	taskID, job := makeReadyCredentialArchive(t, s, "disabled-restore")
	if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatal(err)
	}
	// Re-archive state is now restored; create a fresh cold task for the
	// disabled restore path.
	_, ready := makeReadyCredentialArchive(t, s, "disabled-restore-cold")
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchiveRestore(ready.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("disabled restore worker unexpectedly succeeded")
	}
	failed, err := s.m.pg.GetTaskArchive(ready.ID)
	if err != nil || failed == nil || failed.State != pgdb.RestoreFailed {
		t.Fatalf("disabled restore state=%v err=%v", failed, err)
	}
	if _, err := os.Stat(ready.ArchivePath); err != nil {
		t.Fatalf("disabled restore consumed archive package: %v", err)
	}
	var live int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, ready.TaskID).Scan(&live); err != nil || live != 0 {
		t.Fatalf("disabled restore wrote live credential rows=%d err=%v", live, err)
	}
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchiveRestore(ready.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("enabled restore retry failed: %v", err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, ready.TaskID).Scan(&live); err != nil || live != 1 {
		t.Fatalf("enabled restore credential count=%d err=%v", live, err)
	}
	_ = taskID
}

func TestTaskArchiveRestoreMetadataFailureAcceptedAfterRestartAndRetry(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	_, job := makeReadyCredentialArchive(t, s, "restore-metadata-fail")
	if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	// Allow the restore itself, then fail only removal of archive metadata
	// after the package has been consumed.
	if _, err := s.m.pg.Exec(`CREATE OR REPLACE FUNCTION vault_restore_meta_fail() RETURNS trigger AS $$
BEGIN IF OLD.id = ` + strconv.FormatInt(job.ID, 10) + ` THEN RAISE EXCEPTION 'injected restore metadata cleanup failure'; END IF; RETURN OLD; END $$ LANGUAGE plpgsql`); err != nil {
		t.Fatal(err)
	}
	_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS vault_restore_meta_fail ON task_archives`)
	if _, err := s.m.pg.Exec(`CREATE TRIGGER vault_restore_meta_fail BEFORE DELETE ON task_archives FOR EACH ROW EXECUTE FUNCTION vault_restore_meta_fail()`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`DROP TRIGGER IF EXISTS vault_restore_meta_fail ON task_archives`)
		_, _ = s.m.pg.Exec(`DROP FUNCTION IF EXISTS vault_restore_meta_fail()`)
	})
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("restore metadata cleanup failure was not reported")
	}
	failed, err := s.m.pg.GetTaskArchive(job.ID)
	if err != nil || failed == nil || failed.State != pgdb.RestoreFailed {
		t.Fatalf("restore metadata failure state=%v err=%v", failed, err)
	}
	if _, err := os.Stat(job.ArchivePath); !os.IsNotExist(err) {
		t.Fatalf("restore did not consume package before metadata cleanup: %v", err)
	}
	var live int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, job.TaskID).Scan(&live); err != nil || live != 1 {
		t.Fatalf("restored live credential rows=%d err=%v", live, err)
	}
	restarted, err := NewManager(s.m.dir, "")
	if err != nil {
		t.Fatalf("new manager rejected verified restored task after restart: %v", err)
	}
	_ = restarted.Close()
	_, _ = s.m.pg.Exec(`DROP TRIGGER vault_restore_meta_fail ON task_archives`)
	if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("restore metadata retry failed: %v", err)
	}
	var archives int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, job.ID).Scan(&archives); err != nil || archives != 0 {
		t.Fatalf("restore metadata remained after retry=%d err=%v", archives, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, job.TaskID).Scan(&live); err != nil || live != 1 {
		t.Fatalf("credential rows changed on restore retry=%d err=%v", live, err)
	}
}
