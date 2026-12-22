package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/sebastian93921/artifex/agent"
	pgdb "github.com/sebastian93921/artifex/db"
)

func testArchiveFileSHA(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestColdArchiveSameKeyRestoreAndNoMetadataRewrite(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	taskID, job := makeReadyCredentialArchive(t, s, "same-key-archive")
	dir := s.m.dir
	path := job.ArchivePath
	beforeBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var beforeSHA string
	var beforeOriginal, beforeCompressed int64
	if err := s.m.pg.QueryRow(`SELECT sha256, original_size, compressed_size FROM task_archives WHERE id=$1`, job.ID).Scan(&beforeSHA, &beforeOriginal, &beforeCompressed); err != nil {
		t.Fatal(err)
	}
	oldKeyRaw, err := os.ReadFile(filepath.Join(dir, "keys", "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	oldKeyB64 := strings.TrimSpace(string(oldKeyRaw))
	newKeyBytes := make([]byte, pgdb.CredentialKeySize)
	if _, err := rand.Read(newKeyBytes); err != nil {
		t.Fatal(err)
	}
	newKeyB64 := base64.StdEncoding.EncodeToString(newKeyBytes)

	// Disabled same-key startup verifies the cold package without rewriting it.
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTIFEX_SECRET_KEY", "")
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", "")
	if _, err := pgdb.InitCredentialVault(dir, s.m.pg); err != nil {
		t.Fatalf("disabled same-key startup failed: %v", err)
	}
	// A mismatched active key with the retired key in the env must fail closed
	// and leave package bytes and metadata untouched.
	t.Setenv("ARTIFEX_SECRET_KEY", newKeyB64)
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", oldKeyB64)
	if _, err := pgdb.InitCredentialVault(dir, s.m.pg); err == nil {
		t.Fatal("init with mismatched active key and retired key env succeeded")
	}
	afterBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterBytes) != string(beforeBytes) {
		t.Fatal("archive package bytes changed during startup")
	}
	var afterSHA string
	var afterOriginal, afterCompressed int64
	if err := s.m.pg.QueryRow(`SELECT sha256, original_size, compressed_size FROM task_archives WHERE id=$1`, job.ID).Scan(&afterSHA, &afterOriginal, &afterCompressed); err != nil {
		t.Fatal(err)
	}
	if afterSHA != beforeSHA || afterOriginal != beforeOriginal || afterCompressed != beforeCompressed {
		t.Fatal("archive metadata changed during startup")
	}

	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTIFEX_SECRET_KEY", "")
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", "")
	if _, err := s.m.pg.QueueTaskArchiveRestore(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("same-key restore failed: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("restore did not consume archive package: %v", err)
	}
	entry, err := s.m.pg.CredentialVault().GetTaskCredentialForAgent(context.Background(), taskID, "amended_same-key-archive")
	if err != nil || entry.Value != "amended-synthetic-secret" {
		t.Fatalf("restored same-key credential readback err=%v", err)
	}
}

func TestFinalDeleteRecoveryUnlinkFailureDurableRetry(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	taskID, job := makeReadyCredentialArchive(t, s, "purge-recovery-failure")
	original := job.ArchivePath
	staged := original + ".deleting-" + strconv.FormatInt(job.ID, 10)
	recovery := staged + ".recovery"
	if _, err := s.m.pg.QueueTaskArchiveDelete(job.ID); err != nil {
		t.Fatal(err)
	}
	prev := removeTaskArchiveFile
	t.Cleanup(func() { removeTaskArchiveFile = prev })
	removeTaskArchiveFile = func(f *taskArchiveFS, path string) error {
		if strings.HasSuffix(path, ".recovery") {
			return os.ErrPermission
		}
		return prev(f, path)
	}
	if err := s.runOneTaskArchiveJob(); err == nil {
		t.Fatal("final delete reported success despite unconfirmed recovery removal")
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("task row remained after committed delete rows=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_archives WHERE id=$1`, job.ID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("archive row remained after committed delete rows=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("credential rows remained after committed delete rows=%d err=%v", rows, err)
	}
	purges, err := s.m.pg.PendingTaskArchivePurges(context.Background())
	if err != nil || len(purges) != 1 || purges[0].ArchiveID != job.ID {
		t.Fatalf("pending purge row missing: %+v err=%v", purges, err)
	}
	if _, err := os.Stat(recovery); err != nil {
		t.Fatalf("recovery payload should remain pending retry: %v", err)
	}
	if err := s.drainTaskArchivePurgesLocked(); err == nil {
		t.Fatal("pending purge drain reported success while unlink was still failing")
	}
	if _, err := os.Stat(recovery); err != nil {
		t.Fatalf("failed drain removed recovery payload: %v", err)
	}
	removeTaskArchiveFile = prev
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("worker retry after recovery unlink recovered: %v", err)
	}
	for _, path := range []string{original, staged, recovery} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("archive payload %s remained after confirmed purge: %v", filepath.Base(path), err)
		}
	}
	purges, err = s.m.pg.PendingTaskArchivePurges(context.Background())
	if err != nil || len(purges) != 0 {
		t.Fatalf("pending purge row remained: %+v err=%v", purges, err)
	}
}

func TestRecoveryOnlyPreCommitCrashBlocksMissingKeyInit(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	_, job := makeReadyCredentialArchive(t, s, "recovery-missing-key")
	original := job.ArchivePath
	staged := original + ".deleting-" + strconv.FormatInt(job.ID, 10)
	recovery := staged + ".recovery"
	if err := os.Rename(original, staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(staged, recovery); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(staged); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE task_archives SET state='deleting' WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(s.m.dir, "keys", "secret.key")
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTIFEX_SECRET_KEY", "")
	if _, err := pgdb.InitCredentialVault(s.m.dir, s.m.pg); !errors.Is(err, pgdb.ErrCredentialVaultKey) {
		t.Fatalf("missing-key init with recovery-only package error=%v", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("missing-key init generated a replacement key: %v", err)
	}
	if _, err := os.Stat(recovery); err != nil {
		t.Fatalf("recovery package was removed during failed init: %v", err)
	}
}

func TestFinalDeletePurgesStagedAndRecoveryPackageRemnants(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	taskID, job := makeReadyCredentialArchive(t, s, "staged-delete-remnant")
	original := job.ArchivePath
	staged := original + ".deleting-" + strconv.FormatInt(job.ID, 10)
	recovery := staged + ".recovery"
	if err := os.Rename(original, staged); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(original)
	unrelated := filepath.Join(dir, "ordinary-note.txt")
	if err := os.WriteFile(unrelated, []byte("preserve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchiveDelete(job.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.runOneTaskArchiveJob(); err != nil {
		t.Fatalf("final delete with staged package: %v", err)
	}
	for _, path := range []string{original, staged, recovery} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("staged deletion artifact %s remained after expiry: %v", filepath.Base(path), err)
		}
	}
	if raw, err := os.ReadFile(unrelated); err != nil || string(raw) != "preserve" {
		t.Fatalf("unrelated file %s modified: %q err=%v", filepath.Base(unrelated), raw, err)
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("task row remained after expiry rows=%d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, taskID).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("task credential rows remained after expiry rows=%d err=%v", rows, err)
	}
}

func seedToolFromCode(t *testing.T, s *Server, key string) map[string]any {
	t.Helper()
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key != key {
			continue
		}
		raw, err := json.Marshal(seed.Schema)
		if err != nil {
			t.Fatal(err)
		}
		var base map[string]any
		if err := json.Unmarshal(raw, &base); err != nil {
			t.Fatal(err)
		}
		agents, _ := json.Marshal(seed.Agents)
		if err := s.m.pg.SeedTool(seed.Key, seed.Desc, raw, agents); err != nil {
			t.Fatal(err)
		}
		return base
	}
	t.Fatalf("builtin tool seed missing: %s", key)
	return nil
}

func mutateSchema(t *testing.T, base map[string]any, mutate func(map[string]any)) map[string]any {
	t.Helper()
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	mutate(out)
	return out
}

func TestCredentialSchemaBypassesAndShapeEnforcement(t *testing.T) {
	s, token := credentialAPIServer(t)
	h := s.Handler()
	for _, key := range []string{"save_task_credential", "get_task_credential", "list_task_credentials"} {
		base := seedToolFromCode(t, s, key)
		badSchemas := map[string]any{
			"array-root":   []any{map[string]any{"default": "secret-array-root-marker"}},
			"nested-array": map[string]any{"type": "object", "x_nest": []any{[]any{map[string]any{"default": "secret-nested-array-marker"}}}},
			"arbitrary":    mutateSchema(t, base, func(m map[string]any) { m["properties"].(map[string]any)["extra"] = map[string]any{"type": "string"} }),
			"non-object":   "not-an-object",
		}
		field := ""
		switch key {
		case "save_task_credential":
			field = "value"
		case "get_task_credential":
			field = "key"
		}
		if field != "" {
			badSchemas["const-field"] = mutateSchema(t, base, func(m map[string]any) {
				m["properties"].(map[string]any)[field].(map[string]any)["const"] = "secret-const-marker"
			})
			badSchemas["examples"] = mutateSchema(t, base, func(m map[string]any) {
				m["properties"].(map[string]any)[field].(map[string]any)["examples"] = []any{"secret-examples-marker"}
			})
		}
		for name, bad := range badSchemas {
			body, _ := json.Marshal(map[string]any{"description": "fixture", "schema": bad, "agents": []string{"worker"}, "enabled": true})
			w := keyRequest(t, h, "PUT", "/api/tools/"+key, token, string(body))
			if w.Code != http.StatusBadRequest {
				t.Fatalf("%s %s schema status=%d body=%s", key, name, w.Code, w.Body.String())
			}
			stored, err := s.m.pg.GetTool(key)
			if err != nil || stored == nil {
				t.Fatalf("read stored %s: %v", key, err)
			}
			if strings.Contains(string(stored.Schema), "secret-") {
				t.Fatalf("%s %s persisted marker: %s", key, name, stored.Schema)
			}
		}
		if field != "" {
			edited := mutateSchema(t, base, func(m map[string]any) {
				m["properties"].(map[string]any)[field].(map[string]any)["description"] = "operator edited description"
			})
			body, _ := json.Marshal(map[string]any{"description": "fixture", "schema": edited, "agents": []string{"worker"}, "enabled": true})
			w := keyRequest(t, h, "PUT", "/api/tools/"+key, token, string(body))
			if w.Code != http.StatusOK {
				t.Fatalf("%s description edit status=%d body=%s", key, w.Code, w.Body.String())
			}
			stored, err := s.m.pg.GetTool(key)
			if err != nil || stored == nil || !strings.Contains(string(stored.Schema), "operator edited description") {
				t.Fatalf("%s description edit not stored: %v", key, err)
			}
		}
	}
	// Projection of polluted stored rows with array/nested-array schemas must
	// return the canonical object shape without any markers.
	for name, raw := range map[string]string{
		"save_task_credential":  `[{"default":"secret-stored-array-marker"}]`,
		"get_task_credential":   `{"type":"object","x_nest":[[{"default":"secret-stored-nested-marker"}]]}`,
		"list_task_credentials": `{"type":"object","x_nest":[[{"default":"secret-stored-nested-marker"}]]}`,
	} {
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb WHERE key=$1`, name, raw); err != nil {
			t.Fatal(err)
		}
		stored, err := s.m.pg.GetTool(name)
		if err != nil || stored == nil || strings.Contains(string(stored.Schema), "secret-stored-") || !strings.Contains(string(stored.Schema), `"type":"object"`) {
			t.Fatalf("projection of polluted %s schema failed: %s err=%v", name, stored.Schema, err)
		}
	}
	projected := keyRequest(t, h, "GET", "/api/tools", token, "")
	if projected.Code != http.StatusOK || strings.Contains(projected.Body.String(), "secret-stored-") {
		t.Fatalf("tools projection exposed stored marker: status=%d", projected.Code)
	}
}

func TestCustomToolSecretDefaultReturnsHTTP400(t *testing.T) {
	s, token := credentialAPIServer(t)
	h := s.Handler()
	secretDefault := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"api_key": map[string]any{"type": "string", "default": "custom-secret-default-marker"},
		},
	}
	body, _ := json.Marshal(map[string]any{
		"key": "secret_default_tool", "description": "fixture", "schema": secretDefault,
		"agents": []string{"worker"}, "enabled": true, "kind": "command", "exec": map[string]any{"command": "echo ok"},
	})
	w := keyRequest(t, h, "POST", "/api/tools/custom", token, string(body))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("create custom tool with secret default status=%d body=%s", w.Code, w.Body.String())
	}
	if existing, err := s.m.pg.GetTool("secret_default_tool"); err != nil || existing != nil {
		t.Fatalf("rejected custom tool was stored: %+v err=%v", existing, err)
	}
	safeSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"confidence": map[string]any{"type": "number", "default": 0.5},
		},
	}
	safeBody, _ := json.Marshal(map[string]any{
		"key": "safe_custom_tool", "description": "fixture", "schema": safeSchema,
		"agents": []string{"worker"}, "enabled": true, "kind": "command", "exec": map[string]any{"command": "echo ok"},
	})
	if w := keyRequest(t, h, "POST", "/api/tools/custom", token, string(safeBody)); w.Code != http.StatusOK {
		t.Fatalf("create safe custom tool status=%d body=%s", w.Code, w.Body.String())
	}
	updateBody, _ := json.Marshal(map[string]any{
		"description": "fixture", "schema": secretDefault, "agents": []string{"worker"},
		"enabled": true, "kind": "command", "exec": map[string]any{"command": "echo ok"},
	})
	w = keyRequest(t, h, "PUT", "/api/tools/custom/safe_custom_tool", token, string(updateBody))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("update custom tool with secret default status=%d body=%s", w.Code, w.Body.String())
	}
	nonObjectBody, _ := json.Marshal(map[string]any{
		"key": "array_custom_tool", "description": "fixture", "schema": []any{},
		"agents": []string{"worker"}, "enabled": true, "kind": "command", "exec": map[string]any{"command": "echo ok"},
	})
	if w := keyRequest(t, h, "POST", "/api/tools/custom", token, string(nonObjectBody)); w.Code != http.StatusBadRequest {
		t.Fatalf("create custom tool with non-object schema status=%d body=%s", w.Code, w.Body.String())
	}
	stored, err := s.m.pg.GetTool("safe_custom_tool")
	if err != nil || stored == nil || !strings.Contains(string(stored.Schema), "0.5") || strings.Contains(string(stored.Schema), "custom-secret-default") {
		t.Fatalf("safe custom tool schema state wrong: %+v err=%v", stored, err)
	}
}

func TestRecoverTaskArchiveDeletePackagesHonorsPendingPurgeAndRemovesOrphans(t *testing.T) {
	s := credentialRetentionServer(t)
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	_, job := makeReadyCredentialArchive(t, s, "delete-package-recovery")
	original := job.ArchivePath
	staged := original + ".deleting-" + strconv.FormatInt(job.ID, 10)
	recovery := staged + ".recovery"
	if err := os.Rename(original, staged); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(staged, recovery); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(staged); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchiveDelete(job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.ClaimTaskArchiveJob(context.Background()); err != nil {
		t.Fatal(err)
	}
	purge, err := s.m.pg.DeleteTaskArchiveStubWithPurge(job.ID, nil)
	if err != nil || purge == nil {
		t.Fatalf("committed delete stub with purge failed: purge=%+v err=%v", purge, err)
	}
	dir := filepath.Dir(original)
	orphan := filepath.Join(dir, ".task-1-999999.tar.zst.deleting-999999.recovery")
	unrelated := filepath.Join(dir, "unrelated.txt")
	for _, path := range []string{orphan, unrelated} {
		if err := os.WriteFile(path, []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := recoverTaskArchiveDeletePackages(s.m.dir, s.m.pg); err != nil {
		t.Fatalf("delete package recovery: %v", err)
	}
	if _, err := os.Stat(recovery); err != nil {
		t.Fatalf("pending-purge recovery package removed: %v", err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan recovery package remained: %v", err)
	}
	if raw, err := os.ReadFile(unrelated); err != nil || string(raw) != "fixture" {
		t.Fatalf("unrelated file modified: %q err=%v", raw, err)
	}
	if err := s.confirmTaskArchivePurge(purge); err != nil {
		t.Fatalf("confirmed purge failed: %v", err)
	}
	if _, err := os.Stat(recovery); !os.IsNotExist(err) {
		t.Fatalf("recovery package remained after confirmed purge: %v", err)
	}
	purges, err := s.m.pg.PendingTaskArchivePurges(context.Background())
	if err != nil || len(purges) != 0 {
		t.Fatalf("pending purge row remained: %+v err=%v", purges, err)
	}
}
