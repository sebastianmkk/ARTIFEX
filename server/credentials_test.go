package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	pgdb "github.com/sebastian93921/artifex/db"
)

func credentialAPIServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := keyTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = ctx
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, token
}

func decodeJSONBody(t *testing.T, body []byte, out any) {
	t.Helper()
	if err := json.Unmarshal(body, out); err != nil {
		t.Fatalf("decode JSON: %v body=%s", err, body)
	}
}

func assertNoSecretMaterial(t *testing.T, label, body string, secrets ...string) {
	t.Helper()
	if strings.Contains(body, "enc:v1:") {
		t.Fatalf("%s leaked ciphertext: %s", label, body)
	}
	for _, secret := range secrets {
		if strings.Contains(body, secret) {
			t.Fatalf("%s leaked secret %q: %s", label, secret, body)
		}
	}
}

func TestCredentialVaultAPIMetadataAuthPaginationAndNoMutation(t *testing.T) {
	s, token := credentialAPIServer(t)
	h := s.Handler()
	const tokenSecret = "api-synthetic-token-1"

	// API-03: unauthenticated writes fail and write nothing.
	w := keyRequest(t, h, "PUT", "/api/credentials/common", "", `{"domain":"api-vault.example.test","username":"u","password":"p"}`)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauth put status=%d body=%s", w.Code, w.Body.String())
	}
	// API keys are not operator sessions for the vault API.
	keyResp := keyRequest(t, h, "POST", "/api/api-keys", token, `{"name":"vault-test","scopes":["tasks:read","tasks:write"]}`)
	if keyResp.Code != http.StatusCreated {
		t.Fatalf("api key create status=%d body=%s", keyResp.Code, keyResp.Body.String())
	}
	var apiKey struct {
		Key string `json:"key"`
	}
	decodeJSONBody(t, keyResp.Body.Bytes(), &apiKey)
	apiKeyReq := httptest.NewRequest("PUT", "/api/credentials/common", strings.NewReader(`{"domain":"api-vault.example.test","username":"u","password":"p"}`))
	apiKeyReq.Header.Set("X-API-Key", apiKey.Key)
	apiKeyRec := httptest.NewRecorder()
	h.ServeHTTP(apiKeyRec, apiKeyReq)
	if apiKeyRec.Code != http.StatusForbidden && apiKeyRec.Code != http.StatusBadRequest && apiKeyRec.Code != http.StatusUnauthorized {
		t.Fatalf("api key vault write status=%d body=%s", apiKeyRec.Code, apiKeyRec.Body.String())
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("unauthenticated/api-key write created rows=%d err=%v", rows, err)
	}

	// Create common credential: metadata response only, no plaintext/ciphertext.
	w = keyRequest(t, h, "PUT", "/api/credentials/common", token, fmt.Sprintf(`{"domain":" API-Vault.Example.TEST ","username":" api-user ","auth_type":"bearer","token":%q,"note":"first note"}`, tokenSecret))
	if w.Code != http.StatusOK {
		t.Fatalf("create common status=%d body=%s", w.Code, w.Body.String())
	}
	assertNoSecretMaterial(t, "create common", w.Body.String(), tokenSecret, "api-synthetic-token")
	var created pgdb.CredentialMetadata
	decodeJSONBody(t, w.Body.Bytes(), &created)
	if created.ID <= 0 || created.Domain != "api-vault.example.test" || created.Username != "api-user" || created.AuthType != "bearer" || !created.HasSecret {
		t.Fatalf("created metadata = %+v", created)
	}
	var storedCipher string
	if err := s.m.pg.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, created.ID).Scan(&storedCipher); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedCipher, "enc:v1:") || strings.Contains(storedCipher, tokenSecret) {
		t.Fatalf("stored common ciphertext envelope invalid: %q", storedCipher)
	}

	// Blank secret on edit preserves the existing ciphertext.
	w = keyRequest(t, h, "PUT", "/api/credentials/common", token, fmt.Sprintf(`{"id":%d,"domain":"api-vault.example.test","username":"api-user","auth_type":"basic","note":"edited"}`, created.ID))
	if w.Code != http.StatusOK {
		t.Fatalf("edit common status=%d body=%s", w.Code, w.Body.String())
	}
	assertNoSecretMaterial(t, "edit common", w.Body.String(), tokenSecret, storedCipher)
	var afterCipher string
	if err := s.m.pg.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, created.ID).Scan(&afterCipher); err != nil {
		t.Fatal(err)
	}
	if afterCipher != storedCipher {
		t.Fatal("blank secret edit changed stored ciphertext")
	}

	// Validation errors are 400 and leak nothing.
	for _, body := range []string{
		`{"domain":"api-empty.example.test","username":"u"}`,
		`{"domain":"","username":"u","password":"x"}`,
		`{"domain":"` + strings.Repeat("a", 254) + `.test","username":"u","password":"x"}`,
		`{"domain":"api-long-secret.example.test","username":"u","password":"` + strings.Repeat("p", 33000) + `"}`,
		`not-json`,
	} {
		w = keyRequest(t, h, "PUT", "/api/credentials/common", token, body)
		if w.Code != http.StatusBadRequest && w.Code != http.StatusConflict {
			t.Fatalf("invalid common body status=%d body=%s input=%.80s", w.Code, w.Body.String(), body)
		}
		assertNoSecretMaterial(t, "invalid common", w.Body.String(), "password")
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("invalid common writes changed row count=%d err=%v", rows, err)
	}

	// Add more common rows to exercise bounded metadata pagination, search and filter.
	for i := 0; i < 5; i++ {
		w = keyRequest(t, h, "PUT", "/api/credentials/common", token, fmt.Sprintf(`{"domain":"api-page-%d.example.test","username":"page-user-%d","password":"page-secret-%d"}`, i, i, i))
		if w.Code != http.StatusOK {
			t.Fatalf("page common create status=%d body=%s", w.Code, w.Body.String())
		}
		assertNoSecretMaterial(t, "page common", w.Body.String(), fmt.Sprintf("page-secret-%d", i))
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common?page=1&size=1000", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("list common status=%d body=%s", w.Code, w.Body.String())
	}
	assertNoSecretMaterial(t, "list common", w.Body.String(), tokenSecret, "page-secret")
	var page pgdb.CommonCredentialPage
	decodeJSONBody(t, w.Body.Bytes(), &page)
	if page.Total != 6 || page.Size != 100 || page.Page != 1 || len(page.Items) != 6 {
		t.Fatalf("bounded page = total:%d size:%d page:%d items:%d", page.Total, page.Size, page.Page, len(page.Items))
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common?page=2&size=2", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("list common page2 status=%d", w.Code)
	}
	decodeJSONBody(t, w.Body.Bytes(), &page)
	if page.Page != 2 || page.Size != 2 || len(page.Items) != 2 || page.Total != 6 {
		t.Fatalf("page2 = %+v", page)
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common?q=page-user-3", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("search common status=%d", w.Code)
	}
	decodeJSONBody(t, w.Body.Bytes(), &page)
	if page.Total != 1 || page.Items[0].Username != "page-user-3" {
		t.Fatalf("search page = %+v", page)
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common?domain=API-VAULT.example.test", token, "")
	decodeJSONBody(t, w.Body.Bytes(), &page)
	if page.Total != 1 || page.Items[0].ID != created.ID {
		t.Fatalf("domain filter page = %+v", page)
	}

	if _, err := s.m.pg.Exec(`DELETE FROM common_credentials WHERE domain LIKE 'api-page-%'`); err != nil {
		t.Fatal(err)
	}
	// Create task with optional initial credentials: atomic, metadata-only response.
	var tasksBefore int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksBefore)
	createBody := fmt.Sprintf(`{"description":"api vault task","goal":"verify initial credentials","credentials":[
		{"domain":"api-task.example.test","username":"task-user","password":"task-initial-secret","note":"task note"},
		{"domain":"api-empty.example.test","username":"create-me"}
	]}`)
	w = keyRequest(t, h, "POST", "/api/tasks", token, createBody)
	if w.Code != http.StatusCreated {
		t.Fatalf("create task with credentials status=%d body=%s", w.Code, w.Body.String())
	}
	assertNoSecretMaterial(t, "create task", w.Body.String(), "task-initial-secret", tokenSecret)
	if strings.Contains(w.Body.String(), "page-secret") {
		t.Fatalf("create task response leaked snapshot secret: %s", w.Body.String())
	}
	var createdTask struct {
		ID          string                    `json:"id"`
		Credentials []pgdb.CredentialMetadata `json:"credentials"`
	}
	decodeJSONBody(t, w.Body.Bytes(), &createdTask)
	if createdTask.ID == "" || len(createdTask.Credentials) != 3 {
		t.Fatalf("create task response credentials=%+v body=%s", createdTask.Credentials, w.Body.String())
	}
	origins := map[string]int{}
	for _, meta := range createdTask.Credentials {
		origins[meta.Origin]++
		if !meta.HasSecret && meta.Username != "create-me" {
			t.Fatalf("unexpected missing secret metadata: %+v", meta)
		}
	}
	if origins["task"] != 2 || origins["common"] != 1 {
		t.Fatalf("create task response metadata origins=%v", origins)
	}
	// Invalid credential input fails atomically: no task created.
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"bad creds","goal":"should fail","credentials":[{"domain":"","username":"u","password":"p"}]}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid initial credentials status=%d body=%s", w.Code, w.Body.String())
	}
	var tasksAfter int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksAfter)
	if tasksAfter != tasksBefore+1 {
		t.Fatalf("invalid credential task creation changed tasks %d -> %d", tasksBefore, tasksAfter)
	}
	// Task creation without credentials succeeds.
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"no creds task","goal":"optional credentials"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("create task without credentials status=%d body=%s", w.Code, w.Body.String())
	}

	// GET task credentials: metadata only, optional domain filter, task isolation.
	w = keyRequest(t, h, "GET", "/api/tasks/"+createdTask.ID+"/credentials", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("task credentials status=%d body=%s", w.Code, w.Body.String())
	}
	assertNoSecretMaterial(t, "task credentials", w.Body.String(), "task-initial-secret", tokenSecret, "page-secret")
	var taskCreds struct {
		Items []pgdb.CredentialMetadata `json:"items"`
		Total int                       `json:"total"`
	}
	decodeJSONBody(t, w.Body.Bytes(), &taskCreds)
	if taskCreds.Total != 3 || len(taskCreds.Items) != 3 {
		t.Fatalf("task credential metadata = %+v", taskCreds)
	}
	w = keyRequest(t, h, "GET", "/api/tasks/"+createdTask.ID+"/credentials?domain=API-EMPTY.example.test", token, "")
	decodeJSONBody(t, w.Body.Bytes(), &taskCreds)
	if taskCreds.Total != 1 || taskCreds.Items[0].Username != "create-me" || taskCreds.Items[0].HasSecret {
		t.Fatalf("filtered task credentials = %+v", taskCreds)
	}
	w = keyRequest(t, h, "GET", "/api/tasks/999999999/credentials", token, "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing task credentials status=%d body=%s", w.Code, w.Body.String())
	}
	w = keyRequest(t, h, "GET", "/api/tasks/not-a-task/credentials", token, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid task id credentials status=%d body=%s", w.Code, w.Body.String())
	}

	// CRT-06: no post-creation operator task credential mutation routes exist.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		w = keyRequest(t, h, method, "/api/tasks/"+createdTask.ID+"/credentials", token, `{"domain":"mutate.example.test","username":"u","password":"p"}`)
		if w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
			t.Fatalf("%s task credentials status=%d body=%s, want method not allowed", method, w.Code, w.Body.String())
		}
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, createdTask.ID).Scan(&rows); err != nil || rows != 3 {
		t.Fatalf("mutation attempt changed task credential rows=%d err=%v", rows, err)
	}

	// Delete common entry leaves task snapshot in place; delete missing -> 404.
	w = keyRequest(t, h, "DELETE", "/api/credentials/common/"+strconv.FormatInt(created.ID, 10), token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("delete common status=%d body=%s", w.Code, w.Body.String())
	}
	assertNoSecretMaterial(t, "delete common", w.Body.String(), tokenSecret)
	w = keyRequest(t, h, "DELETE", "/api/credentials/common/"+strconv.FormatInt(created.ID, 10), token, "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("delete missing status=%d body=%s", w.Code, w.Body.String())
	}
	w = keyRequest(t, h, "DELETE", "/api/credentials/common/not-a-number", token, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("delete invalid id status=%d body=%s", w.Code, w.Body.String())
	}
	w = keyRequest(t, h, "GET", "/api/tasks/"+createdTask.ID+"/credentials", token, "")
	decodeJSONBody(t, w.Body.Bytes(), &taskCreds)
	if taskCreds.Total != 3 {
		t.Fatalf("common delete removed task snapshot: %+v", taskCreds)
	}

	// FLG: disabling the vault rejects writes/reads without removing data.
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	w = keyRequest(t, h, "GET", "/api/tasks/"+createdTask.ID+"/credentials", token, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("disabled task credentials status=%d body=%s", w.Code, w.Body.String())
	}
	w = keyRequest(t, h, "PUT", "/api/credentials/common", token, `{"domain":"api-disabled.example.test","username":"u","password":"p"}`)
	if w.Code != http.StatusForbidden {
		t.Fatalf("disabled common put status=%d body=%s", w.Code, w.Body.String())
	}
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"disabled creds","goal":"rejected","credentials":[{"domain":"api-disabled.example.test","username":"u","password":"p"}]}`)
	if w.Code != http.StatusForbidden && w.Code != http.StatusBadRequest {
		t.Fatalf("disabled task create status=%d body=%s", w.Code, w.Body.String())
	}
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"disabled no creds","goal":"legacy path"}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("disabled task create no creds status=%d body=%s", w.Code, w.Body.String())
	}
	var disabledCreds int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=(SELECT max(id) FROM tasks)`).Scan(&disabledCreds)
	if disabledCreds != 0 {
		t.Fatalf("disabled task creation wrote %d credential rows", disabledCreds)
	}
	var vaultRows int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, createdTask.ID).Scan(&vaultRows)
	if vaultRows != 3 {
		t.Fatalf("disable rollback lost task credential rows: %d", vaultRows)
	}
	var totalBeforeEnable int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials`).Scan(&totalBeforeEnable)
	w = keyRequest(t, h, "PUT", "/api/settings", token, `{"credential_vault_enabled":true}`)
	if w.Code != http.StatusOK {
		t.Fatalf("re-enable settings status=%d body=%s", w.Code, w.Body.String())
	}
	// FLG-02: enabling does not create credentials, mutate tasks, or start tasks.
	var rowsAfterEnable int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials`).Scan(&rowsAfterEnable)
	if rowsAfterEnable != totalBeforeEnable {
		t.Fatalf("enabling vault mutated credentials: %d -> %d", totalBeforeEnable, rowsAfterEnable)
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common", token, "")
	if w.Code != http.StatusOK {
		t.Fatalf("re-enabled common list status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestCredentialVaultSettingsDisabledDefault(t *testing.T) {
	s := keyTestServer(t)
	if s.m.pg.GetBool(pgdb.SettingCredentialVaultEnabled, false) {
		t.Fatal("credential vault must default off")
	}
	// Default setting payload exposes the flag without touching DB.
	payload := s.settingsPayload()
	if enabled, ok := payload["credential_vault_enabled"].(bool); !ok || enabled {
		t.Fatalf("settings payload credential_vault_enabled = %v", payload["credential_vault_enabled"])
	}
}

func TestCredentialVaultLogRedactionAndRollbackPreservesKeyMaterial(t *testing.T) {
	s := keyTestServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = ctx
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, true); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(s.m.dir, "keys", "secret.key")
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("key file missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %o", info.Mode().Perm())
	}
	var logBuf strings.Builder
	previousWriter := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(previousWriter)

	h := s.Handler()
	token, _ := signJWT(s.jwtKey)
	const firstSecret = "log-synthetic-secret-1"
	const taskSecret = "log-synthetic-secret-2"
	w := keyRequest(t, h, "PUT", "/api/credentials/common", token, `{"domain":"log-vault.example.test","username":"log-user","password":"`+firstSecret+`"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("log test put status=%d body=%s", w.Code, w.Body.String())
	}
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"log task","goal":"log check","credentials":[{"domain":"log-task.example.test","username":"log-user","password":"`+taskSecret+`"}]}`)
	if w.Code != http.StatusCreated {
		t.Fatalf("log test task status=%d body=%s", w.Code, w.Body.String())
	}
	w = keyRequest(t, h, "PUT", "/api/credentials/common", token, `{"domain":"","username":"log-user","password":"`+firstSecret+`"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("log test invalid status=%d body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(logBuf.String(), firstSecret) || strings.Contains(logBuf.String(), taskSecret) || strings.Contains(logBuf.String(), "enc:v1:") {
		t.Fatalf("logs leaked credential data: %s", logBuf.String())
	}
	// Rollback keeps key material and tables intact.
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("disable removed key file: %v", err)
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("disable removed common rows: %d err=%v", rows, err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials`).Scan(&rows); err != nil || rows < 1 {
		t.Fatalf("disable removed task rows: %d err=%v", rows, err)
	}
}

func freshCredentialTestDSN(t *testing.T) string {
	t.Helper()
	base := os.Getenv("ARTIFEX_PG_DSN")
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		t.Skip("ARTIFEX_PG_DSN required for isolated integration tests")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("artifex_cred_rot_%d", time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE DATABASE "` + name + `"`); err != nil {
		admin.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(`DROP DATABASE IF EXISTS "` + name + `" WITH (FORCE)`)
		admin.Close()
	})
	u.Path = "/" + name
	return u.String()
}

func TestCredentialVaultStartupRotationUsesActiveKeyAfterOldKey(t *testing.T) {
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
	if _, err := m1.pg.CredentialVault().UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{Domain: "rot-start.example.test", Username: "u", Password: "rot-start-secret"}); err != nil {
		t.Fatal(err)
	}
	oldRaw, err := os.ReadFile(filepath.Join(dir, "keys", "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	oldKey := strings.TrimSpace(string(oldRaw))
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
	m2, err := NewManager(dir, "")
	if err != nil {
		t.Fatalf("startup rotation: %v", err)
	}
	if err := m2.pg.CredentialVault().VerifyActiveKey(ctx); err != nil {
		t.Fatalf("startup rotation did not leave all rows on active key: %v", err)
	}
	if err := m2.Close(); err != nil {
		t.Fatal(err)
	}
	// With only the new key (old retired), startup verifies all rows.
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", "")
	m3, err := NewManager(dir, "")
	if err != nil {
		t.Fatalf("startup after old key retired: %v", err)
	}
	defer m3.Close()
	page, err := m3.pg.CredentialVault().ListCommonCredentialMetadata(ctx, "rot-start.example.test", "", 1, 20)
	if err != nil || page.Total != 1 || !page.Items[0].HasSecret {
		t.Fatalf("rotated row lookup = %+v err=%v", page, err)
	}
}
