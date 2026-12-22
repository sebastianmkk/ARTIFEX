package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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
		t.Fatal("decode JSON")
	}
}

func assertNoSecretMaterial(t *testing.T, label, body string, secrets ...string) {
	t.Helper()
	if strings.Contains(body, "enc:v1:") {
		t.Fatal("credential test failure")
	}
	for _, secret := range secrets {
		if strings.Contains(body, secret) {
			t.Fatal("credential test failure")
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
		t.Fatal("unauth put status")
	}
	// API keys are not operator sessions for the vault API.
	keyResp := keyRequest(t, h, "POST", "/api/api-keys", token, `{"name":"vault-test","scopes":["tasks:read","tasks:write"]}`)
	if keyResp.Code != http.StatusCreated {
		t.Fatal("api key create status")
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
		t.Fatal("api key vault write status")
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("unauthenticated/api-key write created rows")
	}

	// Create common credential: metadata response only, no plaintext/ciphertext.
	w = keyRequest(t, h, "PUT", "/api/credentials/common", token, fmt.Sprintf(`{"domain":" API-Vault.Example.TEST ","username":" api-user ","auth_type":"bearer","token":%q,"note":"first note"}`, tokenSecret))
	if w.Code != http.StatusOK {
		t.Fatal("create common status")
	}
	assertNoSecretMaterial(t, "create common", w.Body.String(), tokenSecret, "api-synthetic-token")
	var created pgdb.CredentialMetadata
	decodeJSONBody(t, w.Body.Bytes(), &created)
	if created.ID <= 0 || created.Domain != "api-vault.example.test" || created.Username != "api-user" || created.AuthType != "bearer" || !created.HasSecret {
		t.Fatal("created metadata")
	}
	var storedCipher string
	if err := s.m.pg.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE id=$1`, created.ID).Scan(&storedCipher); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(storedCipher, "enc:v1:") || strings.Contains(storedCipher, tokenSecret) {
		t.Fatal("stored common ciphertext envelope invalid")
	}

	// Blank secret on edit preserves the existing ciphertext.
	w = keyRequest(t, h, "PUT", "/api/credentials/common", token, fmt.Sprintf(`{"id":%d,"domain":"api-vault.example.test","username":"api-user","auth_type":"basic","note":"edited"}`, created.ID))
	if w.Code != http.StatusOK {
		t.Fatal("edit common status")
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
			t.Fatal("invalid common body status")
		}
		assertNoSecretMaterial(t, "invalid common", w.Body.String(), "password")
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("invalid common writes changed row count")
	}

	// Add more common rows to exercise bounded metadata pagination, search and filter.
	for i := 0; i < 5; i++ {
		w = keyRequest(t, h, "PUT", "/api/credentials/common", token, fmt.Sprintf(`{"domain":"api-page-%d.example.test","username":"page-user-%d","password":"page-secret-%d"}`, i, i, i))
		if w.Code != http.StatusOK {
			t.Fatal("page common create status")
		}
		assertNoSecretMaterial(t, "page common", w.Body.String(), fmt.Sprintf("page-secret-%d", i))
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common?page=1&size=1000", token, "")
	if w.Code != http.StatusOK {
		t.Fatal("list common status")
	}
	assertNoSecretMaterial(t, "list common", w.Body.String(), tokenSecret, "page-secret")
	var page pgdb.CommonCredentialPage
	decodeJSONBody(t, w.Body.Bytes(), &page)
	if page.Total != 6 || page.Size != 100 || page.Page != 1 || len(page.Items) != 6 {
		t.Fatal("bounded page = total")
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common?page=2&size=2", token, "")
	if w.Code != http.StatusOK {
		t.Fatal("list common page2 status")
	}
	decodeJSONBody(t, w.Body.Bytes(), &page)
	if page.Page != 2 || page.Size != 2 || len(page.Items) != 2 || page.Total != 6 {
		t.Fatal("page2")
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common?q=page-user-3", token, "")
	if w.Code != http.StatusOK {
		t.Fatal("search common status")
	}
	decodeJSONBody(t, w.Body.Bytes(), &page)
	if page.Total != 1 || page.Items[0].Username != "page-user-3" {
		t.Fatal("search page")
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common?domain=API-VAULT.example.test", token, "")
	decodeJSONBody(t, w.Body.Bytes(), &page)
	if page.Total != 1 || page.Items[0].ID != created.ID {
		t.Fatal("domain filter page")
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
		t.Fatal("create task with credentials status")
	}
	assertNoSecretMaterial(t, "create task", w.Body.String(), "task-initial-secret", tokenSecret)
	if strings.Contains(w.Body.String(), "page-secret") {
		t.Fatal("create task response leaked snapshot secret")
	}
	var createdTask struct {
		ID          string                    `json:"id"`
		Credentials []pgdb.CredentialMetadata `json:"credentials"`
	}
	decodeJSONBody(t, w.Body.Bytes(), &createdTask)
	if createdTask.ID == "" || len(createdTask.Credentials) != 3 {
		t.Fatal("create task response credentials")
	}
	origins := map[string]int{}
	for _, meta := range createdTask.Credentials {
		origins[meta.Origin]++
		if !meta.HasSecret && meta.Username != "create-me" {
			t.Fatal("unexpected missing secret metadata")
		}
	}
	if origins["task"] != 2 || origins["common"] != 1 {
		t.Fatal("create task response metadata origins")
	}
	// Invalid credential input fails atomically: no task created.
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"bad creds","goal":"should fail","credentials":[{"domain":"","username":"u","password":"p"}]}`)
	if w.Code != http.StatusBadRequest {
		t.Fatal("invalid initial credentials status")
	}
	var tasksAfter int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM tasks`).Scan(&tasksAfter)
	if tasksAfter != tasksBefore+1 {
		t.Fatal("invalid credential task creation changed tasks")
	}
	// Task creation without credentials succeeds.
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"no creds task","goal":"optional credentials"}`)
	if w.Code != http.StatusCreated {
		t.Fatal("create task without credentials status")
	}

	// GET task credentials: metadata only, optional domain filter, task isolation.
	w = keyRequest(t, h, "GET", "/api/tasks/"+createdTask.ID+"/credentials", token, "")
	if w.Code != http.StatusOK {
		t.Fatal("task credentials status")
	}
	assertNoSecretMaterial(t, "task credentials", w.Body.String(), "task-initial-secret", tokenSecret, "page-secret")
	var taskCreds struct {
		Items []pgdb.CredentialMetadata `json:"items"`
		Total int                       `json:"total"`
	}
	decodeJSONBody(t, w.Body.Bytes(), &taskCreds)
	if taskCreds.Total != 3 || len(taskCreds.Items) != 3 {
		t.Fatal("task credential metadata")
	}
	w = keyRequest(t, h, "GET", "/api/tasks/"+createdTask.ID+"/credentials?domain=API-EMPTY.example.test", token, "")
	decodeJSONBody(t, w.Body.Bytes(), &taskCreds)
	if taskCreds.Total != 1 || taskCreds.Items[0].Username != "create-me" || taskCreds.Items[0].HasSecret {
		t.Fatal("filtered task credentials")
	}
	w = keyRequest(t, h, "GET", "/api/tasks/999999999/credentials", token, "")
	if w.Code != http.StatusNotFound {
		t.Fatal("missing task credentials status")
	}
	w = keyRequest(t, h, "GET", "/api/tasks/not-a-task/credentials", token, "")
	if w.Code != http.StatusBadRequest {
		t.Fatal("invalid task id credentials status")
	}

	// CRT-06: no post-creation operator task credential mutation routes exist.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		w = keyRequest(t, h, method, "/api/tasks/"+createdTask.ID+"/credentials", token, `{"domain":"mutate.example.test","username":"u","password":"p"}`)
		if w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
			t.Fatal("credential test failure")
		}
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, createdTask.ID).Scan(&rows); err != nil || rows != 3 {
		t.Fatal("mutation attempt changed task credential rows")
	}

	// Delete common entry leaves task snapshot in place; delete missing -> 404.
	w = keyRequest(t, h, "DELETE", "/api/credentials/common/"+strconv.FormatInt(created.ID, 10), token, "")
	if w.Code != http.StatusOK {
		t.Fatal("delete common status")
	}
	assertNoSecretMaterial(t, "delete common", w.Body.String(), tokenSecret)
	w = keyRequest(t, h, "DELETE", "/api/credentials/common/"+strconv.FormatInt(created.ID, 10), token, "")
	if w.Code != http.StatusNotFound {
		t.Fatal("delete missing status")
	}
	w = keyRequest(t, h, "DELETE", "/api/credentials/common/not-a-number", token, "")
	if w.Code != http.StatusBadRequest {
		t.Fatal("delete invalid id status")
	}
	w = keyRequest(t, h, "GET", "/api/tasks/"+createdTask.ID+"/credentials", token, "")
	decodeJSONBody(t, w.Body.Bytes(), &taskCreds)
	if taskCreds.Total != 3 {
		t.Fatal("common delete removed task snapshot")
	}

	// FLG: disabling the vault rejects writes/reads without removing data or mutating tasks.
	var tasksBeforeDisable string
	if err := s.m.pg.QueryRow(`SELECT COALESCE(string_agg(row_to_json(t)::text, '|' ORDER BY t.id), '') FROM (
SELECT id,name,description,goal,status,paused,queued,archived_at,deleted_at,completed_at,updated_at FROM tasks
) t`).Scan(&tasksBeforeDisable); err != nil {
		t.Fatal(err)
	}
	var commonBeforeDisable int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&commonBeforeDisable); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.m.dir, "keys", "secret.key")); err != nil {
		t.Fatal("disable removed key file")
	}
	var tasksAfterDisable string
	if err := s.m.pg.QueryRow(`SELECT COALESCE(string_agg(row_to_json(t)::text, '|' ORDER BY t.id), '') FROM (
SELECT id,name,description,goal,status,paused,queued,archived_at,deleted_at,completed_at,updated_at FROM tasks
) t`).Scan(&tasksAfterDisable); err != nil {
		t.Fatal(err)
	}
	if tasksAfterDisable != tasksBeforeDisable {
		t.Fatal("disabling vault mutated tasks")
	}
	var commonAfterDisable int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&commonAfterDisable); err != nil || commonAfterDisable != commonBeforeDisable {
		t.Fatal("disabling vault removed common rows")
	}
	w = keyRequest(t, h, "GET", "/api/tasks/"+createdTask.ID+"/credentials", token, "")
	if w.Code != http.StatusForbidden {
		t.Fatal("disabled task credentials status")
	}
	w = keyRequest(t, h, "PUT", "/api/credentials/common", token, `{"domain":"api-disabled.example.test","username":"u","password":"p"}`)
	if w.Code != http.StatusForbidden {
		t.Fatal("disabled common put status")
	}
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"disabled creds","goal":"rejected","credentials":[{"domain":"api-disabled.example.test","username":"u","password":"p"}]}`)
	if w.Code != http.StatusForbidden && w.Code != http.StatusBadRequest {
		t.Fatal("disabled task create status")
	}
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"disabled no creds","goal":"legacy path"}`)
	if w.Code != http.StatusCreated {
		t.Fatal("disabled task create no creds status")
	}
	var disabledCreds int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=(SELECT max(id) FROM tasks)`).Scan(&disabledCreds)
	if disabledCreds != 0 {
		t.Fatal("disabled task creation wrote")
	}
	var vaultRows int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE task_id=$1`, createdTask.ID).Scan(&vaultRows)
	if vaultRows != 3 {
		t.Fatal("disable rollback lost task credential rows")
	}
	var totalBeforeEnable int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials`).Scan(&totalBeforeEnable)
	var tasksBeforeEnable, activityBeforeEnable string
	if err := s.m.pg.QueryRow(`SELECT COALESCE(string_agg(row_to_json(t)::text, '|' ORDER BY t.id), '') FROM (
SELECT id,name,description,goal,status,paused,queued,archived_at,deleted_at,completed_at,updated_at FROM tasks
) t`).Scan(&tasksBeforeEnable); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*)::text FROM activity`).Scan(&activityBeforeEnable); err != nil {
		t.Fatal(err)
	}
	w = keyRequest(t, h, "PUT", "/api/settings", token, `{"credential_vault_enabled":true}`)
	if w.Code != http.StatusOK {
		t.Fatal("re-enable settings status")
	}
	// FLG-02: enabling does not create credentials, mutate tasks, or start tasks.
	var rowsAfterEnable int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials`).Scan(&rowsAfterEnable)
	if rowsAfterEnable != totalBeforeEnable {
		t.Fatal("enabling vault mutated credentials")
	}
	var tasksAfterEnable, activityAfterEnable string
	if err := s.m.pg.QueryRow(`SELECT COALESCE(string_agg(row_to_json(t)::text, '|' ORDER BY t.id), '') FROM (
SELECT id,name,description,goal,status,paused,queued,archived_at,deleted_at,completed_at,updated_at FROM tasks
) t`).Scan(&tasksAfterEnable); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*)::text FROM activity`).Scan(&activityAfterEnable); err != nil {
		t.Fatal(err)
	}
	if tasksAfterEnable != tasksBeforeEnable {
		t.Fatal("enabling vault mutated existing task rows")
	}
	if activityAfterEnable != activityBeforeEnable {
		t.Fatal("enabling vault started task activity")
	}
	w = keyRequest(t, h, "GET", "/api/credentials/common", token, "")
	if w.Code != http.StatusOK {
		t.Fatal("re-enabled common list status")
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
		t.Fatal("settings payload credential_vault_enabled")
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
		t.Fatal("key file missing")
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatal("key file mode")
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
		t.Fatal("log test put status")
	}
	w = keyRequest(t, h, "POST", "/api/tasks", token, `{"description":"log task","goal":"log check","credentials":[{"domain":"log-task.example.test","username":"log-user","password":"`+taskSecret+`"}]}`)
	if w.Code != http.StatusCreated {
		t.Fatal("log test task status")
	}
	w = keyRequest(t, h, "PUT", "/api/credentials/common", token, `{"domain":"","username":"log-user","password":"`+firstSecret+`"}`)
	if w.Code != http.StatusBadRequest {
		t.Fatal("log test invalid status")
	}
	if strings.Contains(logBuf.String(), firstSecret) || strings.Contains(logBuf.String(), taskSecret) || strings.Contains(logBuf.String(), "enc:v1:") {
		t.Fatal("logs leaked credential data")
	}
	// Rollback keeps key material and tables intact.
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatal("disable removed key file")
	}
	var rows int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM common_credentials`).Scan(&rows); err != nil || rows != 1 {
		t.Fatal("disable removed common rows")
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials`).Scan(&rows); err != nil || rows < 1 {
		t.Fatal("disable removed task rows")
	}
}

func validateCredentialServerTestDSN(t *testing.T, dsn, expectedDatabase string) *pgx.ConnConfig {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Hostname() == "" {
		t.Fatal("ARTIFEX_PG_DSN must be a valid loopback PostgreSQL URL")
	}
	for key := range u.Query() {
		switch strings.ToLower(key) {
		case "dbname", "database", "host", "hostaddr", "port", "service":
			t.Fatalf("ARTIFEX_PG_DSN must not override endpoint or database (%s)", key)
		}
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("ARTIFEX_PG_DSN is not a valid loopback PostgreSQL URL")
	}
	if len(config.Fallbacks) != 0 {
		t.Fatal("ARTIFEX_PG_DSN must select exactly one loopback endpoint")
	}
	ip := net.ParseIP(config.Host)
	if config.Host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		t.Fatal("credential fixtures require explicit loopback PostgreSQL")
	}
	if config.Database == "" {
		t.Fatal("ARTIFEX_PG_DSN must select a database")
	}
	pathDB, err := url.PathUnescape(strings.TrimPrefix(u.Path, "/"))
	if err != nil || pathDB == "" || config.Database != pathDB {
		t.Fatal("ARTIFEX_PG_DSN database does not match the driver-selected database")
	}
	if expectedDatabase != "" && config.Database != expectedDatabase {
		t.Fatal("driver did not select the owned disposable credential fixture database")
	}
	return config
}

func verifyCredentialServerTestDatabase(t *testing.T, config *pgx.ConnConfig, expectedDatabase string) {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("could not verify effective loopback fixture database before use")
	}
	defer conn.Close(ctx)
	var current string
	if err := conn.QueryRow(ctx, `SELECT current_database()`).Scan(&current); err != nil {
		t.Fatal("could not verify effective fixture database before use")
	}
	if current != expectedDatabase {
		t.Fatal("effective driver-selected database does not match the owned disposable fixture")
	}
}

func freshCredentialTestDSN(t *testing.T) string {
	t.Helper()
	return createFreshCredentialServerDatabase(t, "artifex_cred_rot")
}

func createFreshCredentialServerDatabase(t *testing.T, prefix string) string {
	t.Helper()
	base := strings.TrimSpace(os.Getenv("ARTIFEX_PG_DSN"))
	if base == "" {
		t.Skip("ARTIFEX_PG_DSN required for isolated integration tests")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("invalid loopback PostgreSQL URL")
	}
	baseConfig := validateCredentialServerTestDSN(t, base, "")
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal("open loopback PostgreSQL admin connection")
	}
	ctx := context.Background()
	if err := admin.PingContext(ctx); err != nil {
		admin.Close()
		t.Fatal("connect loopback PostgreSQL admin database")
	}
	var adminDB string
	if err := admin.QueryRowContext(ctx, `SELECT current_database()`).Scan(&adminDB); err != nil {
		admin.Close()
		t.Fatal("verify loopback PostgreSQL admin database")
	}
	if adminDB != baseConfig.Database {
		admin.Close()
		t.Fatal("admin connection selected an unexpected database")
	}
	name := fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, `CREATE DATABASE "`+name+`"`); err != nil {
		admin.Close()
		t.Fatal("create disposable credential fixture database")
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(`DROP DATABASE IF EXISTS "` + name + `" WITH (FORCE)`)
		admin.Close()
	})
	fresh := *u
	fresh.Path = "/" + name
	dsn := fresh.String()
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid disposable credential fixture DSN")
	}
	if len(config.Fallbacks) != 0 {
		t.Fatal("disposable credential fixture selects fallback endpoints")
	}
	ip := net.ParseIP(config.Host)
	if config.Host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		t.Fatal("disposable credential fixture endpoint is not loopback")
	}
	if config.Database != name || config.Port != baseConfig.Port {
		t.Fatal("disposable credential fixture DSN did not select the owned database")
	}
	verifyCredentialServerTestDatabase(t, config, name)
	return dsn
}

func TestCredentialVaultStartupUsesSingleKeyAndIgnoresRetiredKeyEnv(t *testing.T) {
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
	if _, err := m1.pg.CredentialVault().UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{Domain: "single-key-start.example.test", Username: "u", Password: "single-key-secret"}); err != nil {
		t.Fatal(err)
	}
	var cipherBefore string
	if err := m1.pg.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE domain='single-key-start.example.test'`).Scan(&cipherBefore); err != nil {
		t.Fatal(err)
	}
	oldRaw, err := os.ReadFile(filepath.Join(dir, "keys", "secret.key"))
	if err != nil {
		t.Fatal(err)
	}
	oldKeyB64 := strings.TrimSpace(string(oldRaw))
	if err := m1.Close(); err != nil {
		t.Fatal(err)
	}
	newKeyBytes := make([]byte, pgdb.CredentialKeySize)
	if _, err := rand.Read(newKeyBytes); err != nil {
		t.Fatal(err)
	}
	newKeyB64 := base64.StdEncoding.EncodeToString(newKeyBytes)

	// A mismatched active key combined with ARTIFEX_SECRET_KEY_OLD fails closed
	// and leaves stored ciphertext untouched: no previous-key or rotation path.
	t.Setenv("ARTIFEX_SECRET_KEY", newKeyB64)
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", oldKeyB64)
	if m, err := NewManager(dir, ""); err == nil {
		_ = m.Close()
		t.Fatal("startup accepted mismatched active key with retired key env")
	}
	// Same-key startup succeeds even when the unsupported retired-key env is
	// present; it neither rewrites rows nor creates another key file.
	t.Setenv("ARTIFEX_SECRET_KEY", "")
	m2, err := NewManager(dir, "")
	if err != nil {
		t.Fatalf("same-key startup with retired key env failed: %v", err)
	}
	var cipherAfter string
	if err := m2.pg.QueryRow(`SELECT secret_ciphertext FROM common_credentials WHERE domain='single-key-start.example.test'`).Scan(&cipherAfter); err != nil {
		t.Fatal(err)
	}
	if cipherAfter != cipherBefore {
		t.Fatal("startup with retired key env rewrote credential ciphertext")
	}
	if err := m2.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTIFEX_SECRET_KEY_OLD", "")
	m3, err := NewManager(dir, "")
	if err != nil {
		t.Fatalf("same-key startup failed: %v", err)
	}
	defer m3.Close()
	page, err := m3.pg.CredentialVault().ListCommonCredentialMetadata(ctx, "single-key-start.example.test", "", 1, 20)
	if err != nil || page.Total != 1 || !page.Items[0].HasSecret {
		t.Fatal("same-key credential lookup failed")
	}
}
