package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestAgentAdapterE2E exercises the stdio MCP process and Pi extension against
// the real HTTP handler and PostgreSQL. Opt-in because it needs npm ci in adapters/agent.
func TestAgentAdapterE2E(t *testing.T) {
	if os.Getenv("ARTIFEX_ADAPTER_E2E") != "1" {
		t.Skip("opt in with ARTIFEX_ADAPTER_E2E=1 and a disposable artifex_adapter_* database")
	}
	// Fail closed: never initialize/migrate the caller's normal application database.
	baseConfig := validateCredentialServerTestDSN(t, os.Getenv("ARTIFEX_PG_DSN"), "")
	if !strings.HasPrefix(baseConfig.Database, "artifex_adapter_") {
		t.Fatal("ARTIFEX_PG_DSN must explicitly select a disposable artifex_adapter_* database")
	}
	dsn := createFreshCredentialServerDatabase(t, "artifex_adapter")
	t.Setenv("ARTIFEX_PG_DSN", dsn)
	for _, key := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ARTIFEX_LLM_PROVIDER"} {
		t.Setenv(key, "")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	var database string
	if err := m.pg.QueryRow("SELECT current_database()").Scan(&database); err != nil || !strings.HasPrefix(database, "artifex_adapter_") {
		t.Fatalf("expected owned disposable adapter database: %v", err)
	}
	// Only a fresh disposable fixture is accepted; no stored providers or external MCP calls.
	var profiles int
	if err := m.pg.QueryRow("SELECT count(*) FROM llm_profiles").Scan(&profiles); err != nil || profiles != 0 {
		t.Fatalf("fixture must have no LLM profiles: count=%d err=%v", profiles, err)
	}
	if _, err := m.pg.Exec("UPDATE mcp_servers SET enabled=false"); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool("credential_vault_enabled", true); err != nil {
		t.Fatal(err)
	}
	findingID, err := m.pg.AddFinding(0, 0, "fixture", "adapter fixture", "high", "SIMULATED adapter finding", "SIMULATED local evidence; no target was tested.", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := t.TempDir()
	s := New(ctx, m, dir, dir, dir)
	httpServer := httptest.NewServer(s.Handler())
	defer httpServer.Close()
	const password = "artifex-adapter-disposable-test"
	response, err := http.Post(httpServer.URL+"/api/auth/init", "application/json", strings.NewReader(`{"password":"`+password+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("fixture initialization: HTTP %d", response.StatusCode)
	}
	commandCtx, stop := context.WithTimeout(ctx, 60*time.Second)
	defer stop()
	command := exec.CommandContext(commandCtx, "node", "--test", "../adapters/agent/test/e2e.test.js")
	command.Env = append(os.Environ(), "ARTIFEX_E2E_URL="+httpServer.URL,
		"ARTIFEX_E2E_PASSWORD="+password, "ARTIFEX_E2E_FINDING_ID="+strconv.FormatInt(findingID, 10))
	output, err := command.CombinedOutput()
	t.Logf("adapter E2E output bytes=%d", len(output))
	if err != nil {
		exitCode := -1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		}
		t.Fatalf("adapter E2E failed: exit=%d output_bytes=%d", exitCode, len(output))
	}
	var failedTasks, duplicateCreds int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE name IN ('MCP invalid credential fixture','MCP duplicate credential fixture')`).Scan(&failedTasks); err != nil || failedTasks != 0 {
		t.Fatalf("MCP rejected create_task left task rows=%d err=%v", failedTasks, err)
	}
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE domain IN ('mcp-invalid.example.test','mcp-duplicate.example.test')`).Scan(&duplicateCreds); err != nil || duplicateCreds != 0 {
		t.Fatalf("MCP rejected create_task left credential rows=%d err=%v", duplicateCreds, err)
	}
}
