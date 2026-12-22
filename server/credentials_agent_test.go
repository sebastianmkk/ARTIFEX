package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/sebastian93921/artifex/agent"
	pgdb "github.com/sebastian93921/artifex/db"
)

func testToolByName(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("tool %s missing", name)
	return nil
}

func callTestTool(t *testing.T, tool actool.CoreTool, payload any) (map[string]any, string) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal("credential test failure")
	}
	text := res.Flatten()
	var out map[string]any
	_ = json.Unmarshal([]byte(text), &out)
	return out, text
}

func TestCredentialVaultAgentToolsTaskContextMetadataAndOnDemandGet(t *testing.T) {
	s, _ := credentialAPIServer(t)
	ctx := context.Background()
	vault := s.m.pg.CredentialVault()
	if _, err := vault.UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{
		Key: "common_api_token", Value: "agent-common-secret", Description: "common API token",
	}); err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTaskWithOptions("agent vault task", "verify tools", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{
			{Key: "task_admin_pw", Value: "agent-initial-secret", Description: "admin login"},
			{Key: "create_later_token", Description: "generate during task"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconvParseInt(t, task.ID)
	other, err := s.m.CreateTaskWithOptions("other agent vault task", "isolation", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Key: "other_task_key", Value: "other-secret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	otherID, _ := strconvParseInt(t, other.ID)

	var assetsBefore, scopeBefore, companiesBefore int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM assets`).Scan(&assetsBefore)
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_scope`).Scan(&scopeBefore)
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM companies`).Scan(&companiesBefore)

	workerTS := agent.NewToolSet(task.Store, "worker")
	workerTS.SetTaskID(taskID)
	workerTS.SetCredentialVault(vault)
	workerTools := workerTS.WorkerTools()
	saveTool := testToolByName(t, workerTools, "save_task_credential")
	listTool := testToolByName(t, workerTools, "list_task_credentials")
	getTool := testToolByName(t, workerTools, "get_task_credential")
	plannerTools := agent.NewToolSet(task.Store, "planner")
	plannerTools.SetTaskID(taskID)
	plannerTools.SetCredentialVault(vault)
	for _, name := range []string{"list_task_credentials", "get_task_credential", "save_task_credential"} {
		testToolByName(t, plannerTools.PlannerTools(), name)
	}
	mainTS := agent.NewToolSet(task.Store, "human")
	mainTS.SetTaskID(taskID)
	mainTS.SetCredentialVault(vault)
	for _, name := range []string{"list_task_credentials", "get_task_credential", "save_task_credential"} {
		testToolByName(t, mainTS.MainAgentTools(), name)
	}

	// list_task_credentials returns metadata only (never values) for this task.
	out, text := callTestTool(t, listTool, map[string]any{})
	for _, secret := range []string{"agent-initial-secret", "agent-common-secret", "other-secret", "enc:v1:"} {
		if strings.Contains(text, secret) {
			t.Fatalf("list_task_credentials leaked %q", secret)
		}
	}
	entries, _ := out["credentials"].([]any)
	if len(entries) != 3 {
		t.Fatalf("list_task_credentials count = %d, want 3", len(entries))
	}

	// get_task_credential returns exact key with decrypted value on demand.
	out, text = callTestTool(t, getTool, map[string]any{"key": " task_admin_pw "})
	if !strings.Contains(text, "agent-initial-secret") || strings.Contains(text, "agent-common-secret") {
		t.Fatal("exact key get response mismatch")
	}
	entry, _ := out["credential"].(map[string]any)
	if entry["origin"] != "task" || entry["source"] != "user" || entry["has_value"] != true || entry["value"] != "agent-initial-secret" {
		t.Fatalf("exact key entry metadata: %+v", entry)
	}

	// Empty initial entry returns needs_value + instruction.
	out, _ = callTestTool(t, getTool, map[string]any{"key": "create_later_token"})
	entry, _ = out["credential"].(map[string]any)
	if entry["has_value"] != false || entry["needs_value"] != true || !strings.Contains(fmt.Sprint(entry["instruction"]), "save_task_credential") {
		t.Fatalf("empty initial instruction metadata: %+v", entry)
	}

	// Snapshot-only read: live common edit does not change task snapshot.
	out, text = callTestTool(t, getTool, map[string]any{"key": "common_api_token"})
	if !strings.Contains(text, "agent-common-secret") {
		t.Fatal("snapshot read failed")
	}
	commonRows, err := vault.ListCommonCredentialMetadata(ctx, "common_api_token", 1, 20)
	if err != nil || len(commonRows.Items) != 1 {
		t.Fatal("common row lookup")
	}
	commonID := commonRows.Items[0].ID
	if _, err := vault.UpdateCommonCredential(ctx, commonID, pgdb.CommonCredentialInput{
		Key: "common_api_token", Value: "agent-common-changed",
	}); err != nil {
		t.Fatal(err)
	}
	out, text = callTestTool(t, getTool, map[string]any{"key": "common_api_token"})
	if !strings.Contains(text, "agent-common-secret") || strings.Contains(text, "agent-common-changed") {
		t.Fatal("task snapshot changed after live common edit")
	}

	// Missing and other-task keys fail; standalone context fails.
	_, text = callTestTool(t, getTool, map[string]any{"key": "unrelated_key"})
	if !strings.Contains(strings.ToLower(text), "not found") {
		t.Fatalf("unrelated key result = %q", text)
	}
	_, text = callTestTool(t, getTool, map[string]any{"key": "other_task_key"})
	if !strings.Contains(strings.ToLower(text), "not found") || strings.Contains(text, "other-secret") {
		t.Fatalf("cross-task key leaked: %q", text)
	}
	otherTS := agent.NewToolSet(other.Store, "worker")
	otherTS.SetTaskID(otherID)
	otherTS.SetCredentialVault(vault)
	_, text = callTestTool(t, testToolByName(t, otherTS.WorkerTools(), "get_task_credential"), map[string]any{"key": "task_admin_pw"})
	if !strings.Contains(strings.ToLower(text), "not found") || strings.Contains(text, "agent-initial-secret") {
		t.Fatal("task B read task A credential")
	}
	standalone := agent.NewToolSet(nil, "worker")
	standalone.SetCredentialVault(vault)
	_, text = callTestTool(t, testToolByName(t, standalone.WorkerTools(), "list_task_credentials"), map[string]any{})
	if !strings.Contains(strings.ToLower(text), "task context") || strings.Contains(text, "agent-initial-secret") {
		t.Fatal("standalone list result")
	}
	_, text = callTestTool(t, testToolByName(t, standalone.WorkerTools(), "get_task_credential"), map[string]any{"key": "task_admin_pw"})
	if !strings.Contains(strings.ToLower(text), "task context") || strings.Contains(text, "agent-initial-secret") {
		t.Fatal("standalone get result")
	}
	_, text = callTestTool(t, testToolByName(t, standalone.WorkerTools(), "save_task_credential"), map[string]any{"key": "standalone_key", "value": "standalone-secret"})
	if !strings.Contains(strings.ToLower(text), "task context") {
		t.Fatal("standalone save result")
	}
	var standaloneRows int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE key='standalone_key'`).Scan(&standaloneRows)
	if standaloneRows != 0 {
		t.Fatal("standalone save wrote a credential row")
	}

	// Agent save produces task/agent origin and overrides a common snapshot without changing common.
	out, text = callTestTool(t, saveTool, map[string]any{"key": "agent_saved_key", "value": "agent-saved-secret", "description": "created by worker"})
	if strings.Contains(text, "agent-saved-secret") || out["origin"] != "task" || out["source"] != "agent" || out["has_value"] != true {
		t.Fatal("save tool result")
	}
	out, text = callTestTool(t, saveTool, map[string]any{"key": "common_api_token", "value": "agent-override-secret"})
	if strings.Contains(text, "agent-override-secret") || out["origin"] != "task" || out["source"] != "agent" {
		t.Fatal("override save result")
	}
	var commonIDAfter *int64
	if err := s.m.pg.QueryRow(`SELECT common_credential_id FROM task_credentials WHERE task_id=$1 AND key='common_api_token'`, taskID).Scan(&commonIDAfter); err != nil || commonIDAfter != nil {
		t.Fatal("override did not clear common_credential_id")
	}
	out, text = callTestTool(t, getTool, map[string]any{"key": "agent_saved_key"})
	if !strings.Contains(text, "agent-saved-secret") {
		t.Fatal("saved agent credential not retrieved")
	}
	// Other task cannot see saved agent-created credential; same task can reuse it.
	_, text = callTestTool(t, testToolByName(t, otherTS.WorkerTools(), "get_task_credential"), map[string]any{"key": "agent_saved_key"})
	if !strings.Contains(strings.ToLower(text), "not found") || strings.Contains(text, "agent-saved-secret") {
		t.Fatal("cross-task agent-created credential leaked")
	}

	// AGT-06: graph overview metadata labels only, no secrets.
	overviewTool := testToolByName(t, plannerTools.PlannerTools(), "graph_overview")
	_, overviewText := callTestTool(t, overviewTool, map[string]any{})
	for _, secret := range []string{"agent-initial-secret", "agent-common-secret", "agent-common-changed", "agent-saved-secret", "agent-override-secret", "enc:v1:"} {
		if strings.Contains(overviewText, secret) {
			t.Fatal("graph overview leaked secret")
		}
	}
	if !strings.Contains(overviewText, `"credentials"`) || !strings.Contains(overviewText, "task_admin_pw") || !strings.Contains(overviewText, `"has_value":false`) {
		t.Fatalf("graph overview credential metadata missing: %s", overviewText)
	}

	// AGT-07: credential tools have no scope/asset/company side effects.
	var assetsAfter, scopeAfter, companiesAfter int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM assets`).Scan(&assetsAfter)
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_scope`).Scan(&scopeAfter)
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM companies`).Scan(&companiesAfter)
	if assetsAfter != assetsBefore || scopeAfter != scopeBefore || companiesAfter != companiesBefore {
		t.Fatal("credential tools changed scope state")
	}

	// Disabled vault disables agent tools.
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	_, text = callTestTool(t, getTool, map[string]any{"key": "agent_saved_key"})
	if !strings.Contains(strings.ToLower(text), "unavailable") || strings.Contains(text, "agent-saved-secret") {
		t.Fatal("disabled tool result")
	}
}

func strconvParseInt(t *testing.T, raw string) (int64, error) {
	t.Helper()
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		t.Fatal("parse")
	}
	return n, nil
}

func TestCredentialVaultSyntheticAuthenticatedTargetEndToEnd(t *testing.T) {
	s, _ := credentialAPIServer(t)
	ctx := context.Background()
	vault := s.m.pg.CredentialVault()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer synthetic-common-token" && auth != "Bearer synthetic-common-token-v2" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	const credKey = "target_api_bearer_token"
	if _, err := vault.UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{
		Key: credKey, Value: "synthetic-common-token", Description: "Bearer token for target API",
	}); err != nil {
		t.Fatal(err)
	}
	taskA, err := s.m.CreateTaskWithOptions("e2e task A", "task-specific precedence", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Key: credKey, Value: "task-a-specific-token", Description: "task A overrides common token"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := s.m.CreateTaskWithOptions("e2e task B", "common snapshot", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	idA, _ := strconv.ParseInt(taskA.ID, 10, 64)
	idB, _ := strconv.ParseInt(taskB.ID, 10, 64)
	agentGet := func(task *Task, taskID int64, lookupKey string) (map[string]any, string) {
		t.Helper()
		ts := agent.NewToolSet(task.Store, "worker")
		ts.SetTaskID(taskID)
		ts.SetCredentialVault(vault)
		tool := testToolByName(t, ts.WorkerTools(), "get_task_credential")
		out, text := callTestTool(t, tool, map[string]any{"key": lookupKey})
		entry, _ := out["credential"].(map[string]any)
		return entry, text
	}
	authFor := func(task *Task, taskID int64, wantToken string) int {
		t.Helper()
		entry, _ := agentGet(task, taskID, credKey)
		if entry == nil || entry["value"] != wantToken {
			t.Fatalf("task %d token mismatch: %+v", taskID, entry)
		}
		req, _ := http.NewRequest("GET", target.URL, nil)
		req.Header.Set("Authorization", "Bearer "+wantToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// Task A's initial task credential wins over the common snapshot for the same key.
	if code := authFor(taskA, idA, "task-a-specific-token"); code != http.StatusUnauthorized {
		t.Fatal("task A override target status")
	}
	entryA, _ := agentGet(taskA, idA, credKey)
	if entryA["origin"] != "task" || entryA["source"] != "user" {
		t.Fatal("task A precedence metadata")
	}
	// Task B receives the common snapshot and authenticates successfully.
	if code := authFor(taskB, idB, "synthetic-common-token"); code != http.StatusOK {
		t.Fatal("task B target status")
	}
	// A task cannot retrieve an unrelated key.
	if unrelated, _ := agentGet(taskA, idA, "unrelated_key"); unrelated != nil {
		t.Fatal("unrelated key returned entry")
	}
	// Change the common token, create Task C; A/B snapshots remain unchanged while C gets the new one.
	commonPage, err := vault.ListCommonCredentialMetadata(ctx, credKey, 1, 20)
	if err != nil || len(commonPage.Items) != 1 {
		t.Fatal("common lookup count")
	}
	if _, err := vault.UpdateCommonCredential(ctx, commonPage.Items[0].ID, pgdb.CommonCredentialInput{Key: credKey, Value: "synthetic-common-token-v2"}); err != nil {
		t.Fatal(err)
	}
	taskC, err := s.m.CreateTaskWithOptions("e2e task C", "updated common snapshot", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	idC, _ := strconv.ParseInt(taskC.ID, 10, 64)
	if entry, _ := agentGet(taskB, idB, credKey); entry["value"] != "synthetic-common-token" {
		t.Fatal("task B snapshot changed")
	}
	if entry, _ := agentGet(taskA, idA, credKey); entry["value"] != "task-a-specific-token" {
		t.Fatal("task A snapshot changed")
	}
	if entry, _ := agentGet(taskC, idC, credKey); entry["value"] != "synthetic-common-token-v2" {
		t.Fatal("task C snapshot mismatch")
	}
	if code := authFor(taskC, idC, "synthetic-common-token-v2"); code != http.StatusOK {
		t.Fatal("task C target status")
	}
	// Agent-created credential saved in Task A is reusable by a later worker in Task A only.
	if _, err := vault.SaveTaskCredential(ctx, idA, pgdb.TaskCredentialInput{Key: "agent_reuse_key", Value: "agent-new-pass"}); err != nil {
		t.Fatal(err)
	}
	if entry, _ := agentGet(taskA, idA, "agent_reuse_key"); entry == nil || entry["source"] != "agent" || entry["value"] != "agent-new-pass" {
		t.Fatal("task A agent-created credential missing")
	}
	if entry, _ := agentGet(taskC, idC, "agent_reuse_key"); entry != nil {
		t.Fatal("task C read task A agent credential")
	}
}

func TestCredentialOversizedResultsAvoidSDKSpill(t *testing.T) {
	s, _ := credentialAPIServer(t)
	ctx := context.Background()
	vault := s.m.pg.CredentialVault()
	many := make([]pgdb.TaskCredentialInput, 0, 25)
	for i := 0; i < 25; i++ {
		many = append(many, pgdb.TaskCredentialInput{
			Key: fmt.Sprintf("bulk_key_%02d", i), Value: "secret-val", Description: strings.Repeat("d", 1500),
		})
	}
	task, err := s.m.CreateTaskWithOptions("oversized multi", "spill check", pgdb.TaskCreateOptions{Credentials: many})
	if err != nil {
		t.Fatal(err)
	}
	single, err := s.m.CreateTaskWithOptions("oversized single", "spill check", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Key: "oversized_single_key", Value: strings.Repeat("z", 32000)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	singleID, _ := strconvParseInt(t, single.ID)
	multiID, _ := strconvParseInt(t, task.ID)

	// 1. Oversized list_task_credentials (many long descriptions) stays valid JSON without SDK spill.
	{
		ts := agent.NewToolSet(task.Store, "worker")
		ts.SetTaskID(multiID)
		ts.SetCredentialVault(vault)
		listTool := testToolByName(t, ts.WorkerTools(), "list_task_credentials")
		outDir := t.TempDir()
		toolCtx := &actool.ToolContext{OutputDir: outDir, MaxOutputChars: 30000}
		res, err := listTool.Call(ctx, json.RawMessage(`{}`), toolCtx)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Content) == 0 {
			t.Fatal("empty oversized list result")
		}
		for _, block := range res.Content {
			if len(block.Text) > 30000 {
				t.Fatal("list result block exceeds SDK output cap")
			}
			if capped := actool.CaptureOnce(toolCtx, block.Text); capped != block.Text {
				t.Fatal("list result block would be re-captured/spilled by the SDK")
			}
		}
		flat := res.Flatten()
		if strings.Contains(flat, "<persisted-output>") || strings.Contains(flat, "characters truncated]") {
			t.Fatal("list result carries an SDK spill/truncation marker")
		}
		var decoded struct {
			Credentials []map[string]any `json:"credentials"`
		}
		if err := json.Unmarshal([]byte(flat), &decoded); err != nil {
			t.Fatal("chunked list result is not valid JSON")
		}
		if len(decoded.Credentials) != 25 {
			t.Fatalf("oversized list count = %d, want 25", len(decoded.Credentials))
		}
		entries, err := os.ReadDir(outDir)
		if err != nil || len(entries) != 0 {
			t.Fatal("oversized list result spilled")
		}
	}

	// 2. Oversized get_task_credential (32 KiB value) stays valid JSON without SDK spill.
	{
		ts := agent.NewToolSet(single.Store, "worker")
		ts.SetTaskID(singleID)
		ts.SetCredentialVault(vault)
		getTool := testToolByName(t, ts.WorkerTools(), "get_task_credential")
		outDir := t.TempDir()
		toolCtx := &actool.ToolContext{OutputDir: outDir, MaxOutputChars: 30000}
		raw, _ := json.Marshal(map[string]any{"key": "oversized_single_key"})
		res, err := getTool.Call(ctx, raw, toolCtx)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Content) == 0 {
			t.Fatal("empty oversized get result")
		}
		for _, block := range res.Content {
			if len(block.Text) > 30000 {
				t.Fatal("get result block exceeds SDK output cap")
			}
			if capped := actool.CaptureOnce(toolCtx, block.Text); capped != block.Text {
				t.Fatal("get result block would be re-captured/spilled by the SDK")
			}
		}
		flat := res.Flatten()
		if strings.Contains(flat, "<persisted-output>") || strings.Contains(flat, "characters truncated]") {
			t.Fatal("get result carries an SDK spill/truncation marker")
		}
		var decoded struct {
			Credential map[string]any `json:"credential"`
		}
		if err := json.Unmarshal([]byte(flat), &decoded); err != nil {
			t.Fatal("chunked get result is not valid JSON")
		}
		if decoded.Credential["value"] != strings.Repeat("z", 32000) {
			t.Fatal("oversized get value mismatch")
		}
		entries, err := os.ReadDir(outDir)
		if err != nil || len(entries) != 0 {
			t.Fatal("oversized get result spilled")
		}
	}
}
