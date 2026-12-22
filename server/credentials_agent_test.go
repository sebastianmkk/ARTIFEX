package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	t.Fatal("tool")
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

func TestCredentialVaultAgentToolsTaskContextExactlyDomainAndMetadata(t *testing.T) {
	s, _ := credentialAPIServer(t)
	ctx := context.Background()
	vault := s.m.pg.CredentialVault()
	if _, err := vault.UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{Domain: "agent-common.example.test", Username: "common-user", Password: "agent-common-secret"}); err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTaskWithOptions("agent vault task", "verify tools", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{
			{Domain: "agent-task.example.test", Username: "alice", Password: "agent-initial-secret"},
			{Domain: "agent-empty.example.test", Username: "create-later"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconvParseInt(t, task.ID)
	other, err := s.m.CreateTaskWithOptions("other agent vault task", "isolation", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Domain: "agent-other.example.test", Username: "other-user", Password: "other-secret"}},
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
	plannerTools := agent.NewToolSet(task.Store, "planner")
	plannerTools.SetTaskID(taskID)
	plannerTools.SetCredentialVault(vault)
	testToolByName(t, plannerTools.PlannerTools(), "list_task_credentials")
	testToolByName(t, plannerTools.PlannerTools(), "save_task_credential")
	mainTS := agent.NewToolSet(task.Store, "human")
	mainTS.SetTaskID(taskID)
	mainTS.SetCredentialVault(vault)
	testToolByName(t, mainTS.MainAgentTools(), "list_task_credentials")
	testToolByName(t, mainTS.MainAgentTools(), "save_task_credential")

	// Exact-domain list returns only this task's entries and decrypted secrets.
	out, text := callTestTool(t, listTool, map[string]any{"domain": " AGENT-TASK.example.test "})
	if !strings.Contains(text, "agent-initial-secret") || strings.Contains(text, "agent-common-secret") {
		t.Fatal("exact domain list response")
	}
	entries, _ := out["credentials"].([]any)
	if len(entries) != 1 {
		t.Fatal("exact domain entries")
	}
	entry := entries[0].(map[string]any)
	if entry["origin"] != "task" || entry["source"] != "user" || entry["has_secret"] != true {
		t.Fatal("exact domain entry metadata")
	}
	out, _ = callTestTool(t, listTool, map[string]any{"domain": "agent-empty.example.test"})
	entries, _ = out["credentials"].([]any)
	if len(entries) != 1 {
		t.Fatal("empty initial entry")
	}
	entry = entries[0].(map[string]any)
	if entry["has_secret"] != false || entry["create_account"] != true || !strings.Contains(fmt.Sprint(entry["instruction"]), "save_task_credential") {
		t.Fatal("empty initial instruction metadata")
	}
	// Snapshot-only read: live common edit does not change task list.
	out, text = callTestTool(t, listTool, map[string]any{"domain": "agent-common.example.test"})
	if !strings.Contains(text, "agent-common-secret") {
		t.Fatal("snapshot read")
	}
	commonRows, err := vault.ListCommonCredentialMetadata(ctx, "agent-common.example.test", "", 1, 20)
	if err != nil || len(commonRows.Items) != 1 {
		t.Fatal("common row lookup")
	}
	commonID := commonRows.Items[0].ID
	if _, err := vault.UpdateCommonCredential(ctx, commonID, pgdb.CommonCredentialInput{Domain: "agent-common.example.test", Username: "common-user", Password: "agent-common-changed"}); err != nil {
		t.Fatal(err)
	}
	out, text = callTestTool(t, listTool, map[string]any{"domain": "agent-common.example.test"})
	if !strings.Contains(text, "agent-common-secret") || strings.Contains(text, "agent-common-changed") {
		t.Fatal("task snapshot changed after live common edit")
	}

	// Unrelated and other-task domains return nothing; standalone context fails.
	out, _ = callTestTool(t, listTool, map[string]any{"domain": "agent-unrelated.example.test"})
	if entries, _ := out["credentials"].([]any); len(entries) != 0 {
		t.Fatal("unrelated domain returned entries")
	}
	out, _ = callTestTool(t, listTool, map[string]any{"domain": "agent-other.example.test"})
	if entries, _ := out["credentials"].([]any); len(entries) != 0 {
		t.Fatal("cross-task domain returned entries")
	}
	otherTS := agent.NewToolSet(other.Store, "worker")
	otherTS.SetTaskID(otherID)
	otherTS.SetCredentialVault(vault)
	out, _ = callTestTool(t, testToolByName(t, otherTS.WorkerTools(), "list_task_credentials"), map[string]any{"domain": "agent-task.example.test"})
	if entries, _ := out["credentials"].([]any); len(entries) != 0 {
		t.Fatal("task B read task A credential")
	}
	standalone := agent.NewToolSet(nil, "worker")
	standalone.SetCredentialVault(vault)
	_, text = callTestTool(t, testToolByName(t, standalone.WorkerTools(), "list_task_credentials"), map[string]any{"domain": "agent-task.example.test"})
	if !strings.Contains(strings.ToLower(text), "task context") || strings.Contains(text, "agent-initial-secret") {
		t.Fatal("standalone list result")
	}
	_, text = callTestTool(t, testToolByName(t, standalone.WorkerTools(), "save_task_credential"), map[string]any{"domain": "agent-standalone.example.test", "username": "u", "password": "standalone-secret"})
	if !strings.Contains(strings.ToLower(text), "task context") {
		t.Fatal("standalone save result")
	}
	var standaloneRows int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE domain='agent-standalone.example.test'`).Scan(&standaloneRows)
	if standaloneRows != 0 {
		t.Fatal("standalone save wrote a credential row")
	}

	// Agent save produces task/agent origin and overrides a common snapshot without changing common.
	out, text = callTestTool(t, saveTool, map[string]any{"domain": "agent-saved.example.test", "username": "bob", "password": "agent-saved-secret", "note": "created by worker"})
	if strings.Contains(text, "agent-saved-secret") || out["origin"] != "task" || out["source"] != "agent" || out["has_secret"] != true {
		t.Fatal("save tool result")
	}
	out, text = callTestTool(t, saveTool, map[string]any{"domain": "agent-common.example.test", "username": "common-user", "password": "agent-override-secret"})
	if strings.Contains(text, "agent-override-secret") || out["origin"] != "task" || out["source"] != "agent" {
		t.Fatal("override save result")
	}
	var commonIDAfter *int64
	if err := s.m.pg.QueryRow(`SELECT common_credential_id FROM task_credentials WHERE task_id=$1 AND domain='agent-common.example.test'`, taskID).Scan(&commonIDAfter); err != nil || commonIDAfter != nil {
		t.Fatal("override did not clear common_credential_id")
	}
	out, text = callTestTool(t, listTool, map[string]any{"domain": "agent-saved.example.test"})
	if !strings.Contains(text, "agent-saved-secret") {
		t.Fatal("saved agent credential not listed")
	}
	// Other task cannot see saved agent-created account; same task can reuse it.
	out, _ = callTestTool(t, testToolByName(t, otherTS.WorkerTools(), "list_task_credentials"), map[string]any{"domain": "agent-saved.example.test"})
	if entries, _ := out["credentials"].([]any); len(entries) != 0 {
		t.Fatal("cross-task agent-created account leaked")
	}

	// AGT-06: graph overview metadata labels only, no secrets.
	overviewTool := testToolByName(t, plannerTools.PlannerTools(), "graph_overview")
	_, overviewText := callTestTool(t, overviewTool, map[string]any{})
	for _, secret := range []string{"agent-initial-secret", "agent-common-secret", "agent-common-changed", "agent-saved-secret", "agent-override-secret", "enc:v1:"} {
		if strings.Contains(overviewText, secret) {
			t.Fatal("graph overview leaked")
		}
	}
	if !strings.Contains(overviewText, `"credentials"`) || !strings.Contains(overviewText, "agent-task.example.test") || !strings.Contains(overviewText, `"has_secret":false`) {
		t.Fatal("graph overview credential metadata missing")
	}

	// AGT-07: credential tools have no scope/asset/company side effects.
	var assetsAfter, scopeAfter, companiesAfter int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM assets`).Scan(&assetsAfter)
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_scope`).Scan(&scopeAfter)
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM companies`).Scan(&companiesAfter)
	if assetsAfter != assetsBefore || scopeAfter != scopeBefore || companiesAfter != companiesBefore {
		t.Fatal("credential tools changed scope state: assets")
	}

	// Disabled vault disables agent tools.
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	_, text = callTestTool(t, listTool, map[string]any{"domain": "agent-saved.example.test"})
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
		user, pass, ok := r.BasicAuth()
		if !ok || user != "synthetic-user" || (pass != "synthetic-common-pass" && pass != "synthetic-common-pass-v2") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	u, err := url.Parse(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	domain := u.Host
	if _, err := vault.UpsertCommonCredential(ctx, pgdb.CommonCredentialInput{Domain: domain, Username: "synthetic-user", Password: "synthetic-common-pass"}); err != nil {
		t.Fatal(err)
	}
	taskA, err := s.m.CreateTaskWithOptions("e2e task A", "task-specific precedence", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Domain: domain, Username: "synthetic-user", Password: "task-a-specific-pass", Note: "task A overrides common username"}},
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
	agentList := func(task *Task, taskID int64, lookupDomain string) []map[string]any {
		t.Helper()
		ts := agent.NewToolSet(task.Store, "worker")
		ts.SetTaskID(taskID)
		ts.SetCredentialVault(vault)
		tool := testToolByName(t, ts.WorkerTools(), "list_task_credentials")
		out, _ := callTestTool(t, tool, map[string]any{"domain": lookupDomain})
		rawEntries, _ := out["credentials"].([]any)
		outEntries := make([]map[string]any, 0, len(rawEntries))
		for _, rawEntry := range rawEntries {
			entry, _ := rawEntry.(map[string]any)
			outEntries = append(outEntries, entry)
		}
		return outEntries
	}
	entryPassword := func(entry map[string]any) string {
		secret, _ := entry["secret"].(map[string]any)
		password, _ := secret["password"].(string)
		return password
	}
	authFor := func(task *Task, taskID int64, wantPassword string) int {
		t.Helper()
		entries := agentList(task, taskID, domain)
		for _, entry := range entries {
			if entry["username"] != "synthetic-user" {
				continue
			}
			password := entryPassword(entry)
			if password != wantPassword {
				t.Fatal("task")
			}
			req, _ := http.NewRequest("GET", target.URL, nil)
			req.SetBasicAuth("synthetic-user", password)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}
		t.Fatal("task")
		return 0
	}
	// Task A's initial task credential wins over the common snapshot for the same account.
	if code := authFor(taskA, idA, "task-a-specific-pass"); code != http.StatusUnauthorized {
		t.Fatal("task A override target status")
	}
	entriesA := agentList(taskA, idA, domain)
	if len(entriesA) != 1 || entriesA[0]["origin"] != "task" || entriesA[0]["source"] != "user" {
		t.Fatal("task A precedence metadata count")
	}
	// Task B receives the common snapshot and authenticates successfully.
	if code := authFor(taskB, idB, "synthetic-common-pass"); code != http.StatusOK {
		t.Fatal("task B target status")
	}
	// A task cannot retrieve credentials for an unrelated domain.
	if unrelated := agentList(taskA, idA, "unrelated.example.test"); len(unrelated) != 0 {
		t.Fatal("unrelated domain entries count")
	}
	// Change the common password, create Task C; A/B snapshots remain unchanged while C gets the new one.
	commonPage, err := vault.ListCommonCredentialMetadata(ctx, domain, "", 1, 20)
	if err != nil || len(commonPage.Items) != 1 {
		t.Fatal("common lookup count")
	}
	if _, err := vault.UpdateCommonCredential(ctx, commonPage.Items[0].ID, pgdb.CommonCredentialInput{Domain: domain, Username: "synthetic-user", Password: "synthetic-common-pass-v2"}); err != nil {
		t.Fatal(err)
	}
	taskC, err := s.m.CreateTaskWithOptions("e2e task C", "updated common snapshot", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	idC, _ := strconv.ParseInt(taskC.ID, 10, 64)
	if entries := agentList(taskB, idB, domain); len(entries) != 1 || entryPassword(entries[0]) != "synthetic-common-pass" {
		t.Fatal("task B snapshot changed count")
	}
	if entries := agentList(taskA, idA, domain); len(entries) != 1 || entryPassword(entries[0]) != "task-a-specific-pass" {
		t.Fatal("task A snapshot changed count")
	}
	if entries := agentList(taskC, idC, domain); len(entries) != 1 || entryPassword(entries[0]) != "synthetic-common-pass-v2" {
		t.Fatal("task C snapshot mismatch count")
	}
	if code := authFor(taskC, idC, "synthetic-common-pass-v2"); code != http.StatusOK {
		t.Fatal("task C target status")
	}
	// Agent-created account saved in Task A is reusable by a later worker in Task A only.
	if _, err := vault.SaveTaskCredential(ctx, idA, pgdb.TaskCredentialInput{Domain: "agent-reuse.example.test", Username: "new-agent-account", Password: "agent-new-pass"}); err != nil {
		t.Fatal(err)
	}
	if entries := agentList(taskA, idA, "agent-reuse.example.test"); len(entries) != 1 || entries[0]["source"] != "agent" || entryPassword(entries[0]) != "agent-new-pass" {
		t.Fatal("task A agent-created credential count")
	}
	if entries := agentList(taskC, idC, "agent-reuse.example.test"); len(entries) != 0 {
		t.Fatal("task C read task A agent credential count")
	}
}

func TestCredentialListOversizedResultsAvoidSDKSpill(t *testing.T) {
	s, _ := credentialAPIServer(t)
	ctx := context.Background()
	vault := s.m.pg.CredentialVault()
	many := make([]pgdb.TaskCredentialInput, 0, 25)
	for i := 0; i < 25; i++ {
		many = append(many, pgdb.TaskCredentialInput{
			Domain: "oversized-multi.example.test", Username: fmt.Sprintf("bulk-user-%02d", i), Password: strings.Repeat("k", 1500),
		})
	}
	task, err := s.m.CreateTaskWithOptions("oversized multi", "spill check", pgdb.TaskCreateOptions{Credentials: many})
	if err != nil {
		t.Fatal(err)
	}
	single, err := s.m.CreateTaskWithOptions("oversized single", "spill check", pgdb.TaskCreateOptions{
		Credentials: []pgdb.TaskCredentialInput{{Domain: "oversized-single.example.test", Username: "one-user", Password: strings.Repeat("z", 32000)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	singleID, _ := strconvParseInt(t, single.ID)
	multiID, _ := strconvParseInt(t, task.ID)
	for _, tc := range []struct {
		domain string
		want   int
		store  *pgdb.ExplorationStore
		id     int64
	}{
		{"oversized-multi.example.test", 25, task.Store, multiID},
		{"oversized-single.example.test", 1, single.Store, singleID},
	} {
		ts := agent.NewToolSet(tc.store, "worker")
		ts.SetTaskID(tc.id)
		ts.SetCredentialVault(vault)
		listTool := testToolByName(t, ts.WorkerTools(), "list_task_credentials")
		outDir := t.TempDir()
		toolCtx := &actool.ToolContext{OutputDir: outDir, MaxOutputChars: 30000}
		raw, _ := json.Marshal(map[string]any{"domain": tc.domain})
		res, err := listTool.Call(ctx, raw, toolCtx)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Content) == 0 {
			t.Fatal("empty oversized credential result")
		}
		for _, block := range res.Content {
			if len(block.Text) > 30000 {
				t.Fatal("credential result block exceeds SDK output cap")
			}
			if capped := actool.CaptureOnce(toolCtx, block.Text); capped != block.Text {
				t.Fatal("credential result block would be re-captured/spilled by the SDK")
			}
		}
		flat := res.Flatten()
		if strings.Contains(flat, "<persisted-output>") || strings.Contains(flat, "characters truncated]") {
			t.Fatal("credential result carries an SDK spill/truncation marker")
		}
		var decoded struct {
			Credentials []map[string]any `json:"credentials"`
		}
		if err := json.Unmarshal([]byte(flat), &decoded); err != nil {
			t.Fatal("chunked credential result is not valid JSON")
		}
		if len(decoded.Credentials) != tc.want {
			t.Fatal("oversized result credentials count")
		}
		entries, err := os.ReadDir(outDir)
		if err != nil || len(entries) != 0 {
			t.Fatal("oversized credential result spilled")
		}
	}
	_ = single
	_ = ctx
}
