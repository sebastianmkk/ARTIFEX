package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	t.Fatalf("tool %s not found", name)
	return nil
}

func callTestTool(t *testing.T, tool actool.CoreTool, payload any) (map[string]any, string) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("%s call error: %v", tool.Name(), err)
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
		t.Fatalf("exact domain list response = %s", text)
	}
	entries, _ := out["credentials"].([]any)
	if len(entries) != 1 {
		t.Fatalf("exact domain entries = %v", out)
	}
	entry := entries[0].(map[string]any)
	if entry["origin"] != "task" || entry["source"] != "user" || entry["has_secret"] != true {
		t.Fatalf("exact domain entry metadata = %v", entry)
	}
	out, _ = callTestTool(t, listTool, map[string]any{"domain": "agent-empty.example.test"})
	entries, _ = out["credentials"].([]any)
	if len(entries) != 1 {
		t.Fatalf("empty initial entry = %v", out)
	}
	entry = entries[0].(map[string]any)
	if entry["has_secret"] != false || entry["create_account"] != true || !strings.Contains(fmt.Sprint(entry["instruction"]), "save_task_credential") {
		t.Fatalf("empty initial instruction metadata = %v", entry)
	}
	// Snapshot-only read: live common edit does not change task list.
	out, text = callTestTool(t, listTool, map[string]any{"domain": "agent-common.example.test"})
	if !strings.Contains(text, "agent-common-secret") {
		t.Fatalf("snapshot read = %s", text)
	}
	commonRows, err := vault.ListCommonCredentialMetadata(ctx, "agent-common.example.test", "", 1, 20)
	if err != nil || len(commonRows.Items) != 1 {
		t.Fatalf("common row lookup = %+v err=%v", commonRows, err)
	}
	commonID := commonRows.Items[0].ID
	if _, err := vault.UpdateCommonCredential(ctx, commonID, pgdb.CommonCredentialInput{Domain: "agent-common.example.test", Username: "common-user", Password: "agent-common-changed"}); err != nil {
		t.Fatal(err)
	}
	out, text = callTestTool(t, listTool, map[string]any{"domain": "agent-common.example.test"})
	if !strings.Contains(text, "agent-common-secret") || strings.Contains(text, "agent-common-changed") {
		t.Fatalf("task snapshot changed after live common edit: %s", text)
	}

	// Unrelated and other-task domains return nothing; standalone context fails.
	out, _ = callTestTool(t, listTool, map[string]any{"domain": "agent-unrelated.example.test"})
	if entries, _ := out["credentials"].([]any); len(entries) != 0 {
		t.Fatalf("unrelated domain returned entries: %v", out)
	}
	out, _ = callTestTool(t, listTool, map[string]any{"domain": "agent-other.example.test"})
	if entries, _ := out["credentials"].([]any); len(entries) != 0 {
		t.Fatalf("cross-task domain returned entries: %v", out)
	}
	otherTS := agent.NewToolSet(other.Store, "worker")
	otherTS.SetTaskID(otherID)
	otherTS.SetCredentialVault(vault)
	out, _ = callTestTool(t, testToolByName(t, otherTS.WorkerTools(), "list_task_credentials"), map[string]any{"domain": "agent-task.example.test"})
	if entries, _ := out["credentials"].([]any); len(entries) != 0 {
		t.Fatalf("task B read task A credential: %v", out)
	}
	standalone := agent.NewToolSet(nil, "worker")
	standalone.SetCredentialVault(vault)
	_, text = callTestTool(t, testToolByName(t, standalone.WorkerTools(), "list_task_credentials"), map[string]any{"domain": "agent-task.example.test"})
	if !strings.Contains(strings.ToLower(text), "task context") || strings.Contains(text, "agent-initial-secret") {
		t.Fatalf("standalone list result = %s", text)
	}
	_, text = callTestTool(t, testToolByName(t, standalone.WorkerTools(), "save_task_credential"), map[string]any{"domain": "agent-standalone.example.test", "username": "u", "password": "standalone-secret"})
	if !strings.Contains(strings.ToLower(text), "task context") {
		t.Fatalf("standalone save result = %s", text)
	}
	var standaloneRows int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_credentials WHERE domain='agent-standalone.example.test'`).Scan(&standaloneRows)
	if standaloneRows != 0 {
		t.Fatal("standalone save wrote a credential row")
	}

	// Agent save produces task/agent origin and overrides a common snapshot without changing common.
	out, text = callTestTool(t, saveTool, map[string]any{"domain": "agent-saved.example.test", "username": "bob", "password": "agent-saved-secret", "note": "created by worker"})
	if strings.Contains(text, "agent-saved-secret") || out["origin"] != "task" || out["source"] != "agent" || out["has_secret"] != true {
		t.Fatalf("save tool result = %s", text)
	}
	out, text = callTestTool(t, saveTool, map[string]any{"domain": "agent-common.example.test", "username": "common-user", "password": "agent-override-secret"})
	if strings.Contains(text, "agent-override-secret") || out["origin"] != "task" || out["source"] != "agent" {
		t.Fatalf("override save result = %s", text)
	}
	var commonIDAfter *int64
	if err := s.m.pg.QueryRow(`SELECT common_credential_id FROM task_credentials WHERE task_id=$1 AND domain='agent-common.example.test'`, taskID).Scan(&commonIDAfter); err != nil || commonIDAfter != nil {
		t.Fatalf("override did not clear common_credential_id: %v err=%v", commonIDAfter, err)
	}
	out, text = callTestTool(t, listTool, map[string]any{"domain": "agent-saved.example.test"})
	if !strings.Contains(text, "agent-saved-secret") {
		t.Fatalf("saved agent credential not listed: %s", text)
	}
	// Other task cannot see saved agent-created account; same task can reuse it.
	out, _ = callTestTool(t, testToolByName(t, otherTS.WorkerTools(), "list_task_credentials"), map[string]any{"domain": "agent-saved.example.test"})
	if entries, _ := out["credentials"].([]any); len(entries) != 0 {
		t.Fatalf("cross-task agent-created account leaked: %v", out)
	}

	// AGT-06: graph overview metadata labels only, no secrets.
	overviewTool := testToolByName(t, plannerTools.PlannerTools(), "graph_overview")
	_, overviewText := callTestTool(t, overviewTool, map[string]any{})
	for _, secret := range []string{"agent-initial-secret", "agent-common-secret", "agent-common-changed", "agent-saved-secret", "agent-override-secret", "enc:v1:"} {
		if strings.Contains(overviewText, secret) {
			t.Fatalf("graph overview leaked %q: %s", secret, overviewText)
		}
	}
	if !strings.Contains(overviewText, `"credentials"`) || !strings.Contains(overviewText, "agent-task.example.test") || !strings.Contains(overviewText, `"has_secret":false`) {
		t.Fatalf("graph overview credential metadata missing: %s", overviewText)
	}

	// AGT-07: credential tools have no scope/asset/company side effects.
	var assetsAfter, scopeAfter, companiesAfter int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM assets`).Scan(&assetsAfter)
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM task_scope`).Scan(&scopeAfter)
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM companies`).Scan(&companiesAfter)
	if assetsAfter != assetsBefore || scopeAfter != scopeBefore || companiesAfter != companiesBefore {
		t.Fatalf("credential tools changed scope state: assets %d->%d scope %d->%d companies %d->%d",
			assetsBefore, assetsAfter, scopeBefore, scopeAfter, companiesBefore, companiesAfter)
	}

	// Disabled vault disables agent tools.
	if err := s.m.pg.SetBool(pgdb.SettingCredentialVaultEnabled, false); err != nil {
		t.Fatal(err)
	}
	_, text = callTestTool(t, listTool, map[string]any{"domain": "agent-saved.example.test"})
	if !strings.Contains(strings.ToLower(text), "unavailable") || strings.Contains(text, "agent-saved-secret") {
		t.Fatalf("disabled tool result = %s", text)
	}
}

func strconvParseInt(t *testing.T, raw string) (int64, error) {
	t.Helper()
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return n, nil
}

func TestCredentialVaultSyntheticAuthenticatedTargetEndToEnd(t *testing.T) {
	s, _ := credentialAPIServer(t)
	ctx := context.Background()
	vault := s.m.pg.CredentialVault()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "synthetic-user" || pass != "synthetic-common-pass" {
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
	authFor := func(taskID int64, lookupDomain, password string) int {
		entries, err := vault.ListTaskCredentialsForAgent(ctx, taskID, lookupDomain)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Username != "synthetic-user" {
				continue
			}
			req, _ := http.NewRequest("GET", target.URL, nil)
			req.SetBasicAuth(entry.Username, entry.Secret["password"])
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if password != "" && entry.Secret["password"] != password {
				t.Fatalf("task %d password mismatch", taskID)
			}
			return resp.StatusCode
		}
		return 0
	}
	// Task A's initial task credential wins over the common snapshot for the same account.
	if code := authFor(idA, domain, "task-a-specific-pass"); code != http.StatusUnauthorized {
		// Target expects the common synthetic pass, so task A's override must fail the target's check.
		t.Fatalf("task A override target status = %d, want 401", code)
	}
	if entries, _ := vault.ListTaskCredentialsForAgent(ctx, idA, domain); len(entries) != 1 || entries[0].Origin != "task" {
		t.Fatalf("task A precedence entries = %+v", entries)
	}
	// Task B receives the common snapshot and authenticates successfully.
	if code := authFor(idB, domain, "synthetic-common-pass"); code != http.StatusOK {
		t.Fatalf("task B target status = %d, want 200", code)
	}
	// A third task cannot retrieve the credential for a different domain.
	if entries, err := vault.ListTaskCredentialsForAgent(ctx, idA, "unrelated.example.test"); err != nil || len(entries) != 0 {
		t.Fatalf("unrelated domain entries = %+v err=%v", entries, err)
	}
	// Change the common password, create Task C; A/B snapshots remain unchanged while C gets the new one.
	commonPage, err := vault.ListCommonCredentialMetadata(ctx, domain, "", 1, 20)
	if err != nil || len(commonPage.Items) != 1 {
		t.Fatalf("common lookup = %+v err=%v", commonPage, err)
	}
	if _, err := vault.UpdateCommonCredential(ctx, commonPage.Items[0].ID, pgdb.CommonCredentialInput{Domain: domain, Username: "synthetic-user", Password: "synthetic-common-pass-v2"}); err != nil {
		t.Fatal(err)
	}
	taskC, err := s.m.CreateTaskWithOptions("e2e task C", "updated common snapshot", pgdb.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	idC, _ := strconv.ParseInt(taskC.ID, 10, 64)
	if entries, _ := vault.ListTaskCredentialsForAgent(ctx, idB, domain); len(entries) != 1 || entries[0].Secret["password"] != "synthetic-common-pass" {
		t.Fatalf("task B snapshot changed: %+v", entries)
	}
	if entries, _ := vault.ListTaskCredentialsForAgent(ctx, idA, domain); len(entries) != 1 || entries[0].Secret["password"] != "task-a-specific-pass" {
		t.Fatalf("task A snapshot changed: %+v", entries)
	}
	if entries, _ := vault.ListTaskCredentialsForAgent(ctx, idC, domain); len(entries) != 1 || entries[0].Secret["password"] != "synthetic-common-pass-v2" {
		t.Fatalf("task C snapshot = %+v", entries)
	}
	// Agent-created account saved in Task A is reusable by a later worker in Task A only.
	if _, err := vault.SaveTaskCredential(ctx, idA, pgdb.TaskCredentialInput{Domain: "agent-reuse.example.test", Username: "new-agent-account", Password: "agent-new-pass"}); err != nil {
		t.Fatal(err)
	}
	if entries, _ := vault.ListTaskCredentialsForAgent(ctx, idA, "agent-reuse.example.test"); len(entries) != 1 || entries[0].Source != "agent" || entries[0].Secret["password"] != "agent-new-pass" {
		t.Fatalf("task A agent-created credential = %+v", entries)
	}
	if entries, _ := vault.ListTaskCredentialsForAgent(ctx, idC, "agent-reuse.example.test"); len(entries) != 0 {
		t.Fatalf("task C read task A agent credential: %+v", entries)
	}
}
