package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestCredentialVaultToolRedaction(t *testing.T) {
	input := []byte(`{"domain":"app.example.test","username":"alice","password":"synthetic-secret","note":"unchanged"}`)
	redacted := string(redactCredentialToolInput("save_task_credential", input))
	if strings.Contains(redacted, "synthetic-secret") {
		t.Fatalf("credential input not redacted: %s", redacted)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(redacted), &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["password"] != "[redacted]" || parsed["domain"] != "app.example.test" {
		t.Fatalf("redacted input = %s", redacted)
	}
	if got := string(redactCredentialToolInput("insert_assets", input)); strings.Contains(got, "synthetic-secret") || !strings.Contains(got, "app.example.test") {
		t.Fatalf("generic sensitive input not redacted: %s", got)
	}
	plain := []byte(`{"domain":"app.example.test","username":"alice","note":"unchanged"}`)
	if got := string(redactCredentialToolInput("insert_assets", plain)); got != string(plain) {
		t.Fatalf("non-sensitive tool input was modified: %s", got)
	}
	listOutput := `{"credentials":[{"domain":"app.example.test","username":"alice","secret":{"password":"synthetic-secret"}}]}`
	if got := redactCredentialToolOutput("list_task_credentials", listOutput); strings.Contains(got, "synthetic-secret") || got == "" {
		t.Fatalf("list credential output not redacted: %s", got)
	}
	saveOutput := `{"id":1,"domain":"app.example.test","username":"alice","has_secret":true}`
	if got := redactCredentialToolOutput("save_task_credential", saveOutput); got != saveOutput {
		t.Fatalf("save credential metadata output changed: %s", got)
	}
	if got := redactCredentialToolOutput("list_assets", listOutput); strings.Contains(got, "synthetic-secret") {
		t.Fatalf("generic secret output was not redacted: %s", got)
	}
	plainOutput := `{"assets":[{"domain":"app.example.test","id":1}]}`
	if got := redactCredentialToolOutput("list_assets", plainOutput); got != plainOutput {
		t.Fatal("non-sensitive tool output was modified")
	}
}

func TestCredentialVaultToolCatalogAndTaskContext(t *testing.T) {
	seeds := BuiltinToolSeeds()
	byKey := map[string][]string{}
	for _, seed := range seeds {
		byKey[seed.Key] = seed.Agents
	}
	for _, name := range []string{"save_task_credential", "list_task_credentials"} {
		agents, ok := byKey[name]
		if !ok {
			t.Fatalf("credential tool %s missing from builtin catalog", name)
		}
		for _, required := range []string{"planner", "worker", "mainagent"} {
			found := false
			for _, agentKey := range agents {
				if agentKey == required {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s not bound to %s: %v", name, required, agents)
			}
		}
	}
	if _, exists := byKey["save_common_credential"]; exists {
		t.Fatal("save_common_credential agent tool must not exist")
	}
	if _, exists := byKey["save_credential"]; exists {
		t.Fatal("company or generic credential tool must not exist")
	}

	// Standalone (task-less) ToolSet cannot call credential tools.
	ts := NewToolSet(nil, "worker")
	raw, _ := json.Marshal(map[string]any{"domain": "app.example.test"})
	res, err := ts.listTaskCredentials().Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(res.Flatten())
	if !strings.Contains(text, "task context") {
		t.Fatalf("task-less list result = %q", text)
	}
	saveRaw, _ := json.Marshal(map[string]any{"domain": "app.example.test", "username": "a", "password": "p"})
	res, err = ts.saveTaskCredential().Call(context.Background(), saveRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(res.Flatten()), "task context") {
		t.Fatalf("task-less save result = %q", res.Flatten())
	}
}
