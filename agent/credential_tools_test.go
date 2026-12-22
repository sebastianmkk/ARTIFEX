package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestCredentialVaultToolCatalogAndTaskContext(t *testing.T) {
	seeds := BuiltinToolSeeds()
	byKey := map[string][]string{}
	for _, seed := range seeds {
		byKey[seed.Key] = seed.Agents
	}
	for _, name := range []string{"save_task_credential", "list_task_credentials", "get_task_credential"} {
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
	res, err := ts.listTaskCredentials().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(res.Flatten())
	if !strings.Contains(text, "task context") {
		t.Fatalf("task-less list result = %q", text)
	}
	getRaw, _ := json.Marshal(map[string]any{"key": "api_token"})
	res, err = ts.getTaskCredential().Call(context.Background(), getRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(res.Flatten()), "task context") {
		t.Fatalf("task-less get result = %q", res.Flatten())
	}
	saveRaw, _ := json.Marshal(map[string]any{"key": "api_token", "value": "p", "description": "d"})
	res, err = ts.saveTaskCredential().Call(context.Background(), saveRaw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(res.Flatten()), "task context") {
		t.Fatalf("task-less save result = %q", res.Flatten())
	}
}
