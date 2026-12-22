package secretredact

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func TestScrubTranscriptStructuralWithoutRegisteredSecrets(t *testing.T) {
	ResetForTests()
	defer ResetForTests()
	dir := t.TempDir()
	path := filepath.Join(dir, "session.jsonl")
	saveSecret := "synthetic-transcript-save-secret"
	listSecret := "synthetic-transcript-list-secret"
	records := []transcript.Record{
		{Type: "message", SessionID: "s1", Message: &llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "u1", Name: "save_task_credential", Input: json.RawMessage(`{"domain":"app.example.test","username":"u","password":"` + saveSecret + `"}`)},
		}}},
		{Type: "message", SessionID: "s1", Message: &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{
			{Type: llm.BlockToolResult, ToolUseID: "u1", Content: []llm.ContentBlock{llm.TextBlock("saved-ok")}},
		}}},
		{Type: "message", SessionID: "s1", Message: &llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			{Type: llm.BlockToolUse, ID: "u2", Name: "list_task_credentials", Input: json.RawMessage(`{"domain":"app.example.test"}`)},
		}}},
		{Type: "message", SessionID: "s1", Message: &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{
			{Type: llm.BlockToolResult, ToolUseID: "u2", Content: []llm.ContentBlock{llm.TextBlock(`{"credentials":[{"username":"u","secret":{"password":"` + listSecret + `"}}]}`)}},
		}}},
		{Type: "message", SessionID: "s1", Message: &llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
			llm.TextBlock(`{"password":"` + saveSecret + `"}`),
		}}},
	}
	var lines []string
	for _, rec := range records {
		raw, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(raw))
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if HasSecrets() {
		t.Fatal("fixture unexpectedly has registered secrets")
	}
	if err := ScrubTranscriptFile(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := string(raw)
	if strings.Contains(out, saveSecret) || strings.Contains(out, listSecret) {
		t.Fatal("transcript still contains a synthetic secret before registry initialization")
	}
	if !strings.Contains(out, credentialOutputPlaceholder) {
		t.Fatal("credential tool result was not replaced with the redaction placeholder")
	}
}
