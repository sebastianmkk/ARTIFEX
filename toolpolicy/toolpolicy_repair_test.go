package toolpolicy

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestSecretParameterDefaultsRejectedAndSanitizedRecursively(t *testing.T) {
	for _, schema := range []map[string]any{
		{"type": "object", "properties": map[string]any{"password": map[string]any{"type": "string", "default": "x"}}},
		{"type": "object", "properties": map[string]any{"api_token": map[string]any{"type": "string", "default": "x"}}},
		{"type": "object", "properties": map[string]any{"domain": map[string]any{"type": "string", "default": "x"}}},
		{"type": "object", "properties": map[string]any{"credentials": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"password": map[string]any{"type": "string", "default": "x"}}}}}},
	} {
		key := "custom_tool"
		if _, ok := schema["properties"].(map[string]any)["domain"]; ok {
			key = "save_task_credential"
		}
		if err := RejectSecretDefaults(key, schema); !errors.Is(err, ErrSecretDefault) {
			t.Fatalf("secret default accepted for %s", key)
		}
		clean := SanitizeSchema(key, schema)
		if err := RejectSecretDefaults(key, clean); err != nil {
			t.Fatalf("sanitize left secret default for %s", key)
		}
	}
	plain := map[string]any{"type": "object", "properties": map[string]any{
		"confidence": map[string]any{"type": "number", "default": 0.5},
		"has_secret": map[string]any{"type": "boolean", "default": true},
	}}
	if err := RejectSecretDefaults("custom_tool", plain); err != nil {
		t.Fatal("non-secret default was rejected")
	}
	clean := SanitizeSchema("custom_tool", plain)
	if clean["properties"].(map[string]any)["confidence"].(map[string]any)["default"] == nil {
		t.Fatal("non-secret default was stripped")
	}
	raw, _ := json.Marshal(map[string]any{"type": "object", "properties": map[string]any{"token": map[string]any{"type": "string", "default": "x"}}})
	if err := RejectSecretDefaultsRaw("custom_tool", raw); !errors.Is(err, ErrSecretDefault) {
		t.Fatal("raw secret default was rejected/accepted incorrectly")
	}
	if out := SanitizeSchemaRaw("custom_tool", raw); string(out) == string(raw) {
		t.Fatal("raw secret default was not sanitized")
	}
}

func TestComposedAndRootObjectDefaultsRejectedForCredentialSchemas(t *testing.T) {
	credentialSchemas := []map[string]any{
		{"type": "object", "default": map[string]any{"password": "root-default-marker"}},
		{"type": "object", "properties": map[string]any{"domain": map[string]any{"type": "string"}}, "$defs": map[string]any{"cred": map[string]any{"type": "object", "properties": map[string]any{"password": map[string]any{"type": "string", "default": "composed-marker"}}}}},
		{"type": "object", "allOf": []any{map[string]any{"properties": map[string]any{"token": map[string]any{"type": "string", "default": "composed-token-marker"}}}}},
		{"type": "object", "properties": map[string]any{"domain": map[string]any{"type": "string", "default": "non-secret-default"}}},
	}
	for i, schema := range credentialSchemas {
		if err := RejectSecretDefaults("save_task_credential", schema); !errors.Is(err, ErrSecretDefault) {
			t.Fatalf("composed credential schema %d accepted: %v", i, err)
		}
		clean := SanitizeSchema("save_task_credential", schema)
		raw, _ := json.Marshal(clean)
		if strings.Contains(string(raw), "default") {
			t.Fatalf("composed credential schema %d retained a default after sanitize", i)
		}
		if err := RejectSecretDefaults("save_task_credential", clean); err != nil {
			t.Fatalf("sanitized credential schema %d rejected: %v", i, err)
		}
	}
	nonCredential := map[string]any{
		"type":       "object",
		"default":    map[string]any{"password": "root-secret-default"},
		"allOf":      []any{map[string]any{"properties": map[string]any{"api_token": map[string]any{"type": "string", "default": "nested-secret-default"}}}},
		"$defs":      map[string]any{"plain": map[string]any{"type": "object", "properties": map[string]any{"confidence": map[string]any{"type": "number", "default": 0.5}}}},
		"properties": map[string]any{"has_secret": map[string]any{"type": "boolean", "default": true}},
	}
	if err := RejectSecretDefaults("custom_tool", nonCredential); !errors.Is(err, ErrSecretDefault) {
		t.Fatalf("nested/root sensitive default accepted: %v", err)
	}
	clean := SanitizeSchema("custom_tool", nonCredential)
	if err := RejectSecretDefaults("custom_tool", clean); err != nil {
		t.Fatalf("sanitized custom schema still rejected: %v", err)
	}
	raw, _ := json.Marshal(clean)
	if strings.Contains(string(raw), "root-secret-default") || strings.Contains(string(raw), "nested-secret-default") {
		t.Fatal("sensitive defaults survived sanitize")
	}
	if !strings.Contains(string(raw), "0.5") || !strings.Contains(string(raw), "has_secret") {
		t.Fatal("legitimate non-secret default was removed")
	}
}
