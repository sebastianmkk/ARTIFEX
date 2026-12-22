package toolpolicy

import (
	"encoding/json"
	"errors"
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
