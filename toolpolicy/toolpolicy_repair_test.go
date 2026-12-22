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
		{"type": "object", "properties": map[string]any{"key": map[string]any{"type": "string", "default": "x"}}},
		{"type": "object", "properties": map[string]any{"credentials": map[string]any{"type": "array", "items": map[string]any{"type": "object", "properties": map[string]any{"password": map[string]any{"type": "string", "default": "x"}}}}}},
	} {
		key := "custom_tool"
		if _, ok := schema["properties"].(map[string]any)["key"]; ok {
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
		{"type": "object", "default": map[string]any{"value": "root-default-marker"}},
		{"type": "object", "properties": map[string]any{"key": map[string]any{"type": "string"}}, "$defs": map[string]any{"cred": map[string]any{"type": "object", "properties": map[string]any{"value": map[string]any{"type": "string", "default": "composed-marker"}}}}},
		{"type": "object", "allOf": []any{map[string]any{"properties": map[string]any{"token": map[string]any{"type": "string", "default": "composed-token-marker"}}}}},
		{"type": "object", "properties": map[string]any{"key": map[string]any{"type": "string", "default": "non-secret-default"}}},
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

func TestRawNonObjectNestedArraysAndLiteralKeywordsRejected(t *testing.T) {
	rawCases := []struct {
		key  string
		raw  string
		gone string
	}{
		{"custom_tool", `[{"default":"secret-arr-root-marker"}]`, "secret-arr-root-marker"},
		{"custom_tool", `[[{"default":"secret-arr-root-marker"}]]`, "secret-arr-root-marker"},
		{"save_task_credential", `[{"default":"secret-arr-root-marker"}]`, "secret-arr-root-marker"},
		{"save_task_credential", `[[{"default":"secret-nested-array-marker"}]]`, "secret-nested-array-marker"},
		{"save_task_credential", `{"type":"object","x_nest":[[{"default":"secret-nested-array-marker"}]]}`, "secret-nested-array-marker"},
		{"custom_tool", `{"type":"object","x_nest":[[{"properties":{"password":{"type":"string","default":"secret-nested-array-marker"}}}]]}`, "secret-nested-array-marker"},
		{"save_task_credential", `{"type":"object","properties":{"password":{"type":"string","const":"secret-const-marker"}}}`, "secret-const-marker"},
		{"save_task_credential", `{"type":"object","properties":{"password":{"type":"string","examples":["secret-examples-marker"]}}}`, "secret-examples-marker"},
		{"custom_tool", `{"type":"object","properties":{"password":{"type":"string","const":"secret-const-marker"}}}`, "secret-const-marker"},
		{"custom_tool", `{"type":"object","properties":{"password":{"type":"string","examples":["secret-examples-marker"]}}}`, "secret-examples-marker"},
	}
	for i, tc := range rawCases {
		raw := json.RawMessage(tc.raw)
		if err := RejectSecretDefaultsRaw(tc.key, raw); !errors.Is(err, ErrSecretDefault) {
			t.Fatalf("case %d (%s) accepted raw schema: %v", i, tc.key, err)
		}
		out := string(SanitizeSchemaRaw(tc.key, raw))
		if strings.Contains(out, tc.gone) {
			t.Fatalf("case %d (%s) sanitize kept marker: %s", i, tc.key, out)
		}
		var value any
		if err := json.Unmarshal([]byte(out), &value); err != nil {
			t.Fatalf("case %d sanitize invalid JSON: %v", i, err)
		}
		if _, ok := value.(map[string]any); !ok {
			t.Fatalf("case %d sanitize output is not an object: %s", i, out)
		}
	}
}

func TestCredentialSchemaShapeAllowsOnlyDescriptionEdits(t *testing.T) {
	base := map[string]any{
		"type":     "object",
		"required": []any{"key", "value"},
		"properties": map[string]any{
			"key":         map[string]any{"type": "string", "description": "key"},
			"value":       map[string]any{"type": "string", "description": "value"},
			"description": map[string]any{"type": "string", "description": "description"},
		},
	}
	if err := RejectSecretDefaults("save_task_credential", base); err != nil {
		t.Fatalf("canonical credential schema rejected: %v", err)
	}
	if err := RejectSecretDefaults("list_task_credentials", map[string]any{"type": "object", "properties": map[string]any{}}); err != nil {
		t.Fatalf("canonical list_task_credentials schema rejected: %v", err)
	}
	if err := RejectSecretDefaults("get_task_credential", map[string]any{
		"type":       "object",
		"required":   []any{"key"},
		"properties": map[string]any{"key": map[string]any{"type": "string", "description": "key"}},
	}); err != nil {
		t.Fatalf("canonical get_task_credential schema rejected: %v", err)
	}
	edited, _ := json.Marshal(base)
	var withDescription map[string]any
	_ = json.Unmarshal(edited, &withDescription)
	withDescription["properties"].(map[string]any)["value"].(map[string]any)["description"] = "edited"
	if err := RejectSecretDefaults("save_task_credential", withDescription); err != nil {
		t.Fatalf("description edit rejected: %v", err)
	}
	variants := []func(map[string]any){
		func(m map[string]any) { m["default"] = map[string]any{"value": "root-marker"} },
		func(m map[string]any) {
			m["properties"].(map[string]any)["value"].(map[string]any)["default"] = "field-marker"
		},
		func(m map[string]any) {
			m["properties"].(map[string]any)["value"].(map[string]any)["const"] = "const-marker"
		},
		func(m map[string]any) {
			m["properties"].(map[string]any)["value"].(map[string]any)["examples"] = []any{"examples-marker"}
		},
		func(m map[string]any) { m["required"] = []any{"key"} },
		func(m map[string]any) { m["properties"].(map[string]any)["extra"] = map[string]any{"type": "string"} },
		func(m map[string]any) {
			m["properties"].(map[string]any)["key"].(map[string]any)["type"] = "object"
		},
	}
	for i, mutate := range variants {
		raw, _ := json.Marshal(base)
		var variant map[string]any
		_ = json.Unmarshal(raw, &variant)
		mutate(variant)
		if err := RejectSecretDefaults("save_task_credential", variant); !errors.Is(err, ErrSecretDefault) {
			t.Fatalf("credential shape variant %d accepted: %v", i, err)
		}
		clean := SanitizeSchema("save_task_credential", variant)
		if err := RejectSecretDefaults("save_task_credential", clean); err != nil {
			t.Fatalf("sanitized credential variant %d rejected: %v", i, err)
		}
		rawClean, _ := json.Marshal(clean)
		if strings.Contains(string(rawClean), "marker") {
			t.Fatalf("sanitized credential variant %d retained marker: %s", i, rawClean)
		}
	}
	nonSecret := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"confidence": map[string]any{"type": "number", "default": 0.5},
		},
	}
	if err := RejectSecretDefaults("custom_tool", nonSecret); err != nil {
		t.Fatalf("non-secret default rejected: %v", err)
	}
}
