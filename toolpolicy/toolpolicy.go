package toolpolicy

import (
	"encoding/json"
	"errors"
	"strings"
)

var ErrSecretDefault = errors.New("secret tool parameters cannot have default values")

func CredentialTool(toolKey string) bool {
	switch strings.TrimSpace(toolKey) {
	case "save_task_credential", "list_task_credentials":
		return true
	}
	return false
}

func SensitiveParam(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.ReplaceAll(n, "-", "_")
	switch n {
	case "password", "passwd", "pass", "pwd", "passphrase",
		"secret", "client_secret", "secret_key", "private_key",
		"token", "access_token", "refresh_token", "id_token", "session_token",
		"cookie", "cookies", "session_cookie", "set_cookie",
		"authorization", "auth", "bearer", "api_key", "apikey",
		"credential", "credentials":
		return true
	}
	for _, prefix := range []string{"has_", "include_", "show_", "use_", "require_", "requires_", "enable_", "allow_", "with_"} {
		if strings.HasPrefix(n, prefix) {
			return false
		}
	}
	for _, suffix := range []string{
		"_password", "_passwd", "_passphrase", "_pass", "_pwd",
		"_secret", "_secret_key", "_private_key", "_token", "_access_token",
		"_refresh_token", "_session_token", "_cookie", "_session_cookie",
		"_api_key", "_apikey", "_access_key", "_credential", "_credentials",
		"_authorization", "_bearer",
	} {
		if strings.HasSuffix(n, suffix) {
			return true
		}
	}
	return false
}

func sensitiveDefaultValue(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for key, child := range v {
			if SensitiveParam(key) || sensitiveDefaultValue(child) {
				return true
			}
		}
	case []any:
		for _, child := range v {
			if sensitiveDefaultValue(child) {
				return true
			}
		}
	}
	return false
}

func schemaRejectsDefault(toolKey string, node map[string]any, inSensitive bool) bool {
	if _, exists := node["default"]; exists {
		if CredentialTool(toolKey) || inSensitive {
			return true
		}
		if sensitiveDefaultValue(node["default"]) {
			return true
		}
	}
	return false
}

func visitSchema(toolKey string, node map[string]any, inSensitive bool, fn func(map[string]any, bool)) {
	if node == nil {
		return
	}
	fn(node, inSensitive)
	if props, ok := node["properties"].(map[string]any); ok {
		for name, raw := range props {
			child, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			visitSchema(toolKey, child, CredentialTool(toolKey) || inSensitive || SensitiveParam(name), fn)
		}
	}
	for key, value := range node {
		switch key {
		case "properties", "default", "enum", "const", "description", "title", "examples":
			continue
		}
		switch child := value.(type) {
		case map[string]any:
			if key == "patternProperties" || key == "$defs" || key == "definitions" || key == "dependentSchemas" {
				for _, raw := range child {
					if sub, ok := raw.(map[string]any); ok {
						visitSchema(toolKey, sub, CredentialTool(toolKey) || inSensitive, fn)
					}
				}
				continue
			}
			visitSchema(toolKey, child, CredentialTool(toolKey) || inSensitive, fn)
		case []any:
			for _, raw := range child {
				if sub, ok := raw.(map[string]any); ok {
					visitSchema(toolKey, sub, CredentialTool(toolKey) || inSensitive, fn)
				}
			}
		}
	}
}

func RejectSecretDefaults(toolKey string, schema map[string]any) error {
	if schema == nil {
		return nil
	}
	rejected := false
	visitSchema(toolKey, schema, CredentialTool(toolKey), func(node map[string]any, inSensitive bool) {
		if !rejected && schemaRejectsDefault(toolKey, node, inSensitive) {
			rejected = true
		}
	})
	if rejected {
		return ErrSecretDefault
	}
	return nil
}

func RejectSecretDefaultsRaw(toolKey string, raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var schema map[string]any
	if err := json.Unmarshal(raw, &schema); err != nil {
		return nil
	}
	return RejectSecretDefaults(toolKey, schema)
}

func SanitizeSchema(toolKey string, schema map[string]any) map[string]any {
	if schema == nil {
		return nil
	}
	b, err := json.Marshal(schema)
	if err != nil {
		return schema
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		return schema
	}
	changed := false
	visitSchema(toolKey, out, CredentialTool(toolKey), func(node map[string]any, inSensitive bool) {
		if schemaRejectsDefault(toolKey, node, inSensitive) {
			delete(node, "default")
			changed = true
		}
	})
	if !changed {
		return schema
	}
	return out
}

func SanitizeSchemaRaw(toolKey string, raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var schema map[string]any
	if json.Unmarshal(raw, &schema) != nil {
		return raw
	}
	clean := SanitizeSchema(toolKey, schema)
	if len(clean) == 0 && len(schema) == 0 {
		return raw
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return raw
	}
	return b
}
