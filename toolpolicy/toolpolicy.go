package toolpolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

var ErrSecretDefault = errors.New("secret tool parameters cannot have default values")

var ErrToolSchema = fmt.Errorf("tool schema must be a JSON object: %w", ErrSecretDefault)

var ErrCredentialSchema = fmt.Errorf("credential tool schema structure is fixed: %w", ErrSecretDefault)

func CredentialTool(toolKey string) bool {
	switch strings.TrimSpace(toolKey) {
	case "save_task_credential", "list_task_credentials", "get_task_credential":
		return true
	}
	return false
}

type credentialSchemaShape struct {
	fields   []string
	required []string
}

var credentialSchemaShapes = map[string]credentialSchemaShape{
	"save_task_credential": {
		fields:   []string{"key", "value", "description"},
		required: []string{"key", "value"},
	},
	"list_task_credentials": {
		fields:   []string{},
		required: []string{},
	},
	"get_task_credential": {
		fields:   []string{"key"},
		required: []string{"key"},
	},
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

func stringList(value any) ([]string, bool) {
	switch v := value.(type) {
	case []string:
		return v, true
	case []any:
		out := make([]string, 0, len(v))
		for _, raw := range v {
			item, ok := raw.(string)
			if !ok {
				return nil, false
			}
			out = append(out, item)
		}
		return out, true
	}
	return nil, false
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func validCredentialSchemaShape(toolKey string, schema map[string]any) bool {
	shape, ok := credentialSchemaShapes[strings.TrimSpace(toolKey)]
	if !ok || schema == nil {
		return false
	}
	if schema["type"] != "object" {
		return false
	}
	if len(shape.required) == 0 {
		if len(schema) == 2 {
			if _, hasProps := schema["properties"]; !hasProps {
				return false
			}
		} else if len(schema) == 3 {
			required, ok := stringList(schema["required"])
			if !ok || len(required) != 0 {
				return false
			}
		} else {
			return false
		}
	} else {
		if len(schema) != 3 {
			return false
		}
		required, ok := stringList(schema["required"])
		if !ok || !equalStrings(required, shape.required) {
			return false
		}
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok || len(props) != len(shape.fields) {
		return false
	}
	for _, field := range shape.fields {
		raw, exists := props[field]
		if !exists {
			return false
		}
		prop, ok := raw.(map[string]any)
		if !ok || prop["type"] != "string" {
			return false
		}
		for key, value := range prop {
			switch key {
			case "type":
			case "description":
				if _, ok := value.(string); !ok {
					return false
				}
			default:
				return false
			}
		}
	}
	return true
}

func canonicalCredentialSchema(toolKey string, source map[string]any) map[string]any {
	shape, ok := credentialSchemaShapes[strings.TrimSpace(toolKey)]
	if !ok {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	props := map[string]any{}
	var sourceProps map[string]any
	if source != nil {
		sourceProps, _ = source["properties"].(map[string]any)
	}
	for _, field := range shape.fields {
		prop := map[string]any{"type": "string"}
		if sourceProps != nil {
			if raw, exists := sourceProps[field]; exists {
				if srcProp, ok := raw.(map[string]any); ok {
					if desc, ok := srcProp["description"].(string); ok {
						prop["description"] = desc
					}
				}
			}
		}
		props[field] = prop
	}
	out := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(shape.required) > 0 {
		out["required"] = append([]string(nil), shape.required...)
	}
	return out
}

func schemaRejectsKeyword(toolKey string, node map[string]any, inSensitive bool, keyword string) bool {
	if _, exists := node[keyword]; !exists {
		return false
	}
	if CredentialTool(toolKey) || inSensitive {
		return true
	}
	switch keyword {
	case "default":
		return sensitiveDefaultValue(node[keyword])
	case "const", "examples":
		return sensitiveDefaultValue(node[keyword])
	}
	return false
}

func visitValue(toolKey string, value any, inSensitive bool, visit func(map[string]any, bool)) {
	switch v := value.(type) {
	case map[string]any:
		visitNode(toolKey, v, inSensitive, visit)
	case []any:
		for _, child := range v {
			visitValue(toolKey, child, inSensitive, visit)
		}
	}
}

func visitNode(toolKey string, node map[string]any, inSensitive bool, visit func(map[string]any, bool)) {
	if node == nil {
		return
	}
	visit(node, inSensitive)
	if props, ok := node["properties"].(map[string]any); ok {
		for name, raw := range props {
			visitValue(toolKey, raw, CredentialTool(toolKey) || inSensitive || SensitiveParam(name), visit)
		}
	}
	for key, value := range node {
		switch key {
		case "properties", "default", "enum", "const", "description", "title", "examples", "$comment":
			continue
		}
		childSensitive := CredentialTool(toolKey) || inSensitive
		switch key {
		case "patternProperties", "$defs", "definitions", "dependentSchemas":
			if sub, ok := value.(map[string]any); ok {
				for _, raw := range sub {
					visitValue(toolKey, raw, childSensitive, visit)
				}
				continue
			}
		}
		visitValue(toolKey, value, childSensitive, visit)
	}
}

func RejectSecretDefaults(toolKey string, schema map[string]any) error {
	if schema == nil {
		return nil
	}
	if CredentialTool(toolKey) {
		if !validCredentialSchemaShape(toolKey, schema) {
			return ErrCredentialSchema
		}
		return nil
	}
	rejected := false
	visitNode(toolKey, schema, false, func(node map[string]any, inSensitive bool) {
		if rejected {
			return
		}
		for _, keyword := range []string{"default", "const", "examples"} {
			if schemaRejectsKeyword(toolKey, node, inSensitive, keyword) {
				rejected = true
				return
			}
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
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return ErrToolSchema
	}
	schema, ok := value.(map[string]any)
	if !ok {
		return ErrToolSchema
	}
	return RejectSecretDefaults(toolKey, schema)
}

func sanitizeValue(toolKey string, value any, inSensitive bool) (any, bool) {
	switch v := value.(type) {
	case map[string]any:
		if v == nil {
			return v, false
		}
		changed := false
		for _, keyword := range []string{"default", "const", "examples"} {
			if schemaRejectsKeyword(toolKey, v, inSensitive, keyword) {
				delete(v, keyword)
				changed = true
			}
		}
		if props, ok := v["properties"].(map[string]any); ok {
			for name, raw := range props {
				childSensitive := CredentialTool(toolKey) || inSensitive || SensitiveParam(name)
				if next, childChanged := sanitizeValue(toolKey, raw, childSensitive); childChanged {
					props[name] = next
					changed = true
				}
			}
		}
		for key, child := range v {
			switch key {
			case "properties", "default", "enum", "const", "description", "title", "examples", "$comment":
				continue
			}
			childSensitive := CredentialTool(toolKey) || inSensitive
			switch key {
			case "patternProperties", "$defs", "definitions", "dependentSchemas":
				if sub, ok := child.(map[string]any); ok {
					for name, raw := range sub {
						if next, subChanged := sanitizeValue(toolKey, raw, childSensitive); subChanged {
							sub[name] = next
							changed = true
						}
					}
					continue
				}
			}
			if next, childChanged := sanitizeValue(toolKey, child, childSensitive); childChanged {
				v[key] = next
				changed = true
			}
		}
		return v, changed
	case []any:
		changed := false
		for i, child := range v {
			if next, childChanged := sanitizeValue(toolKey, child, inSensitive); childChanged {
				v[i] = next
				changed = true
			}
		}
		return v, changed
	default:
		return value, false
	}
}

func SanitizeSchema(toolKey string, schema map[string]any) map[string]any {
	if schema == nil {
		return nil
	}
	if CredentialTool(toolKey) {
		return canonicalCredentialSchema(toolKey, schema)
	}
	b, err := json.Marshal(schema)
	if err != nil {
		return schema
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		return schema
	}
	next, changed := sanitizeValue(toolKey, out, false)
	clean, ok := next.(map[string]any)
	if !changed || !ok {
		return schema
	}
	return clean
}

func SanitizeSchemaRaw(toolKey string, raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return raw
	}
	if CredentialTool(toolKey) {
		source, _ := value.(map[string]any)
		clean := canonicalCredentialSchema(toolKey, source)
		if b, err := json.Marshal(clean); err == nil {
			return b
		}
		return raw
	}
	if _, ok := value.(map[string]any); !ok {
		return json.RawMessage("{}")
	}
	next, changed := sanitizeValue(toolKey, value, false)
	if !changed {
		return raw
	}
	b, err := json.Marshal(next)
	if err != nil {
		return raw
	}
	return b
}
