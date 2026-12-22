package agent

import (
	"context"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/sebastian93921/artifex/db"
	"github.com/sebastian93921/artifex/locale"
)

func (t *ToolSet) SetCredentialVault(v *db.CredentialVault) { t.vault = v }

func (t *ToolSet) resolveTaskVault(ctx context.Context) (*db.CredentialVault, error) {
	if t.taskID <= 0 {
		return nil, locale.NewError("requires task context; no current task")
	}
	vault := t.vault
	if vault == nil || !vault.Enabled() {
		return nil, locale.NewError("credential vault is unavailable")
	}
	return vault, nil
}

func (t *ToolSet) saveTaskCredential() actool.CoreTool {
	return writeTool(
		"save_task_credential",
		locale.Text(t.language, "Save a key/value credential created or updated during this task into the encrypted task credential vault so later workers in the same task can reuse it. Saving over an existing key replaces its value and marks it agent-created for this task."),
		obj(map[string]any{
			"key":         str(locale.Text(t.language, "Unique credential key (e.g. admin_password, api_token, ssh_key)")),
			"value":       str(locale.Text(t.language, "Secret credential value to encrypt and store")),
			"description": str(locale.Text(t.language, "Optional non-secret description of what this credential is for")),
		}, "key", "value"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Key         string `json:"key"`
				Value       string `json:"value"`
				Description string `json:"description"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "invalid input")), nil
			}
			if strings.TrimSpace(a.Key) == "" || a.Value == "" {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "key and value are required")), nil
			}
			vault, err := t.resolveTaskVault(ctx)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			meta, err := vault.SaveTaskCredential(ctx, t.taskID, db.TaskCredentialInput{
				Key: a.Key, Value: a.Value, Description: a.Description,
			})
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			return jsonResult(meta)
		})
}

func (t *ToolSet) listTaskCredentials() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "list_task_credentials",
		Description: locale.Text(t.language, "List this task's stored credential metadata (keys, descriptions, and whether a value is stored) without secret values. Use get_task_credential(key) to retrieve a specific credential's decrypted value when needed."),
		Schema:      obj(map[string]any{}),
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
			return acperm.Allowed()
		},
		Run: func(ctx context.Context, _ json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			vault, err := t.resolveTaskVault(ctx)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			entries, err := vault.ListTaskCredentialsForAgent(ctx, t.taskID)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			return boundedJSONResult(map[string]any{"credentials": entries}, tc)
		},
	})
}

func (t *ToolSet) getTaskCredential() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "get_task_credential",
		Description: locale.Text(t.language, "Retrieve one task credential by exact key, including its decrypted value. Use list_task_credentials first or check the graph overview to discover available keys."),
		Schema: obj(map[string]any{
			"key": str(locale.Text(t.language, "Exact credential key to retrieve")),
		}, "key"),
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
			return acperm.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Key string `json:"key"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Key) == "" {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "key is required")), nil
			}
			vault, err := t.resolveTaskVault(ctx)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			entry, err := vault.GetTaskCredentialForAgent(ctx, t.taskID, a.Key)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			return boundedJSONResult(map[string]any{"credential": entry}, tc)
		},
	})
}

func boundedJSONResult(v any, tc *actool.ToolContext) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	max := 30000
	if tc != nil && tc.MaxOutputChars > 0 {
		max = tc.MaxOutputChars
	}
	if len(b) <= max {
		return actool.Text(string(b)), nil
	}
	if max < 64 {
		return actool.Errorf("credential output exceeds the tool output limit"), nil
	}
	s := string(b)
	var blocks []llm.ContentBlock
	for len(s) > 0 {
		end := max
		if end > len(s) {
			end = len(s)
		}
		for end < len(s) && end > 0 && !utf8.RuneStart(s[end]) {
			end--
		}
		if end == 0 {
			return actool.Errorf("credential output exceeds the tool output limit"), nil
		}
		blocks = append(blocks, llm.TextBlock(s[:end]))
		s = s[end:]
	}
	return actool.Result{Content: blocks}, nil
}
