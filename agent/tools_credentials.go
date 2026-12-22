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
		locale.Text(t.language, "Save an account created or changed during this task into the encrypted task credential vault so later workers in the same task can reuse it. Saving over an existing entry replaces its secret and marks it agent-created for this task."),
		obj(map[string]any{
			"domain":    str(locale.Text(t.language, "Exact target domain for the account")),
			"username":  str(locale.Text(t.language, "Account username")),
			"password":  str(locale.Text(t.language, "Generated account password")),
			"auth_type": str(locale.Text(t.language, "Optional authentication type, default basic")),
			"note":      str(locale.Text(t.language, "Optional non-secret note")),
		}, "domain", "username", "password"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Domain   string `json:"domain"`
				Username string `json:"username"`
				Password string `json:"password"`
				AuthType string `json:"auth_type"`
				Note     string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "invalid input")), nil
			}
			if strings.TrimSpace(a.Domain) == "" || strings.TrimSpace(a.Username) == "" || a.Password == "" {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "domain, username and password are required")), nil
			}
			vault, err := t.resolveTaskVault(ctx)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			meta, err := vault.SaveTaskCredential(ctx, t.taskID, db.TaskCredentialInput{
				Domain: a.Domain, Username: a.Username, AuthType: a.AuthType, Password: a.Password, Note: a.Note,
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
		Description: locale.Text(t.language, "List this task's stored credentials for one exact domain, including secret payloads, so you can reuse an existing account before creating another."),
		Schema: obj(map[string]any{
			"domain": str(locale.Text(t.language, "Exact target domain to retrieve credentials for")),
		}, "domain"),
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
			return acperm.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var a struct {
				Domain string `json:"domain"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Domain) == "" {
				return actool.Errorf(locale.Text(locale.FromContext(ctx), "domain is required")), nil
			}
			vault, err := t.resolveTaskVault(ctx)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			entries, err := vault.ListTaskCredentialsForAgent(ctx, t.taskID, a.Domain)
			if err != nil {
				return actool.Errorf(locale.ErrorMessage(locale.FromContext(ctx), err)), nil
			}
			return boundedJSONResult(map[string]any{"credentials": entries}, tc)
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
		return actool.Errorf("credential list output exceeds the tool output limit"), nil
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
			return actool.Errorf("credential list output exceeds the tool output limit"), nil
		}
		blocks = append(blocks, llm.TextBlock(s[:end]))
		s = s[end:]
	}
	return actool.Result{Content: blocks}, nil
}
