package agent

import (
	"context"
	"encoding/json"
	"github.com/sebastian93921/artifex/db"
	"github.com/sebastian93921/artifex/locale"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// CredentialVaultProvider resolves the server's vault for task agents.
var CredentialVaultProvider func() *db.CredentialVault

func (t *ToolSet) SetCredentialVault(v *db.CredentialVault) { t.vault = v }

func (t *ToolSet) credentialVault() *db.CredentialVault {
	if t.vault != nil {
		return t.vault
	}
	if CredentialVaultProvider != nil {
		return CredentialVaultProvider()
	}
	return nil
}

func (t *ToolSet) resolveTaskVault(ctx context.Context) (*db.CredentialVault, error) {
	if t.taskID <= 0 {
		return nil, locale.NewError("requires task context; no current task")
	}
	vault := t.credentialVault()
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
	return readTool(
		"list_task_credentials",
		locale.Text(t.language, "List this task's stored credentials for one exact domain, including secret payloads, so you can reuse an existing account before creating another."),
		obj(map[string]any{
			"domain": str(locale.Text(t.language, "Exact target domain to retrieve credentials for")),
		}, "domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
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
			return jsonResult(map[string]any{"credentials": entries})
		})
}
