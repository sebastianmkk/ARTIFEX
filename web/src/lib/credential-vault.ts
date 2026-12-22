import type { CredentialInput } from "@/lib/types";

export const CREDENTIAL_VAULT_NOTICE =
  "Do not put usernames, passwords, tokens, cookies, or other credentials in the task description or goal. Add them to the encrypted credential vault instead.";

export const AUTH_TYPE_OPTIONS = [
  { value: "basic", labelKey: "interface.m2939" },
  { value: "bearer", labelKey: "interface.m2940" },
  { value: "cookie", labelKey: "interface.m2941" },
  { value: "other", labelKey: "interface.m2942" },
] as const;

export interface CredentialRowDraft {
  domain: string;
  username: string;
  authType: string;
  secret: string;
  note: string;
}

export function emptyCredentialRow(): CredentialRowDraft {
  return { domain: "", username: "", authType: "basic", secret: "", note: "" };
}

export function isCredentialRowEmpty(row: CredentialRowDraft): boolean {
  return (
    !row.domain.trim() && !row.username.trim() && !row.secret && !row.note.trim() && (!row.authType || row.authType === "basic")
  );
}

export function credentialSecretField(authType: string): "password" | "token" | "cookie" | "secret" {
  switch ((authType || "basic").toLowerCase()) {
    case "basic":
      return "password";
    case "bearer":
    case "token":
      return "token";
    case "cookie":
      return "cookie";
    default:
      return "secret";
  }
}

export function validateCredentialRow(row: CredentialRowDraft): Record<string, string> {
  const errors: Record<string, string> = {};
  const domain = row.domain.trim();
  const username = row.username.trim();
  if (!domain) errors.domain = "interface.m2933";
  else if (domain.length > 253) errors.domain = "interface.m2949";
  if (!username) errors.username = "interface.m2934";
  else if (username.length > 320) errors.username = "interface.m2950";
  if (row.secret.length > 32768) errors.secret = "interface.m2955";
  if (row.note.length > 2000) errors.note = "interface.m2954";
  return errors;
}

export function validateCredentialRows(rows: CredentialRowDraft[]): { errors: Record<number, Record<string, string>>; invalid: boolean } {
  const errors: Record<number, Record<string, string>> = {};
  let invalid = false;
  rows.forEach((row, index) => {
    if (isCredentialRowEmpty(row)) return;
    const rowErrors = validateCredentialRow(row);
    if (Object.keys(rowErrors).length > 0) {
      errors[index] = rowErrors;
      invalid = true;
    }
  });
  return { errors, invalid };
}

export function buildCreateTaskCredentials(rows: CredentialRowDraft[]): CredentialInput[] {
  const out: CredentialInput[] = [];
  for (const row of rows) {
    if (isCredentialRowEmpty(row)) continue;
    const domain = row.domain.trim().toLowerCase();
    const username = row.username.trim();
    const authType = (row.authType || "basic").trim() || "basic";
    if (!domain || !username) continue;
    const outRow: CredentialInput = { domain, username, auth_type: authType };
    if (row.secret !== "") outRow[credentialSecretField(authType)] = row.secret;
    if (row.note.trim() !== "") outRow.note = row.note;
    out.push(outRow);
  }
  return out;
}
