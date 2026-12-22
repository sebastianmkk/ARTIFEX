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

const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const SPACE_RE = /[\s\p{White_Space}]/u;
const HOST_PORT_RE = /^(\[[0-9a-f:]+\]|[a-z0-9][a-z0-9._-]*):(0|[1-9][0-9]{0,4})$/;

function runeLength(value: string): number {
  return Array.from(value).length;
}

function utf8Length(value: string): number {
  return new TextEncoder().encode(value).length;
}

// Go encoding/json escapes HTML-sensitive characters and U+2028/U+2029.
function goJSONString(value: string): string {
  return JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

export function validCredentialDomain(domain: string): boolean {
  if (!domain || runeLength(domain) > 253) return false;
  if (SPACE_RE.test(domain) || CONTROL_RE.test(domain)) return false;
  if (/[/?#@\\]/.test(domain)) return false;
  if (!domain.includes(":")) return true;
  const match = HOST_PORT_RE.exec(domain);
  if (match) {
    const port = Number(match[2]);
    return port >= 1 && port <= 65535;
  }
  return /^[0-9a-f:]+$/.test(domain) && domain.includes("::");
}

export function validCredentialUsername(username: string): boolean {
  return (
    username.length > 0 &&
    runeLength(username) <= 320 &&
    !SPACE_RE.test(username) &&
    !CONTROL_RE.test(username) &&
    !username.includes(":")
  );
}

export function credentialSecretPayloadBytes(authType: string, secret: string): number {
  if (!secret) return 0;
  const field = credentialSecretField(authType);
  return utf8Length(`{"${field}":${goJSONString(secret)}}`);
}

export function validateCredentialRow(row: CredentialRowDraft): Record<string, string> {
  const errors: Record<string, string> = {};
  const domain = row.domain.trim().toLowerCase();
  const username = row.username.trim();
  if (!domain) errors.domain = "interface.m2933";
  else if (!validCredentialDomain(domain)) {
    errors.domain = runeLength(domain) > 253 ? "interface.m2949" : "interface.m2956";
  }
  if (!username) errors.username = "interface.m2934";
  else if (!validCredentialUsername(username)) {
    errors.username = runeLength(username) > 320 ? "interface.m2950" : "interface.m2957";
  }
  const authType = (row.authType || "basic").trim().toLowerCase() || "basic";
  if (runeLength(authType) > 64 || SPACE_RE.test(authType) || CONTROL_RE.test(authType)) {
    errors.auth_type = "interface.m2959";
  }
  if (credentialSecretPayloadBytes(authType, row.secret) > 32768) errors.secret = "interface.m2955";
  if (runeLength(row.note) > 2000) errors.note = "interface.m2954";
  return errors;
}

export function validateCredentialRows(rows: CredentialRowDraft[]): { errors: Record<number, Record<string, string>>; invalid: boolean } {
  const errors: Record<number, Record<string, string>> = {};
  let invalid = false;
  const seen = new Map<string, number>();
  rows.forEach((row, index) => {
    if (isCredentialRowEmpty(row)) return;
    const rowErrors = validateCredentialRow(row);
    const domain = row.domain.trim().toLowerCase();
    const username = row.username.trim();
    if (domain && username && validCredentialDomain(domain) && validCredentialUsername(username)) {
      const key = `${domain}\u0000${username}`;
      if (seen.has(key)) {
        rowErrors.username = "interface.m2958";
      } else {
        seen.set(key, index);
      }
    }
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
    const authType = (row.authType || "basic").trim().toLowerCase() || "basic";
    if (!domain || !username) continue;
    const outRow: CredentialInput = { domain, username, auth_type: authType };
    if (row.secret !== "") outRow[credentialSecretField(authType)] = row.secret;
    if (row.note.trim() !== "") outRow.note = row.note;
    out.push(outRow);
  }
  return out;
}
