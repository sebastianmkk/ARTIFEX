import type { CredentialInput } from "@/lib/types";

export const CREDENTIAL_VAULT_NOTICE =
  "Do not put usernames, passwords, tokens, cookies, or other credentials in the task description or goal. Add them to the encrypted credential vault instead.";

export interface CredentialRowDraft {
  key: string;
  value: string;
  description: string;
}

export function emptyCredentialRow(): CredentialRowDraft {
  return { key: "", value: "", description: "" };
}

export function trimCredentialWhitespace(value: string): string {
  return value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
}

export function isCredentialRowEmpty(row: CredentialRowDraft): boolean {
  return !trimCredentialWhitespace(row.key) && !row.value && !trimCredentialWhitespace(row.description);
}

const KEY_INVALID_CHAR_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\ufeff]/;

function runeLength(value: string): number {
  return Array.from(value).length;
}

function utf8Length(value: string): number {
  return new TextEncoder().encode(value).length;
}

export function validCredentialKey(key: string): boolean {
  const trimmed = trimCredentialWhitespace(key);
  if (!trimmed || trimmed !== key) return false;
  if (runeLength(key) > 256) return false;
  return !KEY_INVALID_CHAR_RE.test(key);
}

export function credentialValueBytes(value: string): number {
  if (!value) return 0;
  return utf8Length(value);
}

export function validateCredentialRow(row: CredentialRowDraft): Record<string, string> {
  const errors: Record<string, string> = {};
  const key = trimCredentialWhitespace(row.key);
  if (!key) errors.key = "interface.m2933";
  else if (!validCredentialKey(key)) {
    errors.key = runeLength(key) > 256 ? "interface.m2949" : "interface.m2956";
  }
  if (credentialValueBytes(row.value) > 32768) errors.value = "interface.m2955";
  if (runeLength(row.description) > 2000 || row.description.includes("\u0000")) errors.description = "interface.m2954";
  return errors;
}

export function validateCredentialRows(rows: CredentialRowDraft[]): { errors: Record<number, Record<string, string>>; invalid: boolean } {
  const errors: Record<number, Record<string, string>> = {};
  let invalid = false;
  const seen = new Map<string, number>();
  rows.forEach((row, index) => {
    if (isCredentialRowEmpty(row)) return;
    const rowErrors = validateCredentialRow(row);
    const key = trimCredentialWhitespace(row.key);
    if (key && validCredentialKey(key)) {
      if (seen.has(key)) {
        rowErrors.key = "interface.m2958";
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
    const key = trimCredentialWhitespace(row.key);
    if (!key) continue;
    const outRow: CredentialInput = { key };
    if (row.value !== "") outRow.value = row.value;
    if (trimCredentialWhitespace(row.description) !== "") outRow.description = row.description;
    out.push(outRow);
  }
  return out;
}
