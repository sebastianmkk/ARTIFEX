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

export function trimCredentialWhitespace(value: string): string {
  return value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");
}

export function isCredentialRowEmpty(row: CredentialRowDraft): boolean {
  return (
    !trimCredentialWhitespace(row.domain) &&
    !trimCredentialWhitespace(row.username) &&
    !row.secret &&
    !trimCredentialWhitespace(row.note) &&
    (!row.authType || row.authType === "basic")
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

const CONTROL_RE = /[\u0000-\u001f\u007f-\u009f\ufeff]/;
const SPACE_RE = /\p{White_Space}/u;
const INVALID_CHAR_RE = /[\p{White_Space}\u0000-\u001f\u007f-\u009f\ufeff]/u;
const HOST_RE = /^[a-z0-9][a-z0-9._-]*$/;
const PORT_RE = /^[1-9][0-9]{0,4}$/;
const IPV4_PART_RE = /^(0|[1-9][0-9]{0,2})$/;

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

function validIPv4(value: string): boolean {
  const parts = value.split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => IPV4_PART_RE.test(part) && Number(part) <= 255);
}

function validIPv6(value: string): boolean {
  if (!value || !value.includes(":") || value.includes("%")) return false;
  if (!/^[0-9a-f:.]+$/.test(value)) return false;
  const halves = value.split("::");
  if (halves.length > 2) return false;
  const countGroups = (part: string, allowIPv4Tail: boolean): number | null => {
    if (part === "") return 0;
    const groups = part.split(":");
    let count = 0;
    for (let i = 0; i < groups.length; i++) {
      const group = groups[i];
      if (i === groups.length - 1 && group.includes(".")) {
        if (!allowIPv4Tail || !validIPv4(group)) return null;
        count += 2;
        continue;
      }
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      count++;
    }
    return count;
  };
  const left = countGroups(halves[0], halves.length === 1);
  const right = halves.length === 2 ? countGroups(halves[1], true) : 0;
  if (left === null || right === null) return false;
  const total = left + right;
  return halves.length === 2 ? total < 8 : total === 8;
}

function validPort(port: string): boolean {
  return PORT_RE.test(port) && Number(port) >= 1 && Number(port) <= 65535;
}

export function validCredentialDomain(domain: string): boolean {
  domain = domain.toLowerCase();
  if (!domain || runeLength(domain) > 253) return false;
  if (INVALID_CHAR_RE.test(domain)) return false;
  if (/[/?#@\\]/.test(domain)) return false;
  if (!domain.includes(":")) return true;
  if (domain.startsWith("[")) {
    const end = domain.indexOf("]:");
    if (end <= 1) return false;
    return validIPv6(domain.slice(1, end)) && validPort(domain.slice(end + 2));
  }
  const colon = domain.indexOf(":");
  if (colon > 0 && !domain.slice(colon + 1).includes(":")) {
    const host = domain.slice(0, colon);
    const port = domain.slice(colon + 1);
    if (validPort(port)) return HOST_RE.test(host);
  }
  return validIPv6(domain);
}

export function validCredentialUsername(username: string): boolean {
  return (
    username.length > 0 &&
    runeLength(username) <= 320 &&
    !INVALID_CHAR_RE.test(username) &&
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
  const domain = trimCredentialWhitespace(row.domain).toLowerCase();
  const username = trimCredentialWhitespace(row.username);
  if (!domain) errors.domain = "interface.m2933";
  else if (!validCredentialDomain(domain)) {
    errors.domain = runeLength(domain) > 253 ? "interface.m2949" : "interface.m2956";
  }
  if (!username) errors.username = "interface.m2934";
  else if (!validCredentialUsername(username)) {
    errors.username = runeLength(username) > 320 ? "interface.m2950" : "interface.m2957";
  }
  const authType = (trimCredentialWhitespace(row.authType) || "basic").toLowerCase();
  if (runeLength(authType) > 64 || SPACE_RE.test(authType) || CONTROL_RE.test(authType)) {
    errors.auth_type = "interface.m2959";
  }
  if (credentialSecretPayloadBytes(authType, row.secret) > 32768) errors.secret = "interface.m2955";
  if (runeLength(row.note) > 2000 || row.note.includes("\u0000")) errors.note = "interface.m2954";
  return errors;
}

export function validateCredentialRows(rows: CredentialRowDraft[]): { errors: Record<number, Record<string, string>>; invalid: boolean } {
  const errors: Record<number, Record<string, string>> = {};
  let invalid = false;
  const seen = new Map<string, number>();
  rows.forEach((row, index) => {
    if (isCredentialRowEmpty(row)) return;
    const rowErrors = validateCredentialRow(row);
    const domain = trimCredentialWhitespace(row.domain).toLowerCase();
    const username = trimCredentialWhitespace(row.username);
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
    const domain = trimCredentialWhitespace(row.domain).toLowerCase();
    const username = trimCredentialWhitespace(row.username);
    const authType = (trimCredentialWhitespace(row.authType) || "basic").toLowerCase();
    if (!domain || !username) continue;
    const outRow: CredentialInput = { domain, username, auth_type: authType };
    if (row.secret !== "") outRow[credentialSecretField(authType)] = row.secret;
    if (trimCredentialWhitespace(row.note) !== "") outRow.note = row.note;
    out.push(outRow);
  }
  return out;
}
