const CREDENTIAL_TOOLS = new Set(["save_task_credential", "list_task_credentials", "get_task_credential"]);

const SENSITIVE_PARAMS = new Set([
  "password",
  "passwd",
  "pass",
  "pwd",
  "passphrase",
  "secret",
  "client_secret",
  "secret_key",
  "private_key",
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "session_token",
  "cookie",
  "cookies",
  "session_cookie",
  "set_cookie",
  "authorization",
  "auth",
  "bearer",
  "api_key",
  "apikey",
  "credential",
  "credentials",
]);

const SENSITIVE_SUFFIXES = [
  "_password",
  "_passwd",
  "_passphrase",
  "_pass",
  "_pwd",
  "_secret",
  "_secret_key",
  "_private_key",
  "_token",
  "_access_token",
  "_refresh_token",
  "_session_token",
  "_cookie",
  "_session_cookie",
  "_api_key",
  "_apikey",
  "_access_key",
  "_credential",
  "_credentials",
  "_authorization",
  "_bearer",
];

export function isCredentialTool(toolKey: string): boolean {
  return CREDENTIAL_TOOLS.has(toolKey);
}

export function isSensitiveToolParam(toolKey: string, name: string): boolean {
  if (isCredentialTool(toolKey)) return true;
  const normalized = name.trim().toLowerCase().replace(/-/g, "_");
  if (SENSITIVE_PARAMS.has(normalized)) return true;
  return SENSITIVE_SUFFIXES.some((suffix) => normalized.endsWith(suffix));
}
