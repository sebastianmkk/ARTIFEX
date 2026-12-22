import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import path from "node:path";
import {
  CREDENTIAL_VAULT_NOTICE,
  buildCreateTaskCredentials,
  credentialSecretField,
  emptyCredentialRow,
  isCredentialRowEmpty,
  validateCredentialRows,
} from "./credential-vault.ts";

test("credential notice is exact and present in create-task UI and MCP adapter", () => {
  const expected = "Do not put usernames, passwords, tokens, cookies, or other credentials in the task description or goal. Add them to the encrypted credential vault instead.";
  assert.equal(CREDENTIAL_VAULT_NOTICE, expected);
  const messages = fs.readFileSync(path.resolve("src/i18n/messages/interface.ts"), "utf8");
  assert.ok(messages.includes(`"m2947": ${JSON.stringify(expected)}`));
  const page = fs.readFileSync(path.resolve("src/app/(main)/function/tasks/page.tsx"), "utf8");
  assert.ok(page.includes('swt("interface.m2947")'));
  assert.ok(page.indexOf('data-testid="credential-vault-notice"') < page.indexOf('htmlFor="description"'));
  assert.ok(page.indexOf('data-testid="credential-vault-notice"') < page.indexOf('htmlFor="goal"'));
  const adapter = fs.readFileSync(path.resolve("../adapters/agent/src/tools.js"), "utf8");
  assert.ok(adapter.includes(expected));
});

test("empty rows are ignored and invalid non-empty rows block submission", () => {
  assert.equal(isCredentialRowEmpty(emptyCredentialRow()), true);
  const emptyOnly = validateCredentialRows([emptyCredentialRow()]);
  assert.equal(emptyOnly.invalid, false);
  assert.deepEqual(buildCreateTaskCredentials([emptyCredentialRow()]), []);

  const rows = [
    emptyCredentialRow(),
    { ...emptyCredentialRow(), domain: "  App.Example.TEST ", username: " alice ", authType: "basic", secret: "synthetic-pw" },
    { ...emptyCredentialRow(), domain: "", username: "missing-domain" },
  ];
  const validation = validateCredentialRows(rows);
  assert.equal(validation.invalid, true);
  assert.ok(validation.errors[2].domain);
  const built = buildCreateTaskCredentials(rows);
  assert.deepEqual(built, [{ domain: "app.example.test", username: "alice", auth_type: "basic", password: "synthetic-pw" }]);
});

test("auth types map to the right secret field and no persistence API is referenced", () => {
  assert.equal(credentialSecretField("basic"), "password");
  assert.equal(credentialSecretField("bearer"), "token");
  assert.equal(credentialSecretField("cookie"), "cookie");
  assert.equal(credentialSecretField("other"), "secret");
  const source = fs.readFileSync(path.resolve("src/lib/credential-vault.ts"), "utf8");
  assert.ok(!source.includes("localStorage"));
  assert.ok(!source.includes("sessionStorage"));
  const page = fs.readFileSync(path.resolve("src/app/(main)/function/credentials/page.tsx"), "utf8");
  assert.ok(page.includes('type="password"'));
  assert.ok(page.includes('autoComplete="new-password"'));
  assert.ok(!page.includes("localStorage"));
});
