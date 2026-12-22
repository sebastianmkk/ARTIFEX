import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import extension from "../pi-extension.js";

const url = process.env.ARTIFEX_E2E_URL;
assert.ok(url, "Run through ARTIFEX_ADAPTER_E2E=1 go test ./server -run TestAgentAdapterE2E -count=1 -v with a disposable database.");
const password = process.env.ARTIFEX_E2E_PASSWORD;
const findingID = process.env.ARTIFEX_E2E_FINDING_ID;

async function connect(t, overrides = {}) {
  const transport = new StdioClientTransport({
    command: process.execPath, args: [fileURLToPath(new URL("../src/mcp.js", import.meta.url))],
    env: { ...process.env, ARTIFEX_URL: url, ARTIFEX_TOKEN: "", ARTIFEX_PASSWORD: password,
      ARTIFEX_ALLOW_WRITES: "true", ...overrides }, stderr: "pipe",
  });
  const stderrChunks = [];
  transport.stderr?.on("data", (chunk) => stderrChunks.push(chunk));
  const client = new Client({ name: "artifex-e2e", version: "1.0.0" });
  await client.connect(transport);
  client.stderrText = () => Buffer.concat(stderrChunks).toString("utf8");
  t.after(() => client.close());
  return client;
}

async function call(client, name, args = {}) {
  const result = await client.callTool({ name: `artifex_${name}`, arguments: args });
  assert.ok(!result.isError, `tool call ${name} failed`);
  const parsed = JSON.parse(result.content[0].text);
  assert.ok(JSON.stringify(parsed) === JSON.stringify(result.structuredContent), `tool call ${name} response mismatch`);
  return result.structuredContent.data;
}

test("MCP stdio → real authenticated backend → persisted task, controls, coverage and findings", async (t) => {
  const client = await connect(t);
  const { tools } = await client.listTools();
  assert.equal(tools.length, 8);
  assert.equal(tools.find((tool) => tool.name === "artifex_create_task").annotations.readOnlyHint, false);
  const health = await call(client, "health");
  assert.ok(health);
  const created = await call(client, "create_task", {
    name: "Agent adapter E2E", description: "Local isolated fixture; do not contact targets.", goal: "Record a task for adapter verification.",
  });
  assert.match(created.id, /^[1-9][0-9]*$/);
  assert.equal(created.goal, "Record a task for adapter verification.");
  const task = await call(client, "get_task", { task_id: created.id });
  assert.equal(task.id, created.id);
  const listed = await call(client, "list_tasks", { limit: 100 });
  assert.ok(listed.tasks.some((task) => task.id === created.id));
  await call(client, "control_task", { task_id: created.id, action: "pause" });
  assert.equal((await call(client, "get_task", { task_id: created.id })).paused, true);
  await call(client, "control_task", { task_id: created.id, action: "resume" });
  assert.equal((await call(client, "get_task", { task_id: created.id })).paused, false);
  assert.ok(await call(client, "get_coverage", { task_id: created.id }));
  const findings = await call(client, "list_findings", { severity: "high", q: "adapter fixture" });
  assert.ok(findings.items.some((finding) => finding.id === findingID));
  const finding = await call(client, "get_finding", { finding_id: findingID });
  assert.equal(finding.id, findingID);
  assert.match(finding.evidence, /SIMULATED/);
  const empty = await call(client, "list_findings", { task_id: created.id });
  assert.equal(empty.total, 0);
  const page = await call(client, "list_tasks", { page: 100, limit: 1 });
  assert.equal(page.tasks.length, 0);
});

test("MCP create_task has the credential notice and returns metadata only for initial credentials", async (t) => {
  const client = await connect(t);
  const { tools } = await client.listTools();
  const create = tools.find((tool) => tool.name === "artifex_create_task");
  const notice = "Do not put usernames, passwords, tokens, cookies, or other credentials in the task description or goal. Add them to the encrypted credential vault instead.";
  assert.ok(create.description.includes(notice));
  assert.ok(create.inputSchema.properties.description.description.includes(notice));
  assert.ok(create.inputSchema.properties.goal.description.includes(notice));
  const secret = "mcp-synthetic-password";
  const created = await call(client, "create_task", {
    name: "MCP credential vault fixture",
    description: "Synthetic credential vault fixture; do not contact targets.",
    goal: "Verify initial credential metadata.",
    credentials: [{ domain: "mcp-vault.example.test", username: "mcp-user", password: secret }],
  });
  assert.match(created.id, /^[1-9][0-9]*$/);
  assert.ok(Array.isArray(created.credentials));
  assert.equal(created.credentials.length, 1);
  assert.equal(created.credentials[0].domain, "mcp-vault.example.test");
  assert.equal(created.credentials[0].has_secret, true);
  const serialized = JSON.stringify(created);
  assert.ok(!serialized.includes(secret));
  assert.ok(!serialized.includes("enc:v1:"));
  await call(client, "control_task", { task_id: created.id, action: "pause" });
  const badSecret = "mcp-synthetic-invalid-secret";
  const bad = await client.callTool({ name: "artifex_create_task", arguments: {
    name: "MCP invalid credential fixture", description: "Synthetic invalid credential fixture.",
    goal: "Verify atomic failure.", credentials: [{ domain: "", username: "mcp-user", password: badSecret }],
  } });
  assert.equal(bad.isError, true);
  assert.ok(!JSON.stringify(bad).includes(badSecret));
  const listed = await call(client, "list_tasks", { limit: 100 });
  assert.ok(!listed.tasks.some((task) => task.name === "MCP invalid credential fixture"));
  // Valid adapter schema, backend-rejected duplicate identities: zero task/credential writes and clean logs.
  const duplicateSecret = "mcp-duplicate-synthetic-secret-1";
  const duplicateSecond = "mcp-duplicate-synthetic-secret-2";
  const duplicate = await client.callTool({ name: "artifex_create_task", arguments: {
    name: "MCP duplicate credential fixture", description: "Synthetic duplicate credential fixture.",
    goal: "Verify backend atomic rejection.", credentials: [
      { domain: "mcp-duplicate.example.test", username: "dup", password: duplicateSecret },
      { domain: " MCP-DUPLICATE.example.test ", username: "dup", password: duplicateSecond },
    ],
  } });
  assert.equal(duplicate.isError, true);
  const duplicateText = JSON.stringify(duplicate);
  assert.ok(!duplicateText.includes(duplicateSecret));
  assert.ok(!duplicateText.includes(duplicateSecond));
  assert.ok(!duplicateText.includes("enc:v1:"));
  const afterDuplicate = await call(client, "list_tasks", { limit: 100 });
  assert.ok(!afterDuplicate.tasks.some((task) => task.name === "MCP duplicate credential fixture"));
  const stderr = client.stderrText();
  for (const leaked of [secret, badSecret, duplicateSecret, duplicateSecond]) {
    assert.ok(!stderr.includes(leaked), "MCP stderr leaked a synthetic secret");
  }
  assert.ok(!JSON.stringify(created).includes(secret));
});

test("MCP surfaces authentication, missing tasks and invalid input as errors; read-only mode hides writes", async (t) => {
  const readonly = await connect(t, { ARTIFEX_ALLOW_WRITES: "false" });
  assert.equal((await readonly.listTools()).tools.length, 6);
  const disabled = await readonly.callTool({ name: "artifex_create_task", arguments: { description: "x", goal: "y" } });
  assert.equal(disabled.isError, true);
  assert.match(disabled.content[0].text, /not found/);
  const missing = await readonly.callTool({ name: "artifex_get_task", arguments: { task_id: "999999999" } });
  assert.equal(missing.isError, true);
  assert.match(missing.content[0].text, /HTTP 404/);
  const invalid = await readonly.callTool({ name: "artifex_get_task", arguments: { task_id: "../settings" } });
  assert.equal(invalid.isError, true);
  const invalidAuth = await connect(t, { ARTIFEX_TOKEN: "invalid-fixture-token", ARTIFEX_PASSWORD: "" });
  const denied = await invalidAuth.callTool({ name: "artifex_list_tasks", arguments: {} });
  assert.equal(denied.isError, true);
  assert.match(denied.content[0].text, /HTTP 401/);
  assert.ok(!denied.content[0].text.includes("invalid-fixture-token"));
});

test("Pi tools → same real backend → create and read task, retrieve evidence, reject bad IDs", async () => {
  const saved = { ...process.env };
  Object.assign(process.env, { ARTIFEX_URL: url, ARTIFEX_TOKEN: "", ARTIFEX_PASSWORD: password, ARTIFEX_ALLOW_WRITES: "true" });
  const tools = new Map();
  try { extension({ registerTool: (tool) => tools.set(tool.name, tool) }); }
  finally {
    for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
    Object.assign(process.env, saved);
  }
  const run = async (name, args) => (await tools.get(`artifex_${name}`).execute("e2e", args)).details.data;
  const created = await run("create_task", { description: "Pi local fixture", goal: "Verify Pi tool adapter" });
  assert.equal((await run("get_task", { task_id: created.id })).goal, "Verify Pi tool adapter");
  assert.equal((await run("get_finding", { finding_id: findingID })).id, findingID);
  await assert.rejects(run("get_task", { task_id: "../settings" }));
  await assert.rejects(run("get_task", { task_id: "999999999" }), /HTTP 404/);
});
