import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import ts from "typescript";
import * as credentialVault from "./credential-vault.ts";

import {
  CREDENTIAL_VAULT_NOTICE,
  buildCreateTaskCredentials,
  emptyCredentialRow,
  isCredentialRowEmpty,
  validCredentialKey,
  validateCredentialRow,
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
    { key: "  api_bearer_token ", value: "synthetic-token", description: "Staging API token" },
    { key: "", value: "missing-key-secret", description: "" },
  ];
  const validation = validateCredentialRows(rows);
  assert.equal(validation.invalid, true);
  assert.ok(validation.errors[2].key);
  const built = buildCreateTaskCredentials(rows);
  assert.equal(built.length, 1, "built credential row count");
  assert.equal(built[0].key, "api_bearer_token", "built credential key");
  assert.equal(built[0].value === "synthetic-token", true, "built credential value mismatch");
  assert.equal(built[0].description, "Staging API token", "built credential description");
});

test("key validation aligns with backend and reports field errors", () => {
  assert.equal(validCredentialKey("admin_password"), true);
  assert.equal(validCredentialKey("app.example.test:8443/token"), true);
  assert.equal(validCredentialKey("AWS Secret Key"), true);
  for (const bad of ["", " leading", "trailing ", "bad\nkey", "bad\tkey", "bad\u0000key", "a".repeat(257)]) {
    assert.equal(validCredentialKey(bad), false, JSON.stringify(bad));
  }
  const cases = [
    { key: "bad\nkey", value: "v", description: "" },
    { key: "a".repeat(257), value: "v", description: "" },
    { key: "\t", value: "v", description: "" },
  ];
  cases.forEach((row, index) => {
    const errors = validateCredentialRow(row);
    assert.ok(Object.keys(errors).length > 0, `invalid credential case ${index} was accepted`);
    assert.ok(errors.key);
  });
});

test("value bounds, description bounds, and duplicate normalized keys block submission", () => {
  const tooLarge = validateCredentialRow({
    key: "large_secret", value: "x".repeat(32769), description: "",
  });
  assert.equal(tooLarge.value, "interface.m2955");
  const badDesc = validateCredentialRow({
    key: "bad_desc", value: "ok", description: "d".repeat(2001),
  });
  assert.equal(badDesc.description, "interface.m2954");
  const atLimit = validateCredentialRows([
    { key: "valid_key", value: "x".repeat(32768), description: "d".repeat(2000) },
  ]);
  assert.equal(atLimit.invalid, false);
  const duplicates = validateCredentialRows([
    { key: " shared_key ", value: "first", description: "" },
    { key: "shared_key", value: "second", description: "" },
  ]);
  assert.equal(duplicates.invalid, true);
  assert.equal(duplicates.errors[1].key, "interface.m2958");
});

function jsx(type, props) {
  return { type, props: props ?? {} };
}

function walk(node, visit) {
  if (Array.isArray(node)) {
    for (const item of node) walk(item, visit);
    return;
  }
  if (!node || typeof node !== "object" || !node.props) return;
  const display = node.type?.displayName || "";
  if ((display === "Dialog" || display === "AlertDialog") && !node.props.open) return;
  visit(node);
  walk(node.props.children, visit);
}

function textOf(node) {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  if (!node || typeof node !== "object" || !node.props) return "";
  return textOf(node.props.children);
}

function findNode(tree, predicate) {
  let found = null;
  walk(tree, (node) => {
    if (!found && predicate(node)) found = node;
  });
  return found;
}

function findAll(tree, predicate) {
  const out = [];
  walk(tree, (node) => {
    if (predicate(node)) out.push(node);
  });
  return out;
}

function shallowEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return a.every((value, index) => value === b[index]);
}

function mountTsx(sourcePath, { props = {}, api = {}, exportName = "default" } = {}) {
  const source = fs.readFileSync(path.resolve(sourcePath), "utf8");
  const state = [], refs = [], callbacks = [], effects = [], pending = [];
  let cursor = 0;
  const react = {
    useState(initial) {
      const i = cursor++;
      if (!(i in state)) state[i] = typeof initial === "function" ? initial() : initial;
      return [state[i], (next) => { state[i] = typeof next === "function" ? next(state[i]) : next; }];
    },
    useRef(initial) {
      const i = cursor++;
      if (!(i in refs)) refs[i] = { current: initial };
      return refs[i];
    },
    useCallback(fn, deps) {
      const i = cursor++;
      if (!callbacks[i] || !shallowEqual(callbacks[i].deps, deps)) callbacks[i] = { fn, deps };
      return callbacks[i].fn;
    },
    useEffect(fn, deps) {
      const i = cursor++;
      if (!effects[i] || !shallowEqual(effects[i].deps, deps)) {
        effects[i] = { deps };
        pending.push(() => { fn(); });
      }
    },
  };
  const uiModule = new Proxy({}, {
    get: (_, name) => {
      const component = function UiStub() {};
      component.displayName = String(name);
      return component;
    },
  });
  const iconModule = new Proxy({}, { get: (_, name) => String(name) });
  const notifications = { success: [], error: [], warning: [] };
  const module = { exports: {} };
  const context = {
    module, exports: module.exports,
    console, Date, Number, String, Boolean, Array, Object, JSON, Math, Promise, Error, Map, Set, URLSearchParams,
    setTimeout, clearTimeout, TextEncoder,
    require(name) {
      if (name === "react") return react;
      if (name === "react/jsx-runtime") return { jsx, jsxs: jsx, Fragment: "fragment" };
      if (name === "lucide-react") return iconModule;
      if (name === "sonner") return { toast: {
        success: (v) => notifications.success.push(v),
        error: (v) => notifications.error.push(v),
        warning: (v) => notifications.warning.push(v),
      } };
      if (name === "@/lib/api") return { api };
      if (name === "@/lib/credential-vault") return credentialVault;
      if (name === "@/i18n") return { useI18n: () => ({ t: (key, values = {}) => {
        let out = key;
        for (const [k, v] of Object.entries(values)) out += `:${k}=${v}`;
        return out;
      }, locale: "en" }) };
      if (name === "@/i18n/runtime") return { translate: (key) => key };
      if (name === "@/lib/utils") return { cn: (...args) => args.filter(Boolean).join(" ") };
      if (name.startsWith("@/components/")) return uiModule;
      throw new Error(`unexpected module ${name}`);
    },
  };
  const compiled = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2020, esModuleInterop: true },
  });
  vm.runInNewContext(compiled.outputText, context);
  const mod = module.exports;
  const Component = exportName === "default" ? mod.default : mod[exportName];
  function render() {
    cursor = 0;
    const tree = Component(props);
    const run = pending.splice(0);
    for (const fn of run) fn();
    return tree;
  }
  let tree = render();
  return {
    get tree() { return tree; },
    render() { tree = render(); return tree; },
    async settle() {
      await new Promise((resolve) => setTimeout(resolve, 0));
      await Promise.resolve();
      tree = render();
      return tree;
    },
    component: Component,
    named: (name) => mod[name],
    notifications,
  };
}

test("mounted credentials page performs CRUD, cancel clearing, and storage-free value handling", async () => {
  const calls = { save: [], remove: [] };
  let rows = [
    { id: 41, key: "existing_api_key", description: "existing", has_value: true, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z" },
  ];
  const api = {
    commonCredentials: async () => ({ items: rows, total: rows.length, page: 1, size: 20 }),
    saveCommonCredential: async (payload) => { calls.save.push(payload); rows = [{ ...rows[0], key: payload.key, description: payload.description ?? "" }]; return rows[0]; },
    deleteCommonCredential: async (id) => { calls.remove.push(id); rows = []; return { deleted: true }; },
  };
  const mounted = mountTsx("src/app/(main)/function/credentials/page.tsx", { api });
  await mounted.settle();
  let tree = mounted.tree;
  assert.ok(findNode(tree, (n) => n.props.id === "credential-key") === null, "dialog inputs stay hidden before opening");

  // Add credential: field values stay in component state and save clears them.
  findNode(tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2896")).props.onClick();
  tree = mounted.render();
  const setInput = (id, value) => {
    const input = findNode(tree, (n) => n.props.id === id);
    assert.ok(input, `missing input ${id}`);
    input.props.onChange({ target: { value } });
    tree = mounted.render();
  };
  setInput("credential-key", " new_api_token ");
  setInput("credential-value", "synthetic-create-secret");
  setInput("credential-description", "API bearer token");
  const saveButton = findNode(tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2904"));
  await saveButton.props.onClick();
  await mounted.settle();
  const saved = JSON.parse(JSON.stringify(calls.save[0]));
  assert.equal(saved.key, "new_api_token", "saved credential key");
  assert.equal(saved.description, "API bearer token", "saved credential description");
  assert.equal(saved.value === "synthetic-create-secret", true, "saved credential value mismatch");
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2896")).props.onClick();
  mounted.render();
  assert.equal(findNode(mounted.tree, (n) => n.props.id === "credential-value").props.value, "");
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("common.cancel")).props.onClick();
  mounted.render();

  // Edit with blank value keeps existing value field out of payload.
  const edit = findNode(mounted.tree, (n) => n.props["aria-label"] === "interface.m2918");
  assert.ok(edit);
  edit.props.onClick();
  await mounted.settle();
  const valueInput = findNode(mounted.tree, (n) => n.props.id === "credential-value");
  assert.equal(valueInput.props.value, "");
  const saveEdit = findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2904"));
  await saveEdit.props.onClick();
  await mounted.settle();
  assert.equal(calls.save.length, 2);
  assert.equal(Object.hasOwn(calls.save[1], "value"), false);
  assert.equal(calls.save[1].id, 41);

  // Cancel after typing a value clears it.
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2896")).props.onClick();
  mounted.render();
  const cancelValue = findNode(mounted.tree, (n) => n.props.id === "credential-value");
  cancelValue.props.onChange({ target: { value: "synthetic-cancelled-secret" } });
  mounted.render();
  const cancel = findAll(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("common.cancel"))[0];
  cancel.props.onClick();
  mounted.render();
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2896")).props.onClick();
  mounted.render();
  assert.equal(findNode(mounted.tree, (n) => n.props.id === "credential-value").props.value, "");
  const closeAgain = findAll(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("common.cancel"))[0];
  closeAgain.props.onClick();
  mounted.render();

  // Delete row uses the explicit confirmation action.
  const remove = findNode(mounted.tree, (n) => n.props["aria-label"] === "interface.m2917");
  remove.props.onClick();
  mounted.render();
  const confirmRemove = findAll(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2917"))[0];
  await confirmRemove.props.onClick();
  await mounted.settle();
  assert.deepEqual(calls.remove, [41]);
  assert.ok(!fs.readFileSync(path.resolve("src/app/(main)/function/credentials/page.tsx"), "utf8").includes("localStorage"));
});

test("mounted credential rows editor emits field edits, removal and field-level errors", () => {
  const changes = [];
  const rows = [
    { key: "admin_token", value: "synthetic", description: "desc" },
    { ...emptyCredentialRow() },
  ];
  const mounted = mountTsx("src/components/task-credential-rows.tsx", {
    exportName: "TaskCredentialRowsEditor",
    props: { rows, errors: { 0: { key: "interface.m2956" } }, onChange: (next) => changes.push(next) },
  });
  let tree = mounted.tree;
  const keyInput = findNode(tree, (n) => n.props.id === "cred-key-0");
  keyInput.props.onChange({ target: { value: "fixed_token" } });
  assert.equal(changes.at(-1)[0].key, "fixed_token");
  const removeButton = findNode(tree, (n) => n.props["aria-label"] === "interface.m2932");
  removeButton.props.onClick();
  assert.equal(changes.at(-1).length, 1);
  assert.equal(changes.at(-1)[0].key, "");
  assert.ok(findNode(tree, (n) => n.props.id === "cred-key-0"));
  const rendered = JSON.stringify(tree);
  assert.ok(rendered.includes("interface.m2956"));
});

test("no browser persistence API is referenced and value input is masked", () => {
  const source = fs.readFileSync(path.resolve("src/lib/credential-vault.ts"), "utf8");
  assert.ok(!source.includes("localStorage"));
  assert.ok(!source.includes("sessionStorage"));
  const page = fs.readFileSync(path.resolve("src/app/(main)/function/credentials/page.tsx"), "utf8");
  assert.ok(page.includes('type="password"'));
  assert.ok(page.includes('autoComplete="new-password"'));
  assert.ok(!page.includes("localStorage"));
});

test("tool parameter sensitivity policy blocks secret defaults in the generic editor", async () => {
  const policy = await import("./tool-param-policy.ts");
  assert.equal(policy.isSensitiveToolParam("save_task_credential", "value"), true);
  assert.equal(policy.isSensitiveToolParam("save_task_credential", "key"), true);
  assert.equal(policy.isSensitiveToolParam("get_task_credential", "key"), true);
  assert.equal(policy.isSensitiveToolParam("list_task_credentials", "any"), true);
  assert.equal(policy.isSensitiveToolParam("record_fact", "confidence"), false);
  assert.equal(policy.isSensitiveToolParam("custom_tool", "api_key"), true);
  assert.equal(policy.isSensitiveToolParam("custom_tool", "password"), true);
});
