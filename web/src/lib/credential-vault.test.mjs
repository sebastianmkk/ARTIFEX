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
  credentialSecretField,
  emptyCredentialRow,
  isCredentialRowEmpty,
  validCredentialDomain,
  validCredentialUsername,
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
    { ...emptyCredentialRow(), domain: "  App.Example.TEST ", username: " alice ", authType: "basic", secret: "synthetic-pw" },
    { ...emptyCredentialRow(), domain: "", username: "missing-domain" },
  ];
  const validation = validateCredentialRows(rows);
  assert.equal(validation.invalid, true);
  assert.ok(validation.errors[2].domain);
  const built = buildCreateTaskCredentials(rows);
  assert.equal(built.length, 1, "built credential row count");
  assert.equal(built[0].domain, "app.example.test", "built credential domain");
  assert.equal(built[0].username, "alice", "built credential username");
  assert.equal(built[0].auth_type, "basic", "built credential auth type");
  assert.equal(built[0].password === "synthetic-pw", true, "built credential payload mismatch");
});

test("domain and username grammar align with the backend and report field errors", () => {
  assert.equal(validCredentialDomain("app.example.test:8443"), true);
  assert.equal(validCredentialDomain("app.example.test"), true);
  assert.equal(validCredentialDomain("[::1]:8080"), true);
  assert.equal(validCredentialDomain("2001:db8:0:0:0:0:0:1"), true);
  assert.equal(validCredentialDomain("::ffff:192.0.2.1"), true);
  for (const bad of ["https://app.example.test/login", "app.example.test/path", " app.example.test", "app.example.test?x=1", "a:b", "user@app.example.test", "app.example.test\t", "2001:db8::1::2", "bad_host!:8443", "app.example.test:08443", "app.example.test:0", "1.2.3.4::", "1.2.3.4::1", "[1.2.3.4::]:8080", "2001:db8::1.2.3"]) {
    assert.equal(validCredentialDomain(bad), false, bad);
  }
  assert.equal(validCredentialUsername("alice"), true);
  for (const bad of ["bad:user", "bad user", "bad\tuser", "bad\nuser", "\u00a0", ""]) {
    assert.equal(validCredentialUsername(bad), false, bad);
  }
  const cases = [
    { ...emptyCredentialRow(), domain: "https://app.example.test/path", username: "alice" },
    { ...emptyCredentialRow(), domain: "app.example.test", username: "bad:user" },
    { ...emptyCredentialRow(), domain: "app.example.test", username: "bad user" },
    { ...emptyCredentialRow(), domain: "app.example.test:bad", username: "alice" },
    { ...emptyCredentialRow(), domain: "\t", username: "\t" },
  ];
  cases.forEach((row, index) => {
    const errors = validateCredentialRow(row);
    assert.ok(Object.keys(errors).length > 0, `invalid credential case ${index} was accepted`);
    assert.ok(errors.domain || errors.username);
  });
});

test("encoded secret payload bounds and duplicate normalized identities block submission", () => {
  const escaped = "\"".repeat(16380);
  const tooLarge = validateCredentialRow({
    ...emptyCredentialRow(), domain: "app.example.test", username: "alice", authType: "basic", secret: escaped,
  });
  assert.equal(tooLarge.secret, "interface.m2955");
  const atLimit = validateCredentialRows([
    { ...emptyCredentialRow(), domain: "app.example.test", username: "alice", secret: "x".repeat(16) },
  ]);
  assert.equal(atLimit.invalid, false);
  const duplicates = validateCredentialRows([
    { ...emptyCredentialRow(), domain: "App.Example.TEST", username: " alice ", secret: "first" },
    { ...emptyCredentialRow(), domain: " app.example.test ", username: "alice", secret: "second" },
  ]);
  assert.equal(duplicates.invalid, true);
  assert.equal(duplicates.errors[1].username, "interface.m2958");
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

test("mounted credentials page performs CRUD, cancel clearing, storage-free secret handling and explicit import replacement", async () => {
  const calls = { save: [], remove: [], imported: [] };
  let rows = [
    { id: 41, domain: "existing.example.test", username: "alice", auth_type: "basic", has_secret: true, note: "existing", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z" },
  ];
  const api = {
    commonCredentials: async () => ({ items: rows, total: rows.length, page: 1, size: 20 }),
    saveCommonCredential: async (payload) => { calls.save.push(payload); rows = [{ ...rows[0], domain: payload.domain, username: payload.username, auth_type: payload.auth_type, note: payload.note ?? "" }]; return rows[0]; },
    deleteCommonCredential: async (id) => { calls.remove.push(id); rows = []; return { deleted: true }; },
    importLegacyCredentials: async (replace) => { calls.imported.push(replace); return { imported: 1, skipped: 0, conflicts: 0, replaced: 0 }; },
  };
  const mounted = mountTsx("src/app/(main)/function/credentials/page.tsx", { api });
  await mounted.settle();
  let tree = mounted.tree;
  assert.ok(findNode(tree, (n) => n.props.id === "credential-domain") === null, "dialog inputs stay hidden before opening");

  // Add credential: field values stay in component state and save clears them.
  findNode(tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2896")).props.onClick();
  tree = mounted.render();
  const setInput = (id, value) => {
    const input = findNode(tree, (n) => n.props.id === id);
    assert.ok(input, `missing input ${id}`);
    input.props.onChange({ target: { value } });
    tree = mounted.render();
  };
  setInput("credential-domain", " New.Example.TEST ");
  setInput("credential-username", "bob");
  setInput("credential-secret", "synthetic-create-secret");
  setInput("credential-note", "note");
  const saveButton = findNode(tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2904"));
  await saveButton.props.onClick();
  await mounted.settle();
  const saved = JSON.parse(JSON.stringify(calls.save[0]));
  assert.equal(saved.domain, "new.example.test", "saved credential domain");
  assert.equal(saved.username, "bob", "saved credential username");
  assert.equal(saved.auth_type, "basic", "saved credential auth type");
  assert.equal(saved.note, "note", "saved credential note");
  assert.equal(saved.password === "synthetic-create-secret", true, "saved credential payload mismatch");
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2896")).props.onClick();
  mounted.render();
  assert.equal(findNode(mounted.tree, (n) => n.props.id === "credential-secret").props.value, "");
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("common.cancel")).props.onClick();
  mounted.render();

  // Edit with blank secret keeps existing secret field out of payload.
  const edit = findNode(mounted.tree, (n) => n.props["aria-label"] === "interface.m2918");
  assert.ok(edit);
  edit.props.onClick();
  await mounted.settle();
  const secretInput = findNode(mounted.tree, (n) => n.props.id === "credential-secret");
  assert.equal(secretInput.props.value, "");
  const saveEdit = findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2904"));
  await saveEdit.props.onClick();
  await mounted.settle();
  assert.equal(calls.save.length, 2);
  assert.equal(Object.hasOwn(calls.save[1], "password"), false);
  assert.equal(calls.save[1].id, 41);

  // Cancel after typing a secret clears it.
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2896")).props.onClick();
  mounted.render();
  const cancelSecret = findNode(mounted.tree, (n) => n.props.id === "credential-secret");
  cancelSecret.props.onChange({ target: { value: "synthetic-cancelled-secret" } });
  mounted.render();
  const cancel = findAll(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("common.cancel"))[0];
  cancel.props.onClick();
  mounted.render();
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2896")).props.onClick();
  mounted.render();
  assert.equal(findNode(mounted.tree, (n) => n.props.id === "credential-secret").props.value, "");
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

  // Import requires a dialog choice; default is non-replacing, explicit toggle replaces.
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2952")).props.onClick();
  mounted.render();
  const importAction = findAll(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2952")).at(-1);
  await importAction.props.onClick();
  await mounted.settle();
  assert.deepEqual(calls.imported, [false]);
  findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2952")).props.onClick();
  mounted.render();
  const checkbox = findNode(mounted.tree, (n) => typeof n.props.onCheckedChange === "function");
  assert.equal(checkbox.props.checked, false);
  checkbox.props.onCheckedChange(true);
  mounted.render();
  const replaceImport = findAll(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2952")).at(-1);
  await replaceImport.props.onClick();
  await mounted.settle();
  assert.deepEqual(calls.imported, [false, true]);
  assert.ok(!fs.readFileSync(path.resolve("src/app/(main)/function/credentials/page.tsx"), "utf8").includes("localStorage"));
});

test("mounted credential rows editor emits field edits, removal and field-level errors", () => {
  const changes = [];
  const rows = [
    { ...emptyCredentialRow(), domain: "app.example.test", username: "alice", secret: "synthetic" },
    { ...emptyCredentialRow() },
  ];
  const mounted = mountTsx("src/components/task-credential-rows.tsx", {
    exportName: "TaskCredentialRowsEditor",
    props: { rows, errors: { 0: { domain: "interface.m2956" } }, onChange: (next) => changes.push(next) },
  });
  let tree = mounted.tree;
  const domainInput = findNode(tree, (n) => n.props.id === "cred-domain-0");
  domainInput.props.onChange({ target: { value: "fixed.example.test" } });
  assert.equal(changes.at(-1)[0].domain, "fixed.example.test");
  const removeButton = findNode(tree, (n) => n.props["aria-label"] === "interface.m2932");
  removeButton.props.onClick();
  assert.equal(changes.at(-1).length, 1);
  assert.equal(changes.at(-1)[0].username, "");
  assert.ok(findNode(tree, (n) => n.props.id === "cred-domain-0"));
  const rendered = JSON.stringify(tree);
  assert.ok(rendered.includes("interface.m2956"));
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

test("tool parameter sensitivity policy blocks secret defaults in the generic editor", async () => {
  const policy = await import("./tool-param-policy.ts");
  assert.equal(policy.isSensitiveToolParam("save_task_credential", "password"), true);
  assert.equal(policy.isSensitiveToolParam("save_task_credential", "domain"), true);
  assert.equal(policy.isSensitiveToolParam("list_task_credentials", "domain"), true);
  assert.equal(policy.isSensitiveToolParam("record_fact", "confidence"), false);
  assert.equal(policy.isSensitiveToolParam("custom_tool", "api_key"), true);
  assert.equal(policy.isSensitiveToolParam("custom_tool", "password"), true);
});

test("mounted import confirmation scopes replacement and reports kept versus replaced correctly", async () => {
  const mountImport = async (result) => {
    const api = {
      commonCredentials: async () => ({ items: [], total: 0, page: 1, size: 20 }),
      importLegacyCredentials: async () => ({ ...result }),
    };
    const mounted = mountTsx("src/app/(main)/function/credentials/page.tsx", { api });
    await mounted.settle();
    const open = findNode(mounted.tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2952"));
    assert.ok(open, "import button missing");
    open.props.onClick();
    const tree = mounted.render();
    const allText = textOf(tree);
    assert.ok(allText.includes("interface.m2963"), "import confirmation description missing");
    const actions = findAll(tree, (n) => typeof n.props.onClick === "function" && textOf(n).includes("interface.m2952"));
    const confirm = actions.at(-1);
    assert.ok(confirm, "import confirmation action missing");
    await confirm.props.onClick();
    await mounted.settle();
    return mounted.notifications;
  };
  const replaced = await mountImport({ imported: 2, skipped: 0, conflicts: 2, replaced: 2 });
  assert.ok(replaced.success.some((m) => m.includes("interface.m2964") && m.includes("p2=2")), "replacement success message missing");
  assert.equal(replaced.warning.length, 0, "replacement reported conflicts as kept");
  const kept = await mountImport({ imported: 1, skipped: 1, conflicts: 1, replaced: 0 });
  assert.ok(kept.success.some((m) => m.includes("interface.m2953") && m.includes("p0=1") && m.includes("p1=1")), "kept import success message missing");
  assert.ok(kept.warning.some((m) => m.includes("interface.m2961") && m.includes("p0=1")), "kept conflict count missing");
});
