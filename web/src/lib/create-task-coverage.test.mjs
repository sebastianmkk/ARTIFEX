import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

function transpile(url) {
  return ts.transpileModule(readFileSync(url, "utf8"), {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
}

function loadApi() {
  const requests = [];
  const module = { exports: {} };
  vm.runInNewContext(transpile(new URL("./api.ts", import.meta.url)), {
    module,
    exports: module.exports,
    console,
    window: {},
    localStorage: { getItem: () => "test-only-owner-jwt" },
    require(name) {
      if (name === "@/i18n/request") {
        return {
          localizedFetch: async (url, init) => {
            requests.push({ url, init });
            return { ok: true, status: 201, json: async () => ({ id: "t-new-1" }) };
          },
        };
      }
      if (name === "@/lib/mock/enabled") return { MOCK: false };
      if (name === "@/lib/mock/handler") return { mockHandle: async () => ({}) };
      if (name === "@/i18n/runtime") return { translate: (key) => key, localizedUrl: (url) => url };
      if (name === "@/lib/domain-coverage") return { buildCoverageApprovalPayload: (reason) => ({ reason }) };
      return {};
    },
  });
  return { api: module.exports.api, requests };
}

const BASE_INPUT = { description: "d", goal: "g" };

test("createTask omits domain_coverage_enabled when not provided so the server owns the default", async () => {
  const { api, requests } = loadApi();
  await api.createTask(BASE_INPUT);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, "/api/tasks");
  assert.equal(requests[0].init.method, "POST");
  const body = JSON.parse(requests[0].init.body);
  assert.equal(body.coverage_enabled, true);
  assert.equal(Object.hasOwn(body, "domain_coverage_enabled"), false);
});

test("createTask sends explicit domain_coverage_enabled values unchanged", async () => {
  const { api, requests } = loadApi();
  await api.createTask({ ...BASE_INPUT, domainCoverageEnabled: false });
  await api.createTask({ ...BASE_INPUT, domainCoverageEnabled: true });
  const [off, on] = requests.map((r) => JSON.parse(r.init.body));
  assert.equal(off.coverage_enabled, true);
  assert.equal(off.domain_coverage_enabled, false);
  assert.equal(on.coverage_enabled, true);
  assert.equal(on.domain_coverage_enabled, true);
});

test("unchecking Coverage alone omits domain_coverage_enabled instead of posting coverage=false + domain=true", async () => {
  const { api, requests } = loadApi();
  await api.createTask({ ...BASE_INPUT, coverageEnabled: false });
  const body = JSON.parse(requests[0].init.body);
  assert.equal(body.coverage_enabled, false);
  assert.equal(Object.hasOwn(body, "domain_coverage_enabled"), false);
});

test("contradictory explicit flags are forwarded for the server to reject", async () => {
  const { api, requests } = loadApi();
  await api.createTask({ ...BASE_INPUT, coverageEnabled: false, domainCoverageEnabled: true });
  const body = JSON.parse(requests[0].init.body);
  assert.equal(body.coverage_enabled, false);
  assert.equal(body.domain_coverage_enabled, true);
});

test("task detail gates domain coverage on the loaded task instead of treating undefined as enabled", () => {
  const source = readFileSync(new URL("../app/(main)/function/tasks/detail/page.tsx", import.meta.url), "utf8");
  assert.doesNotMatch(source, /task\?\.domain_coverage_enabled !== false/);
  assert.equal(
    (source.match(/domainCoverageEnabled=\{task \? task\.domain_coverage_enabled !== false : false\}/g) ?? []).length,
    2,
  );
});

function loadMockHandler() {
  const dataModule = { exports: {} };
  vm.runInNewContext(transpile(new URL("./mock/data.ts", import.meta.url)), {
    module: dataModule,
    exports: dataModule.exports,
    console,
    require(name) {
      if (name === "@/i18n/demo-fixture") return { prepareDemoFixture: () => undefined };
      if (name === "@/i18n/runtime") return { translate: (key) => key };
      return {};
    },
  });
  const clone = (value) => {
    if (value === null || typeof value !== "object") return value;
    if (Array.isArray(value)) return value.map(clone);
    const copy = {};
    for (const key of Object.keys(value)) copy[key] = clone(value[key]);
    return copy;
  };
  const handlerModule = { exports: {} };
  vm.runInNewContext(transpile(new URL("./mock/handler.ts", import.meta.url)), {
    module: handlerModule,
    exports: handlerModule.exports,
    console,
    URLSearchParams,
    setTimeout,
    clearTimeout,
    require(name) {
      if (name === "@/i18n/demo-fixture") return { cloneDemoFixture: clone };
      if (name === "@/i18n/runtime") return { translate: (key) => key };
      if (name === "../company-scope") {
        return {
          classifyCompanyScopeLine: () => ({}),
          companyScopeRuleError: () => "",
          isCompanyScopeKind: () => false,
          normalizeCompanyScopeValue: (value) => String(value),
        };
      }
      if (name === "../domain-coverage") return { isValidCoverageApprovalReason: () => true };
      if (name === "./data") return dataModule.exports;
      return {};
    },
  });
  return handlerModule.exports.mockHandle;
}

test("mock create resolves defaults the same way as the server", async () => {
  const mockHandle = loadMockHandler();
  const defaultTask = await mockHandle("POST", "/tasks", JSON.stringify({ description: "d", goal: "g" }));
  assert.equal(defaultTask.coverage_enabled, true);
  assert.equal(defaultTask.domain_coverage_enabled, true);

  const explicitOff = await mockHandle(
    "POST",
    "/tasks",
    JSON.stringify({ description: "d", goal: "g", domain_coverage_enabled: false }),
  );
  assert.equal(explicitOff.coverage_enabled, true);
  assert.equal(explicitOff.domain_coverage_enabled, false);

  const noCoverage = await mockHandle(
    "POST",
    "/tasks",
    JSON.stringify({ description: "d", goal: "g", coverage_enabled: false }),
  );
  assert.equal(noCoverage.coverage_enabled, false);
  assert.equal(noCoverage.domain_coverage_enabled, false);
});

test("mock create rejects coverage_enabled=false with domain_coverage_enabled=true", async () => {
  const mockHandle = loadMockHandler();
  await assert.rejects(
    () =>
      mockHandle(
        "POST",
        "/tasks",
        JSON.stringify({ description: "d", goal: "g", coverage_enabled: false, domain_coverage_enabled: true }),
      ),
    /domain_coverage_enabled requires coverage_enabled/,
  );
});
