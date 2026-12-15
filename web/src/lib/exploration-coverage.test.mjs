import ts from "typescript";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

function transpile(path, jsx) {
  return ts.transpileModule(readFileSync(new URL(path, import.meta.url), "utf8"), {
    // ES2022 keeps native spread/iteration semantics; the ES5 default would
    // downlevel iterator spreads into broken helper calls.
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      jsx: jsx ?? ts.JsxEmit.ReactJSX,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
}

// Minimal React stand-in: hooks are reactive-free (useState keeps one slot per
// call, useEffect runs its deps-gated function once) which is enough to render
// a single pass of a client component.
function makeReact() {
  const state = [];
  const refs = [];
  const effects = [];
  let cursor = 0;
  const pending = [];
  return {
    state,
    refs,
    begin() {
      cursor = 0;
      effects.length = 0;
      pending.length = 0;
    },
    drain() {
      while (pending.length) pending.shift()();
    },
    react: {
      useState(initial) {
        const i = cursor++;
        if (!(i in state)) state[i] = typeof initial === "function" ? initial() : initial;
        return [
          state[i],
          (next) => {
            state[i] = typeof next === "function" ? next(state[i]) : next;
          },
        ];
      },
      useRef(initial) {
        const i = cursor++;
        refs[i] ??= { current: initial };
        return refs[i];
      },
      useEffect(fn, deps) {
        const i = cursor++;
        const slot = effects[i];
        if (!slot || !deps || deps.some((d, n) => d !== slot.deps[n])) {
          effects[i] = { deps };
          pending.push(() => fn());
        }
      },
      useMemo(fn) {
        cursor++;
        return fn();
      },
    },
  };
}

function loadModule(path, { react, extra = {}, jsx, onInterval } = {}) {
  const m = { exports: {} };
  const { jsx: h, jsxs: hs } = jsxRuntime();
  vm.runInNewContext(transpile(path, jsx), {
    module: m,
    exports: m.exports,
    console,
    Date,
    JSON,
    Math,
    Number,
    Object,
    Array,
    String,
    Boolean,
    Map,
    Set,
    Error,
    parseInt,
    isFinite,
    setInterval: (fn) => {
      onInterval?.(fn);
      return 1;
    },
    clearInterval: () => undefined,
    setTimeout: () => 1,
    clearTimeout: () => undefined,
    require(name) {
      if (name === "react") return react;
      if (name === "react/jsx-runtime") return { jsx: h, jsxs: hs, Fragment: "fragment" };
      if (extra[name]) return extra[name];
      return new Proxy({}, { get: (_t, key) => key });
    },
  });
  return m.exports;
}

function jsxRuntime() {
  return {
    jsx: (type, props) => ({ type, props: props ?? {} }),
    jsxs: (type, props) => ({ type, props: props ?? {} }),
  };
}

// Walk a rendered tree and yield every element node with a props object.
function walk(node, out = []) {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const child of node) walk(child, out);
    return out;
  }
  out.push(node);
  const children = node.props?.children;
  if (Array.isArray(children)) for (const child of children) walk(child, out);
  else if (children !== undefined) walk(children, out);
  return out;
}

function findMarkers(tree, value) {
  return walk(tree).filter((n) => n.props && n.props["data-coverage-targets"] === value);
}

function textOf(node) {
  if (node === null || node === undefined || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join("");
  return textOf(node.props?.children);
}

const domainModule = await import("./domain-coverage.ts");

function mountGraph() {
  const helpers = makeReact();
  const ui = loadModule("../components/exploration-graph.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/domain-coverage": domainModule,
      "@/i18n": { useI18n: () => ({ t: (key) => key, locale: "en" }) },
      "@/i18n/runtime": { translate: (key) => key, getIntlLocale: () => "en" },
      "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
    },
  });
  return { ui, helpers };
}

function baseNode(overrides) {
  return {
    id: "42",
    type: "intent",
    priority: 0,
    state: "open",
    origin: "planner",
    ts: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

test("ExploreNode renders a node coverage block for tagged intents with resolved labels", () => {
  const { ui, helpers } = mountGraph();
  helpers.begin();
  const node = baseNode({
    coverage_targets: [
      { asset_id: 42, domain: "authentication" },
      { asset_id: 43, domain: "file_deserialization" },
    ],
  });
  const tree = ui.ExploreNode({ data: { node, assetLabels: { 42: "api.example.com" } }, selected: false });
  const sections = findMarkers(tree, "node");
  assert.equal(sections.length, 1);
  const text = textOf(sections[0]);
  assert.match(text, /api\.example\.com/);
  assert.match(text, /#43/);
  assert.match(text, /Authentication/);
  assert.match(text, /File & Deserialization/);
  const rows = walk(sections[0]).filter((n) => n.type === "li");
  assert.equal(rows.length, 2);
  assert.equal(rows[0].props.title, "api.example.com · Authentication");
  assert.equal(rows[1].props.title, "#43 · File & Deserialization");
});

test("ExploreNode falls back to the #id label when no asset label is known", () => {
  const { ui, helpers } = mountGraph();
  helpers.begin();
  const node = baseNode({ payload: JSON.stringify({ coverage_targets: [{ asset_id: 7, domain: "ssrf" }] }) });
  const tree = ui.ExploreNode({ data: { node }, selected: false });
  const section = findMarkers(tree, "node")[0];
  assert.ok(section, "payload-only coverage targets still render");
  assert.match(textOf(section), /#7/);
  assert.match(textOf(section), /SSRF/);
});

test("ExploreNode omits the coverage block for untagged, empty, malformed, and non-intent nodes", () => {
  const { ui, helpers } = mountGraph();
  const cases = [
    ["untagged intent", baseNode({})],
    ["empty coverage_targets", baseNode({ coverage_targets: [] })],
    ["empty payload", baseNode({ payload: "  " })],
    ["malformed payload", baseNode({ payload: "{not json" })],
    ["object coverage_targets", baseNode({ payload: '{"coverage_targets":42}' })],
    ["fact", baseNode({ type: "fact", payload: '{"coverage_targets":[{"asset_id":1,"domain":"xss"}]}' })],
    ["goal", baseNode({ type: "goal", payload: '{"coverage_targets":[{"asset_id":1,"domain":"xss"}]}' })],
    ["finding", baseNode({ type: "finding", payload: '{"coverage_targets":[{"asset_id":1,"domain":"xss"}]}' })],
    ["digest", baseNode({ type: "digest", payload: '{"coverage_targets":[{"asset_id":1,"domain":"xss"}]}' })],
  ];
  for (const [label, node] of cases) {
    helpers.begin();
    const tree = ui.ExploreNode({ data: { node }, selected: false });
    assert.equal(findMarkers(tree, "node").length, 0, `${label} must not render a coverage block`);
  }
});

test("NodeDetailSheet renders the detail coverage block with id subline and domain badge", () => {
  const { ui, helpers } = mountGraph();
  helpers.begin();
  const node = baseNode({
    id: "9",
    coverage_targets: [
      { asset_id: 42, domain: "authentication" },
      { asset_id: 43, domain: "business_logic" },
    ],
  });
  const tree = ui.NodeDetailSheet({
    node,
    nodesById: new Map([["9", node]]),
    assetLabels: { 42: "api.example.com" },
    onSelect: () => undefined,
    onOpenChange: () => undefined,
  });
  const sections = findMarkers(tree, "detail");
  assert.equal(sections.length, 1);
  const section = sections[0];
  const text = textOf(section);
  assert.match(text, /api\.example\.com/);
  assert.match(text, /#42/);
  assert.match(text, /#43/);
  assert.match(text, /Authentication/);
  assert.match(text, /Business Logic/);
  const badges = walk(section).filter((n) => n.type === "Badge");
  assert.equal(badges.length, 2);
  assert.equal(textOf(badges[0]), "Authentication");
});

test("NodeDetailSheet omits the coverage block for untagged and non-intent nodes", () => {
  const { ui, helpers } = mountGraph();
  const cases = [
    ["untagged intent", baseNode({ id: "1" })],
    ["empty coverage_targets", baseNode({ id: "2", coverage_targets: [] })],
    [
      "fact with payload targets",
      baseNode({ id: "3", type: "fact", payload: '{"coverage_targets":[{"asset_id":1,"domain":"xss"}]}' }),
    ],
    ["malformed", baseNode({ id: "4", payload: "nope" })],
  ];
  for (const [label, node] of cases) {
    helpers.begin();
    const tree = ui.NodeDetailSheet({
      node,
      nodesById: new Map([[node.id, node]]),
      assetLabels: { 1: "example.com" },
      onSelect: () => undefined,
      onOpenChange: () => undefined,
    });
    assert.equal(findMarkers(tree, "detail").length, 0, `${label} must not render a detail coverage block`);
  }
  // A null node (closed sheet) renders no children at all.
  helpers.begin();
  const empty = ui.NodeDetailSheet({
    node: null,
    nodesById: new Map(),
    onSelect: () => undefined,
    onOpenChange: () => undefined,
  });
  assert.equal(findMarkers(empty, "detail").length, 0);
});

test("computeLayout keeps exact 140px spacing for untagged graphs", () => {
  const { ui, helpers } = mountGraph();
  helpers.begin();
  const nodes = [baseNode({ id: "a", type: "begin", state: "origin" }), baseNode({ id: "b" }), baseNode({ id: "c" })];
  const edges = [
    { src: "a", dst: "b", rel: "spawns" },
    { src: "a", dst: "c", rel: "spawns" },
  ];
  const pos = ui.computeLayout(nodes, edges);
  const b = pos.get("b");
  const c = pos.get("c");
  const a = pos.get("a");
  assert.equal(Math.abs(b.y - c.y), 140);
  // The single-node column is vertically centred on the two-node column.
  assert.equal(a.y * 2, b.y + c.y);
  assert.equal(a.x, 0);
  assert.equal(b.x, 360);
});

test("computeLayout grows rows for tagged intents so siblings never overlap", () => {
  const { ui, helpers } = mountGraph();
  helpers.begin();
  const tagged = baseNode({
    id: "b",
    coverage_targets: [
      { asset_id: 1, domain: "xss" },
      { asset_id: 2, domain: "ssrf" },
    ],
  });
  const nodes = [baseNode({ id: "a", type: "begin", state: "origin" }), tagged, baseNode({ id: "c" })];
  const edges = [
    { src: "a", dst: "b", rel: "spawns" },
    { src: "a", dst: "c", rel: "spawns" },
  ];
  const pos = ui.computeLayout(nodes, edges);
  const gap = Math.abs(pos.get("c").y - pos.get("b").y);
  // 140 base + 40 header + 2 * 34 rows = 248 for the tagged row.
  assert.equal(gap, 248);
  assert.ok(gap > 140, "tagged rows must be taller than plain rows");
  // Untagged sibling columns still use the base height.
  assert.equal(pos.get("a").x, 0);
});

test("GraphTab skips asset lookup when no intent is tagged", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, assets: 0 };
  const ui = loadModule("../app/(main)/function/tasks/detail/_tabs/graph-tab.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/domain-coverage": domainModule,
      "@/components/exploration-graph": { ExplorationGraph: "ExplorationGraph" },
      "@/i18n": { useI18n: () => ({ t: (k) => k, locale: "en" }) },
      "@/lib/api": {
        api: {
          explorationGraph: async () => {
            calls.graph++;
            return { nodes: [baseNode({ id: "1" })], edges: [] };
          },
          taskIntentAssets: async () => {
            calls.assets++;
            return [];
          },
        },
      },
    },
  });
  helpers.begin();
  ui.GraphTab({ taskId: "5" });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.graph, 1);
  assert.equal(calls.assets, 0);
});

test("GraphTab fetches and forwards asset labels for tagged intents", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, assets: 0 };
  const ui = loadModule("../app/(main)/function/tasks/detail/_tabs/graph-tab.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/domain-coverage": domainModule,
      "@/components/exploration-graph": { ExplorationGraph: "ExplorationGraph" },
      "@/i18n": { useI18n: () => ({ t: (k) => k, locale: "en" }) },
      "@/lib/api": {
        api: {
          explorationGraph: async () => {
            calls.graph++;
            return {
              nodes: [baseNode({ id: "1", coverage_targets: [{ asset_id: 42, domain: "authentication" }] })],
              edges: [],
            };
          },
          taskIntentAssets: async () => {
            calls.assets++;
            return [{ asset_id: 42, label: "api.example.com" }];
          },
        },
      },
    },
  });
  // Re-render after async effects settle so the labels land in state.
  helpers.begin();
  ui.GraphTab({ taskId: "5" });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  const tree = ui.GraphTab({ taskId: "5" });
  const graph = walk(tree).find((n) => n.type === "ExplorationGraph");
  assert.equal(calls.assets, 1);
  assert.deepEqual({ ...graph.props.assetLabels }, { 42: "api.example.com" });
});

test("GraphTab still renders nodes when the asset lookup fails", async () => {
  const helpers = makeReact();
  let rejected = false;
  const ui = loadModule("../app/(main)/function/tasks/detail/_tabs/graph-tab.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/domain-coverage": domainModule,
      "@/components/exploration-graph": { ExplorationGraph: "ExplorationGraph" },
      "@/i18n": { useI18n: () => ({ t: (k) => k, locale: "en" }) },
      "@/lib/api": {
        api: {
          explorationGraph: async () => ({
            nodes: [baseNode({ id: "1", coverage_targets: [{ asset_id: 42, domain: "authentication" }] })],
            edges: [],
          }),
          taskIntentAssets: async () => {
            rejected = true;
            throw new Error("asset lookup failed");
          },
        },
      },
    },
  });
  helpers.begin();
  ui.GraphTab({ taskId: "5" });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  const tree = ui.GraphTab({ taskId: "5" });
  const graph = walk(tree).find((n) => n.type === "ExplorationGraph");
  assert.equal(rejected, true);
  assert.equal(graph.props.nodes.length, 1);
  assert.deepEqual({ ...graph.props.assetLabels }, {});
});

test("GraphTab retries asset lookup after transient failure and skips repeat polls after success", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, assets: 0 };
  let pollFn = null;
  const ui = loadModule("../app/(main)/function/tasks/detail/_tabs/graph-tab.tsx", {
    react: helpers.react,
    onInterval: (fn) => {
      pollFn = fn;
    },
    extra: {
      "@/lib/domain-coverage": domainModule,
      "@/components/exploration-graph": { ExplorationGraph: "ExplorationGraph" },
      "@/i18n": { useI18n: () => ({ t: (k) => k, locale: "en" }) },
      "@/lib/api": {
        api: {
          explorationGraph: async () => {
            calls.graph++;
            return {
              nodes: [
                baseNode({ id: "1", payload: JSON.stringify({ coverage_targets: [{ asset_id: 42, domain: "xss" }] }) }),
              ],
              edges: [],
            };
          },
          taskIntentAssets: async () => {
            calls.assets++;
            if (calls.assets === 1) throw new Error("transient 503");
            return [{ asset_id: 42, label: "https://target.example/login" }];
          },
        },
      },
    },
  });
  helpers.begin();
  ui.GraphTab({ taskId: "5" });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.graph, 1);
  assert.equal(calls.assets, 1);
  assert.equal(typeof pollFn, "function");

  // Unchanged poll after failure must retry taskIntentAssets.
  pollFn();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.graph, 2);
  assert.equal(calls.assets, 2);
  helpers.begin();
  const tree = ui.GraphTab({ taskId: "5" });
  const graph = walk(tree).find((n) => n.type === "ExplorationGraph");
  assert.deepEqual({ ...graph.props.assetLabels }, { 42: "https://target.example/login" });

  // Subsequent unchanged poll after success must not call taskIntentAssets again.
  pollFn();
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.graph, 3);
  assert.equal(calls.assets, 2);
});

test("FindingLineageView resolves asset labels for tagged intents when taskId is present", async () => {
  const helpers = makeReact();
  const calls = { lineage: 0, assets: 0 };
  const ui = loadModule("../app/(main)/function/findings/detail/lineage.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/domain-coverage": domainModule,
      "@/components/exploration-graph": { ExplorationGraph: "ExplorationGraph" },
      "@/i18n": { useI18n: () => ({ t: (k) => k, locale: "en" }) },
      "@/i18n/runtime": { translate: (k) => k },
      "@/lib/api": {
        api: {
          findingLineage: async () => {
            calls.lineage++;
            return {
              nodes: [
                baseNode({
                  id: "11",
                  payload: JSON.stringify({ coverage_targets: [{ asset_id: 88, domain: "injection" }] }),
                }),
              ],
              edges: [],
            };
          },
          taskIntentAssets: async () => {
            calls.assets++;
            return [{ asset_id: 88, label: "https://api.example/search" }];
          },
        },
      },
    },
  });
  helpers.begin();
  ui.FindingLineageView({ findingId: "7", taskId: "5" });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  const tree = ui.FindingLineageView({ findingId: "7", taskId: "5" });
  const graph = walk(tree).find((n) => n.type === "ExplorationGraph");
  assert.equal(calls.lineage, 1);
  assert.equal(calls.assets, 1);
  assert.deepEqual({ ...graph.props.assetLabels }, { 88: "https://api.example/search" });
});
