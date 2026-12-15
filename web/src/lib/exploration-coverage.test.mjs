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
  const memos = [];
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
      useCallback(fn, deps) {
        const i = cursor++;
        const slot = memos[i];
        if (!slot || !deps || deps.some((d, n) => d !== slot.deps[n])) memos[i] = { deps, fn };
        return memos[i].fn;
      },
    },
  };
}

function loadModule(path, { react, extra = {}, jsx, onInterval } = {}) {
  extra = { ...defaultExtra(), ...extra };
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
const assetCoverageModule = await import("./asset-coverage-graph.ts");
const explorationCoverageGroupsModule = await import("./exploration-coverage-groups.ts");

const COVERAGE_META_STUB = Object.fromEntries(
  ["in_flight", "blocked", "partial", "covered", "untested", "not_applicable"].map((state) => [
    state,
    {
      labelKey: `app.dc${{ in_flight: "InFlight", blocked: "Blocked", partial: "Partial", covered: "Covered", untested: "Untested", not_applicable: "NotApplicable" }[state]}`,
      hex: "#64748b",
      dot: "bg-neutral-500",
      swatch: "border-neutral-400",
      groupContainer: `group-container-${state} rounded-3xl border-[4px]`,
      groupHeaderPill: "group-pill",
      cardBorder: "",
      badge: "state-badge",
      rowAccent: "",
    },
  ]),
);

const coverageComponentsStub = {
  COVERAGE_STATE_META: COVERAGE_META_STUB,
  domainStatusStyle: (status) => {
    if (status === "covered") return { state: "covered", labelKey: "app.dcCovered" };
    if (status === "retry_blocked" || status === "blocked") return { state: "blocked", labelKey: "app.dcBlocked" };
    if (status === "not_applicable") return { state: "not_applicable", labelKey: "app.dcNotApplicable" };
    if (status === "partial") return { state: "partial", labelKey: "app.dcPartial" };
    if (status === "in_flight") return { state: "in_flight", labelKey: "app.dcInFlight" };
    return { state: "untested", labelKey: "app.dcUntested" };
  },
  formatAssetStateBadgeLabel: (summary) => {
    if (summary.state === "blocked") {
      const rs = assetCoverageModule.getBlockedRetryStatus(summary.blocked_count, summary.retry_blocked_count);
      if (rs === "all") return "Retry ready";
      if (rs === "partial") return `Blocked · ${summary.retry_blocked_count}/${summary.blocked_count} retry`;
      return "Blocked";
    }
    return summary.state;
  },
};

function defaultExtra() {
  return {
    "@/lib/exploration-coverage-groups": explorationCoverageGroupsModule,
    "@/lib/asset-coverage-graph": assetCoverageModule,
    "@/components/asset-coverage-graph": coverageComponentsStub,
    "@/components/exploration-asset-sheet": { ExplorationAssetDetailSheet: "ExplorationAssetDetailSheet" },
  };
}

function mountGraph({ withFlowHooks = false } = {}) {
  const helpers = makeReact();
  const extra = {
    ...defaultExtra(),
    "@/lib/domain-coverage": domainModule,
    "@/i18n": { useI18n: () => ({ t: (key) => key, locale: "en" }) },
    "@/i18n/runtime": { translate: (key) => key, getIntlLocale: () => "en" },
    "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
  };
  if (withFlowHooks) {
    extra["@xyflow/react"] = {
      Background: "Background",
      BackgroundVariant: { Dots: "dots" },
      Controls: "Controls",
      Handle: "Handle",
      MarkerType: { ArrowClosed: "arrowclosed" },
      MiniMap: "MiniMap",
      Panel: "Panel",
      Position: { Left: "left", Right: "right" },
      ReactFlow: "ReactFlow",
      ReactFlowProvider: "ReactFlowProvider",
      useNodesState: (initial) => {
        const [val, setVal] = helpers.react.useState(initial);
        return [val, setVal, () => undefined];
      },
      useEdgesState: (initial) => {
        const [val, setVal] = helpers.react.useState(initial);
        return [val, setVal, () => undefined];
      },
    };
  }
  const ui = loadModule("../components/exploration-graph.tsx", {
    react: helpers.react,
    extra,
  });
  return { ui, helpers };
}

function renderInnerGraph(ui, helpers, props) {
  const outer = ui.ExplorationGraph(props);
  const innerEl = walk(outer).find((n) => typeof n.type === "function");
  helpers.begin();
  innerEl.type(innerEl.props);
  helpers.drain();
  helpers.begin();
  const settled = innerEl.type(innerEl.props);
  const rf = walk(settled).find((n) => n.type === "ReactFlow");
  return { rf, nodes: rf.props.nodes };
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
  // 140 base + 40 header + 2 * 40 rows = 260 for a two-target row (exceeds 242px rendered height).
  assert.equal(gap, 260);
  assert.ok(gap > 140, "tagged rows must be taller than plain rows");
  // Untagged sibling columns still use the base height.
  assert.equal(pos.get("a").x, 0);

  // Five-target card renders at ~353px with a 3-line summary; layout gap must clear it.
  const fiveTagged = baseNode({
    id: "b",
    coverage_targets: [
      { asset_id: 1, domain: "xss" },
      { asset_id: 2, domain: "ssrf" },
      { asset_id: 3, domain: "authentication" },
      { asset_id: 4, domain: "injection" },
      { asset_id: 5, domain: "exposure" },
    ],
  });
  const fivePos = ui.computeLayout(
    [baseNode({ id: "a", type: "begin", state: "origin" }), fiveTagged, baseNode({ id: "c" })],
    edges,
  );
  const fiveGap = Math.abs(fivePos.get("c").y - fivePos.get("b").y);
  assert.equal(fiveGap, 380);
  assert.ok(fiveGap > 353, "five-target layout gap must exceed measured rendered card height");
});

test("ExplorationGraph recomputes stale positions when a node's coverage height changes", () => {
  const { ui, helpers } = mountGraph({ withFlowHooks: true });
  const edges = [
    { src: "a", dst: "b", rel: "spawns" },
    { src: "a", dst: "c", rel: "spawns" },
  ];
  const initialNodes = [
    baseNode({ id: "a", type: "begin", state: "origin" }),
    baseNode({ id: "b" }),
    baseNode({ id: "c" }),
  ];

  const first = renderInnerGraph(ui, helpers, { nodes: initialNodes, edges });
  const firstById = new Map(first.nodes.map((n) => [n.id, n]));
  assert.equal(firstById.get("c").position.y - firstById.get("b").position.y, 140);

  // Node b gains two coverage targets -> row height grows from 140 to 260.
  const grownNodes = [
    baseNode({ id: "a", type: "begin", state: "origin" }),
    baseNode({
      id: "b",
      payload: JSON.stringify({
        coverage_targets: [
          { asset_id: 1, domain: "xss" },
          { asset_id: 2, domain: "ssrf" },
        ],
      }),
    }),
    baseNode({ id: "c" }),
  ];
  const grown = renderInnerGraph(ui, helpers, { nodes: grownNodes, edges });
  const grownById = new Map(grown.nodes.map((n) => [n.id, n]));
  assert.equal(grownById.get("c").position.y - grownById.get("b").position.y, 260);

  // Node b gains a third target -> row height grows from 260 to 300.
  const tallerNodes = [
    baseNode({ id: "a", type: "begin", state: "origin" }),
    baseNode({
      id: "b",
      coverage_targets: [
        { asset_id: 1, domain: "xss" },
        { asset_id: 2, domain: "ssrf" },
        { asset_id: 3, domain: "authentication" },
      ],
    }),
    baseNode({ id: "c" }),
  ];
  const taller = renderInnerGraph(ui, helpers, { nodes: tallerNodes, edges });
  const tallerById = new Map(taller.nodes.map((n) => [n.id, n]));
  assert.equal(tallerById.get("c").position.y - tallerById.get("b").position.y, 300);

  // Node b drops its targets -> row height shrinks back to 140.
  const shrunk = renderInnerGraph(ui, helpers, { nodes: initialNodes, edges });
  const shrunkById = new Map(shrunk.nodes.map((n) => [n.id, n]));
  assert.equal(shrunkById.get("c").position.y - shrunkById.get("b").position.y, 140);
});

test("ExplorationGraph preserves positions across updates when computed heights are unchanged", () => {
  const { ui, helpers } = mountGraph({ withFlowHooks: true });
  const edges = [
    { src: "a", dst: "b", rel: "spawns" },
    { src: "a", dst: "c", rel: "spawns" },
  ];
  const taggedB = baseNode({
    id: "b",
    state: "open",
    coverage_targets: [{ asset_id: 42, domain: "authentication" }],
  });
  const nodes = [baseNode({ id: "a", type: "begin", state: "origin" }), taggedB, baseNode({ id: "c" })];

  renderInnerGraph(ui, helpers, { nodes, edges });
  // Simulate React Flow measuring nodes and user dragging node b to a custom position.
  helpers.state[0] = helpers.state[0].map((n) =>
    n.id === "b"
      ? { ...n, position: { x: 410, y: 25 }, measured: { width: 240, height: 205 } }
      : { ...n, measured: { width: 240, height: 118 } },
  );

  const nextNodes = [
    baseNode({ id: "a", type: "begin", state: "origin" }),
    { ...taggedB, state: "running" },
    baseNode({ id: "c" }),
  ];
  const updated = renderInnerGraph(ui, helpers, {
    nodes: nextNodes,
    edges,
    assetLabels: { 42: "api.example.com" },
  });
  const bNode = updated.nodes.find((n) => n.id === "b");
  const cNode = updated.nodes.find((n) => n.id === "c");
  assert.deepEqual(JSON.parse(JSON.stringify(bNode.position)), { x: 410, y: 25 });
  assert.deepEqual(JSON.parse(JSON.stringify(bNode.measured)), { width: 240, height: 205 });
  assert.deepEqual(JSON.parse(JSON.stringify(cNode.measured)), { width: 240, height: 118 });
});

test("ExplorationGraph recomputes stale positions when a new node collides with a retained sibling", () => {
  const { ui, helpers } = mountGraph({ withFlowHooks: true });
  const initialNodes = [baseNode({ id: "a", type: "begin", state: "origin" }), baseNode({ id: "c" })];
  const initialEdges = [{ src: "a", dst: "c", rel: "spawns" }];
  renderInnerGraph(ui, helpers, { nodes: initialNodes, edges: initialEdges });

  // A new tagged intent arrives ahead of retained sibling c in the same column.
  const nextNodes = [
    baseNode({ id: "a", type: "begin", state: "origin" }),
    baseNode({
      id: "b",
      coverage_targets: [
        { asset_id: 1, domain: "xss" },
        { asset_id: 2, domain: "ssrf" },
      ],
    }),
    baseNode({ id: "c" }),
  ];
  const nextEdges = [
    { src: "a", dst: "b", rel: "spawns" },
    { src: "a", dst: "c", rel: "spawns" },
  ];
  const updated = renderInnerGraph(ui, helpers, { nodes: nextNodes, edges: nextEdges });
  const byId = new Map(updated.nodes.map((n) => [n.id, n]));
  assert.equal(byId.get("c").position.y - byId.get("b").position.y, 260);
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

test("GraphTab skips asset lookup on unrelated graph churn when needed asset IDs are already fetched", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, assets: 0 };
  let pollFn = null;
  let graphResponse = {
    nodes: [
      baseNode({
        id: "1",
        state: "open",
        priority: 5,
        coverage_targets: [{ asset_id: 42, domain: "xss" }],
      }),
    ],
    edges: [],
  };
  let assetResponse = [{ asset_id: 42, label: "api.example.com" }];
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
            return graphResponse;
          },
          taskIntentAssets: async () => {
            calls.assets++;
            return assetResponse;
          },
        },
      },
    },
  });

  helpers.begin();
  ui.GraphTab({ taskId: "5" });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.graph, 1);
  assert.equal(calls.assets, 1);

  // Unrelated state, priority, summary, and untagged-node churn must not refetch assets.
  graphResponse = {
    nodes: [
      baseNode({
        id: "1",
        state: "running",
        priority: 8,
        payload: JSON.stringify({ summary: "updated summary" }),
        coverage_targets: [{ asset_id: 42, domain: "xss" }],
      }),
      baseNode({ id: "2", type: "fact", state: "verified" }),
    ],
    edges: [{ src: "1", dst: "2", rel: "yields" }],
  };
  pollFn();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.graph, 2);
  assert.equal(calls.assets, 1);
  helpers.begin();
  let graph = walk(ui.GraphTab({ taskId: "5" })).find((n) => n.type === "ExplorationGraph");
  assert.equal(graph.props.nodes.length, 2);
  assert.equal(graph.props.nodes[0].state, "running");

  // Another intent tagging the same asset ID with a new domain still reuses the cache.
  graphResponse = {
    nodes: [...graphResponse.nodes, baseNode({ id: "3", coverage_targets: [{ asset_id: 42, domain: "ssrf" }] })],
    edges: graphResponse.edges,
  };
  pollFn();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.graph, 3);
  assert.equal(calls.assets, 1);

  // Introducing a new asset ID invalidates the signature and triggers a fresh fetch.
  graphResponse = {
    nodes: [
      ...graphResponse.nodes,
      baseNode({ id: "4", coverage_targets: [{ asset_id: 43, domain: "authentication" }] }),
    ],
    edges: graphResponse.edges,
  };
  assetResponse = [
    { asset_id: 42, label: "api.example.com" },
    { asset_id: 43, label: "auth.example.com" },
  ];
  pollFn();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.graph, 4);
  assert.equal(calls.assets, 2);
  helpers.begin();
  graph = walk(ui.GraphTab({ taskId: "5" })).find((n) => n.type === "ExplorationGraph");
  assert.deepEqual(JSON.parse(JSON.stringify(graph.props.assetLabels)), {
    42: "api.example.com",
    43: "auth.example.com",
  });
});

test("GraphTab ignores out-of-order asset-label responses and preserves newer cache signature", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, assets: 0 };
  let pollFn = null;
  let graphResponse = {
    nodes: [baseNode({ id: "1", coverage_targets: [{ asset_id: 42, domain: "xss" }] })],
    edges: [],
  };
  const pendingAssets = [];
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
            return graphResponse;
          },
          taskIntentAssets: () => {
            calls.assets++;
            return new Promise((resolve, reject) => {
              pendingAssets.push({ resolve, reject });
            });
          },
        },
      },
    },
  });

  // Poll 1 kicks off asset request #1 for asset 42.
  helpers.begin();
  ui.GraphTab({ taskId: "5" });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.assets, 1);

  // Poll 2 adds asset 43 and kicks off asset request #2 while #1 is still in flight.
  graphResponse = {
    nodes: [
      baseNode({
        id: "1",
        coverage_targets: [
          { asset_id: 42, domain: "xss" },
          { asset_id: 43, domain: "ssrf" },
        ],
      }),
    ],
    edges: [],
  };
  pollFn();
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.assets, 2);

  // Request #2 resolves first with newer data.
  pendingAssets[1].resolve([
    { asset_id: 42, label: "new.example.com" },
    { asset_id: 43, label: "auth.example.com" },
  ]);
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  let graph = walk(ui.GraphTab({ taskId: "5" })).find((n) => n.type === "ExplorationGraph");
  assert.deepEqual(JSON.parse(JSON.stringify(graph.props.assetLabels)), {
    42: "new.example.com",
    43: "auth.example.com",
  });

  // Stale request #1 resolves later and must neither overwrite labels nor corrupt the cached signature.
  pendingAssets[0].resolve([{ asset_id: 42, label: "stale.example.com" }]);
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  graph = walk(ui.GraphTab({ taskId: "5" })).find((n) => n.type === "ExplorationGraph");
  assert.deepEqual(JSON.parse(JSON.stringify(graph.props.assetLabels)), {
    42: "new.example.com",
    43: "auth.example.com",
  });

  // A subsequent poll with the same "42,43" signature must still skip fetching.
  pollFn();
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.assets, 2);
});

test("GraphTab ignores late asset-label responses after tagged intents clear", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, assets: 0 };
  let pollFn = null;
  let graphResponse = {
    nodes: [baseNode({ id: "1", coverage_targets: [{ asset_id: 42, domain: "xss" }] })],
    edges: [],
  };
  const pendingAssets = [];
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
            return graphResponse;
          },
          taskIntentAssets: () => {
            calls.assets++;
            return new Promise((resolve) => {
              pendingAssets.push(resolve);
            });
          },
        },
      },
    },
  });

  helpers.begin();
  ui.GraphTab({ taskId: "5" });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.assets, 1);

  // Tagged intents clear before request #1 settles.
  graphResponse = { nodes: [baseNode({ id: "1" })], edges: [] };
  pollFn();
  await new Promise((r) => setImmediate(r));

  // Late response from request #1 must not install stale labels or cache signature.
  pendingAssets[0]([{ asset_id: 42, label: "stale.example.com" }]);
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  const graph = walk(ui.GraphTab({ taskId: "5" })).find((n) => n.type === "ExplorationGraph");
  assert.deepEqual(JSON.parse(JSON.stringify(graph.props.assetLabels)), {});

  // Re-tagging asset 42 must fetch fresh labels rather than trusting the discarded response.
  graphResponse = {
    nodes: [baseNode({ id: "1", coverage_targets: [{ asset_id: 42, domain: "xss" }] })],
    edges: [],
  };
  pollFn();
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.assets, 2);
});

test("GraphTab ignores out-of-order graph responses and stale asset fetches after reverting to a cached signature", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, assets: 0 };
  let pollFn = null;
  const pendingGraphs = [];
  const pendingAssets = [];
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
          explorationGraph: () => {
            calls.graph++;
            return new Promise((resolve) => {
              pendingGraphs.push(resolve);
            });
          },
          taskIntentAssets: () => {
            calls.assets++;
            return new Promise((resolve) => {
              pendingAssets.push(resolve);
            });
          },
        },
      },
    },
  });

  // Poll 1 and Poll 2 overlap; Poll 2 resolves first with asset 42.
  helpers.begin();
  ui.GraphTab({ taskId: "5" });
  helpers.drain();
  pollFn();
  assert.equal(calls.graph, 2);

  pendingGraphs[1]({
    nodes: [baseNode({ id: "new", coverage_targets: [{ asset_id: 42, domain: "xss" }] })],
    edges: [],
  });
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.assets, 1);
  pendingAssets[0]([{ asset_id: 42, label: "cached.example.com" }]);
  await new Promise((r) => setImmediate(r));

  // Stale Poll 1 graph resolves late and must be ignored completely.
  pendingGraphs[0]({
    nodes: [baseNode({ id: "old", coverage_targets: [{ asset_id: 99, domain: "ssrf" }] })],
    edges: [],
  });
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.assets, 1);
  helpers.begin();
  let graph = walk(ui.GraphTab({ taskId: "5" })).find((n) => n.type === "ExplorationGraph");
  assert.equal(graph.props.nodes[0].id, "new");

  // Poll 3 asks for "42,43" (starts asset request #2), then Poll 4 reverts to cached "42".
  pollFn();
  pendingGraphs[2]({
    nodes: [
      baseNode({
        id: "new",
        coverage_targets: [
          { asset_id: 42, domain: "xss" },
          { asset_id: 43, domain: "ssrf" },
        ],
      }),
    ],
    edges: [],
  });
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.assets, 2);

  pollFn();
  pendingGraphs[3]({
    nodes: [baseNode({ id: "new", coverage_targets: [{ asset_id: 42, domain: "xss" }] })],
    edges: [],
  });
  await new Promise((r) => setImmediate(r));
  assert.equal(calls.assets, 2);

  // Late response from asset request #2 must be discarded so cache signature stays "42".
  pendingAssets[1]([
    { asset_id: 42, label: "stale-after-revert.example.com" },
    { asset_id: 43, label: "extra.example.com" },
  ]);
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  graph = walk(ui.GraphTab({ taskId: "5" })).find((n) => n.type === "ExplorationGraph");
  assert.deepEqual(JSON.parse(JSON.stringify(graph.props.assetLabels)), {
    42: "cached.example.com",
  });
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

function covSummary(assetId, state, overrides = {}) {
  const domains = overrides.domains ?? [];
  return {
    asset_id: assetId,
    asset_type: "endpoint",
    asset_label: `https://api.example.com/asset-${assetId}`,
    state,
    total_applicable: domains.length,
    denominator: domains.length,
    covered_count: 0,
    partial_count: 0,
    blocked_count: 0,
    retry_blocked_count: 0,
    untested_count: 0,
    approved_na_count: 0,
    pending_na_count: 0,
    in_flight_count: 0,
    claimed_domain_count: 0,
    claim_record_count: 0,
    intent_count: 0,
    evidence_count: 0,
    finding_domain_count: 0,
    domains,
    ...overrides,
  };
}

function rectsOverlap(a, b) {
  return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
}

test("collectIntentCoverageAssetGroups groups by coverage asset across multiple assets and domains", () => {
  const nodes = [
    baseNode({
      id: "i1",
      coverage_targets: [
        { asset_id: 43, domain: "xss" },
        { asset_id: 43, domain: "ssrf" },
      ],
    }),
    baseNode({
      id: "i2",
      coverage_targets: [
        { asset_id: 42, domain: "authentication" },
        { asset_id: 42, domain: "exposure" },
      ],
    }),
    baseNode({
      id: "i3",
      coverage_targets: [
        { asset_id: 42, domain: "injection" },
        { asset_id: 43, domain: "authentication" },
      ],
    }),
    baseNode({ id: "i4" }),
    baseNode({ id: "f1", type: "fact", state: "verified" }),
  ];
  const groups = explorationCoverageGroupsModule.collectIntentCoverageAssetGroups(nodes, {
    42: "https://api.example.com/orders",
    43: "https://api.example.com/admin",
  });
  assert.deepEqual(
    groups.map((g) => g.assetId),
    [42, 43],
  );
  assert.deepEqual([...groups[0].intentIds], ["i2", "i3"]);
  assert.deepEqual([...groups[1].intentIds], ["i1"]);
  assert.equal(groups[0].assetLabel, "https://api.example.com/orders");
  assert.equal(groups[1].assetLabel, "https://api.example.com/admin");
});

test("fetchExplorationAssetCoverageSummaries follows explicit server state pages without client rollups", async () => {
  const calls = [];
  const fetchPage = async (params = {}) => {
    calls.push(params);
    if (params.perStateLimit) {
      return {
        enabled: true,
        total_assets: 100,
        state_totals: [
          {
            state: "in_flight",
            asset_count: 0,
            total_applicable: 0,
            covered_sum: 0,
            denominator_sum: 0,
            approved_na_sum: 0,
            pending_na_sum: 0,
            in_flight_sum: 0,
            blocked_sum: 0,
            retry_blocked_sum: 0,
          },
          {
            state: "blocked",
            asset_count: 0,
            total_applicable: 0,
            covered_sum: 0,
            denominator_sum: 0,
            approved_na_sum: 0,
            pending_na_sum: 0,
            in_flight_sum: 0,
            blocked_sum: 0,
            retry_blocked_sum: 0,
          },
          {
            state: "partial",
            asset_count: 0,
            total_applicable: 0,
            covered_sum: 0,
            denominator_sum: 0,
            approved_na_sum: 0,
            pending_na_sum: 0,
            in_flight_sum: 0,
            blocked_sum: 0,
            retry_blocked_sum: 0,
          },
          {
            state: "covered",
            asset_count: 0,
            total_applicable: 0,
            covered_sum: 0,
            denominator_sum: 0,
            approved_na_sum: 0,
            pending_na_sum: 0,
            in_flight_sum: 0,
            blocked_sum: 0,
            retry_blocked_sum: 0,
          },
          {
            state: "untested",
            asset_count: 80,
            total_applicable: 0,
            covered_sum: 0,
            denominator_sum: 0,
            approved_na_sum: 0,
            pending_na_sum: 0,
            in_flight_sum: 0,
            blocked_sum: 0,
            retry_blocked_sum: 0,
          },
          {
            state: "not_applicable",
            asset_count: 0,
            total_applicable: 0,
            covered_sum: 0,
            denominator_sum: 0,
            approved_na_sum: 0,
            pending_na_sum: 0,
            in_flight_sum: 0,
            blocked_sum: 0,
            retry_blocked_sum: 0,
          },
        ],
        assets: [covSummary(1, "untested")],
        total: 100,
        has_more: true,
        state_has_more: { untested: true },
      };
    }
    if (params.state === "untested" && params.page === 2) {
      return {
        enabled: true,
        total_assets: 100,
        state_totals: [],
        assets: [covSummary(135, "untested"), covSummary(2, "untested")],
        total: 80,
        page: 2,
        page_size: 50,
        has_more: false,
      };
    }
    throw new Error(`unexpected page request ${JSON.stringify(params)}`);
  };
  const res = await explorationCoverageGroupsModule.fetchExplorationAssetCoverageSummaries([1, 2, 135], fetchPage);
  assert.equal(res.enabled, true);
  assert.deepEqual(
    Object.keys(res.summaries).sort((a, b) => Number(a) - Number(b)),
    ["1", "2", "135"],
  );
  assert.deepEqual(calls[0], { perStateLimit: 50 });
  assert.equal(calls.length, 2);
  assert.deepEqual(calls[1], { state: "untested", page: 2, pageSize: 50 });
});

test("fetchExplorationAssetCoverageSummaries respects server-disabled coverage", async () => {
  const res = await explorationCoverageGroupsModule.fetchExplorationAssetCoverageSummaries([42], async () => ({
    enabled: false,
    total_assets: 0,
    state_totals: [],
    assets: [],
    total: 0,
    has_more: false,
  }));
  assert.equal(res.enabled, false);
  assert.deepEqual(res.summaries, {});
});

test("computeCoverageGroupLayout creates large non-overlapping containers around intent cards", () => {
  const { ui, helpers } = mountGraph();
  helpers.begin();
  const nodes = [
    baseNode({ id: "root", type: "fact", state: "origin" }),
    baseNode({ id: "g1", type: "goal", state: "met" }),
    baseNode({
      id: "i1",
      coverage_targets: [
        { asset_id: 42, domain: "authentication" },
        { asset_id: 42, domain: "exposure" },
      ],
    }),
    baseNode({ id: "i2", coverage_targets: [{ asset_id: 42, domain: "injection" }] }),
    baseNode({
      id: "i3",
      coverage_targets: [
        { asset_id: 43, domain: "xss" },
        { asset_id: 43, domain: "ssrf" },
      ],
    }),
    baseNode({ id: "f1", type: "fact", state: "verified" }),
  ];
  const edges = [
    { src: "root", dst: "g1", rel: "spawns" },
    { src: "g1", dst: "i1", rel: "spawns" },
    { src: "g1", dst: "i2", rel: "spawns" },
    { src: "g1", dst: "i3", rel: "spawns" },
    { src: "i1", dst: "f1", rel: "yields" },
  ];
  const groups = explorationCoverageGroupsModule.collectIntentCoverageAssetGroups(nodes);
  const result = ui.computeCoverageGroupLayout(nodes, edges, groups);
  assert.equal(result.boxes.length, 2);
  for (const box of result.boxes) {
    assert.ok(box.width >= 420, "groups must be large containers");
    assert.ok(box.height > 200, "group must be tall enough for intent cards");
    const group = groups.find((g) => g.assetId === box.assetId);
    for (const id of group.intentIds) {
      const pos = result.positions.get(id);
      assert.ok(pos.x >= box.x && pos.x + 240 <= box.x + box.width + 0.01, `${id} horizontally inside box`);
      assert.ok(pos.y > box.y + 60 && pos.y < box.y + box.height, `${id} vertically inside box below header`);
    }
    for (const n of nodes) {
      if (group.intentIds.includes(n.id)) continue;
      const pos = result.positions.get(n.id);
      assert.equal(
        rectsOverlap({ x: box.x, y: box.y, w: box.width, h: box.height }, { x: pos.x, y: pos.y, w: 240, h: 140 }),
        false,
        `${n.id} must not overlap group ${box.assetId}`,
      );
    }
  }
  assert.equal(
    rectsOverlap(
      { x: result.boxes[0].x, y: result.boxes[0].y, w: result.boxes[0].width, h: result.boxes[0].height },
      { x: result.boxes[1].x, y: result.boxes[1].y, w: result.boxes[1].width, h: result.boxes[1].height },
    ),
    false,
    "asset groups must not overlap each other",
  );
});

test("ExplorationGraph renders bordered coverage groups around intent cards with server summaries", () => {
  const { ui, helpers } = mountGraph({ withFlowHooks: true });
  const nodes = [
    baseNode({ id: "root", type: "fact", state: "origin" }),
    baseNode({ id: "g1", type: "goal", state: "met" }),
    baseNode({
      id: "i1",
      coverage_targets: [
        { asset_id: 42, domain: "authentication" },
        { asset_id: 42, domain: "exposure" },
      ],
    }),
    baseNode({ id: "i2", coverage_targets: [{ asset_id: 42, domain: "injection" }] }),
    baseNode({ id: "i3", coverage_targets: [{ asset_id: 43, domain: "xss" }] }),
    baseNode({ id: "f1", type: "fact", state: "verified" }),
  ];
  const edges = [
    { src: "root", dst: "g1", rel: "spawns" },
    { src: "g1", dst: "i1", rel: "spawns" },
    { src: "g1", dst: "i2", rel: "spawns" },
    { src: "g1", dst: "i3", rel: "spawns" },
    { src: "i1", dst: "f1", rel: "yields" },
  ];
  const summary42 = covSummary(42, "covered", {
    asset_label: "https://api.example.com/orders",
    covered_count: 2,
    denominator: 2,
    total_applicable: 3,
    approved_na_count: 1,
    domains: [
      { domain: "authentication", label: "Authentication", base_status: "covered", effective_status: "covered" },
      { domain: "exposure", label: "Exposure", base_status: "not_applicable", effective_status: "not_applicable" },
    ],
  });
  const summary43 = covSummary(43, "blocked", {
    asset_label: "https://api.example.com/admin",
    blocked_count: 2,
    retry_blocked_count: 1,
    denominator: 2,
    total_applicable: 2,
    domains: [{ domain: "xss", label: "XSS", base_status: "blocked", effective_status: "retry_blocked" }],
  });
  const { rf, nodes: rfNodes } = renderInnerGraph(ui, helpers, {
    taskId: "5",
    nodes,
    edges,
    assetLabels: { 42: "https://api.example.com/orders", 43: "https://api.example.com/admin" },
    domainCoverageEnabled: true,
    assetCoverage: { status: "ready", summaries: { 42: summary42, 43: summary43 }, error: null },
  });
  const groupNodes = rfNodes.filter((n) => n.type === "coverageGroup");
  assert.equal(groupNodes.length, 2);
  const g42 = groupNodes.find((n) => n.id === "coverage-group:42");
  const g43 = groupNodes.find((n) => n.id === "coverage-group:43");
  assert.ok(g42 && g43);
  assert.equal(g42.data.summary.state, "covered");
  assert.equal(g42.data.summary.asset_label, "https://api.example.com/orders");
  assert.equal(g43.data.summary.state, "blocked");
  assert.equal(g43.data.status, "ready");
  assert.deepEqual(g42.data.group.intentIds, ["i1", "i2"]);
  assert.deepEqual(g43.data.group.intentIds, ["i3"]);
  assert.ok(g42.width >= 420 && g43.width >= 420);
  assert.equal(g42.zIndex, 0);
  const i1 = rfNodes.find((n) => n.id === "i1");
  assert.equal(i1.zIndex, 10);
  assert.ok(i1.position.x >= g42.position.x && i1.position.x + 240 <= g42.position.x + g42.width + 0.01);
  assert.ok(i1.position.y > g42.position.y + 60 && i1.position.y < g42.position.y + g42.height);
  // Existing exploration node types and edges remain intact.
  assert.ok(rf.props.edges.length === edges.length);
  assert.ok(rfNodes.some((n) => n.id === "root" && n.type === "explore"));
});

test("CoverageAssetGroupNode renders asset state summary, retry semantics and loading/error/unknown states", () => {
  const { ui, helpers } = mountGraph();
  helpers.begin();
  const group = {
    assetId: 42,
    assetLabel: "#42",
    hasResolvedLabel: false,
    intentIds: ["i1", "i2"],
  };
  let picked = null;
  let retries = 0;
  const covered = covSummary(42, "covered", {
    asset_label: "https://api.example.com/orders",
    total_applicable: 3,
    denominator: 2,
    covered_count: 2,
    approved_na_count: 1,
    domains: [
      { domain: "authentication", label: "Authentication", base_status: "covered", effective_status: "covered" },
      { domain: "exposure", label: "Exposure", base_status: "not_applicable", effective_status: "not_applicable" },
    ],
  });
  const tree = ui.CoverageAssetGroupNode({
    data: {
      group,
      summary: covered,
      status: "ready",
      onSelect: (g) => {
        picked = g;
      },
      onRetry: () => {
        retries += 1;
      },
    },
  });
  const root = walk(tree).find((n) => n.props?.["data-exploration-coverage-group"] === "42");
  assert.ok(root);
  assert.equal(root.props["data-coverage-state"], "covered");
  assert.equal(root.props["data-group-intent-count"], "2");
  const text = textOf(tree);
  assert.match(text, /https:\/\/api\.example\.com\/orders/);
  assert.match(text, /covered/);
  assert.match(text, /2\/2 · 1 N\/A/);
  assert.match(text, /Authentication/);
  assert.match(text, /Exposure/);
  const openBtn = walk(tree).find((n) => n.props?.["data-coverage-group-open"] === "42");
  openBtn.props.onClick({ stopPropagation: () => undefined });
  assert.equal(picked.assetId, 42);

  const blocked = covSummary(43, "blocked", { blocked_count: 2, retry_blocked_count: 1, denominator: 2 });
  const blockedTree = ui.CoverageAssetGroupNode({
    data: { group: { ...group, assetId: 43 }, summary: blocked, status: "ready", onSelect: () => undefined },
  });
  assert.match(textOf(blockedTree), /Blocked · 1\/2 retry/);

  const loadingTree = ui.CoverageAssetGroupNode({
    data: { group, summary: null, status: "loading", onSelect: () => undefined },
  });
  assert.match(textOf(loadingTree), /app\.dcGraphLoading/);

  const unknownTree = ui.CoverageAssetGroupNode({
    data: { group, summary: null, status: "unknown", onSelect: () => undefined },
  });
  assert.match(textOf(unknownTree), /app\.dcGraphUnknownShort/);

  const errorTree = ui.CoverageAssetGroupNode({
    data: {
      group,
      summary: null,
      status: "error",
      onSelect: () => undefined,
      onRetry: () => {
        retries += 1;
      },
    },
  });
  assert.match(textOf(errorTree), /app\.dcGraphUnknown/);
  const retryBtn = walk(errorTree).find((n) => n.props?.["data-coverage-group-retry"] === "42");
  assert.ok(retryBtn);
  retryBtn.props.onClick({ stopPropagation: () => undefined });
  assert.equal(retries, 1);
});

test("GraphTab fetches server per-asset coverage summaries when domain coverage is enabled", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, assets: 0, coverage: 0, params: [] };
  const summary42 = covSummary(42, "covered", { covered_count: 2, denominator: 2, total_applicable: 2 });
  const summary43 = covSummary(43, "blocked", { blocked_count: 1, retry_blocked_count: 1, denominator: 1 });
  const ui = loadModule("../app/(main)/function/tasks/detail/_tabs/graph-tab.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/domain-coverage": domainModule,
      "@/components/exploration-graph": { ExplorationGraph: "ExplorationGraph" },
      "@/i18n": { useI18n: () => ({ t: (k) => k, locale: "en" }) },
      "@/lib/api": {
        api: {
          explorationGraph: async () => {
            calls.graph += 1;
            return {
              nodes: [
                baseNode({
                  id: "i1",
                  coverage_targets: [
                    { asset_id: 42, domain: "authentication" },
                    { asset_id: 42, domain: "exposure" },
                  ],
                }),
                baseNode({ id: "i2", coverage_targets: [{ asset_id: 43, domain: "xss" }] }),
              ],
              edges: [],
            };
          },
          taskIntentAssets: async () => {
            calls.assets += 1;
            return [
              { asset_id: 42, label: "https://api.example.com/orders" },
              { asset_id: 43, label: "https://api.example.com/admin" },
            ];
          },
          taskCoverageAssets: async (taskId, params) => {
            calls.coverage += 1;
            calls.params.push({ taskId, ...params });
            return {
              enabled: true,
              total_assets: 2,
              state_totals: [],
              assets: [summary42, summary43],
              total: 2,
              has_more: false,
            };
          },
        },
      },
    },
  });
  helpers.begin();
  ui.GraphTab({ taskId: "5", coverageEnabled: true, domainCoverageEnabled: true });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  const tree = ui.GraphTab({ taskId: "5", coverageEnabled: true, domainCoverageEnabled: true });
  const graph = walk(tree).find((n) => n.type === "ExplorationGraph");
  assert.equal(calls.coverage, 1);
  assert.deepEqual(calls.params[0], { taskId: "5", perStateLimit: 50 });
  assert.equal(graph.props.domainCoverageEnabled, true);
  assert.equal(graph.props.assetCoverage.status, "ready");
  assert.equal(graph.props.assetCoverage.summaries["42"].state, "covered");
  assert.equal(graph.props.assetCoverage.summaries["43"].state, "blocked");
  assert.equal(typeof graph.props.onRetryAssetCoverage, "function");
});

test("GraphTab makes no coverage asset requests when domain coverage is off", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, assets: 0, coverage: 0 };
  const ui = loadModule("../app/(main)/function/tasks/detail/_tabs/graph-tab.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/domain-coverage": domainModule,
      "@/components/exploration-graph": { ExplorationGraph: "ExplorationGraph" },
      "@/i18n": { useI18n: () => ({ t: (k) => k, locale: "en" }) },
      "@/lib/api": {
        api: {
          explorationGraph: async () => {
            calls.graph += 1;
            return {
              nodes: [baseNode({ id: "i1", coverage_targets: [{ asset_id: 42, domain: "xss" }] })],
              edges: [],
            };
          },
          taskIntentAssets: async () => {
            calls.assets += 1;
            return [{ asset_id: 42, label: "https://api.example.com/orders" }];
          },
          taskCoverageAssets: async () => {
            calls.coverage += 1;
            throw new Error("coverage must not be fetched when flag is off");
          },
        },
      },
    },
  });
  helpers.begin();
  ui.GraphTab({ taskId: "5", coverageEnabled: true, domainCoverageEnabled: false });
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  const tree = ui.GraphTab({ taskId: "5", coverageEnabled: true, domainCoverageEnabled: false });
  const graph = walk(tree).find((n) => n.type === "ExplorationGraph");
  assert.equal(calls.coverage, 0);
  assert.equal(graph.props.domainCoverageEnabled, false);
  assert.equal(graph.props.assetCoverage, undefined);
  assert.equal(graph.props.onRetryAssetCoverage, undefined);
});

test("GraphTab reports coverage failures and retries through the exploration graph callback", async () => {
  const helpers = makeReact();
  let attempts = 0;
  const summary = covSummary(42, "untested", { total_applicable: 1, denominator: 1, untested_count: 1 });
  const ui = loadModule("../app/(main)/function/tasks/detail/_tabs/graph-tab.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/domain-coverage": domainModule,
      "@/components/exploration-graph": { ExplorationGraph: "ExplorationGraph" },
      "@/i18n": { useI18n: () => ({ t: (k) => k, locale: "en" }) },
      "@/lib/api": {
        api: {
          explorationGraph: async () => ({
            nodes: [baseNode({ id: "i1", coverage_targets: [{ asset_id: 42, domain: "xss" }] })],
            edges: [],
          }),
          taskIntentAssets: async () => [{ asset_id: 42, label: "https://api.example.com/orders" }],
          taskCoverageAssets: async () => {
            attempts += 1;
            if (attempts === 1) throw new Error("coverage backend unavailable");
            return {
              enabled: true,
              total_assets: 1,
              state_totals: [],
              assets: [summary],
              total: 1,
              has_more: false,
            };
          },
        },
      },
    },
  });
  const props = { taskId: "5", coverageEnabled: true, domainCoverageEnabled: true };
  helpers.begin();
  ui.GraphTab(props);
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  let graph = walk(ui.GraphTab(props)).find((n) => n.type === "ExplorationGraph");
  assert.equal(attempts, 1);
  assert.equal(graph.props.assetCoverage.status, "error");
  assert.equal(graph.props.assetCoverage.error, "coverage backend unavailable");

  graph.props.onRetryAssetCoverage();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  graph = walk(ui.GraphTab(props)).find((n) => n.type === "ExplorationGraph");
  assert.equal(attempts, 2);
  assert.equal(graph.props.assetCoverage.status, "ready");
  assert.equal(graph.props.assetCoverage.summaries["42"].state, "untested");
});

test("GraphTab keeps server-disabled coverage stable across polls and reuses the retry callback", async () => {
  const helpers = makeReact();
  const calls = { graph: 0, coverage: 0 };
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
            calls.graph += 1;
            return {
              nodes: [baseNode({ id: "i1", coverage_targets: [{ asset_id: 42, domain: "xss" }] })],
              edges: [],
            };
          },
          taskIntentAssets: async () => [{ asset_id: 42, label: "https://api.example.com/orders" }],
          taskCoverageAssets: async () => {
            calls.coverage += 1;
            return { enabled: false, total_assets: 0, state_totals: [], assets: [], total: 0, has_more: false };
          },
        },
      },
    },
  });
  const props = { taskId: "5", coverageEnabled: true, domainCoverageEnabled: true };
  helpers.begin();
  ui.GraphTab(props);
  helpers.drain();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  let graph = walk(ui.GraphTab(props)).find((n) => n.type === "ExplorationGraph");
  assert.equal(calls.coverage, 1);
  assert.equal(graph.props.assetCoverage.status, "disabled");
  const retry = graph.props.onRetryAssetCoverage;
  assert.equal(typeof retry, "function");

  pollFn();
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  helpers.begin();
  graph = walk(ui.GraphTab(props)).find((n) => n.type === "ExplorationGraph");
  assert.equal(calls.graph, 2);
  assert.equal(calls.coverage, 1);
  assert.equal(graph.props.assetCoverage.status, "disabled");
  assert.equal(graph.props.onRetryAssetCoverage, retry);
});
