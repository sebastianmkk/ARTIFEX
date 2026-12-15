import ts from "typescript";

import * as appMessages from "../i18n/messages/app.ts";
import * as interfaceMessages from "../i18n/messages/interface.ts";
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
    Promise,
    URL,
    encodeURIComponent,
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
const explorationEdgeRoutingModule = await import("./exploration-edge-routing.ts");
const explorationEdgeHighlightModule = await import("./exploration-edge-highlight.ts");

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
    "@/lib/exploration-edge-highlight": explorationEdgeHighlightModule,
    "@/lib/exploration-edge-routing": explorationEdgeRoutingModule,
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
      BaseEdge: "BaseEdge",
      Controls: "Controls",
      EdgeLabelRenderer: "EdgeLabelRenderer",
      EdgeText: "EdgeText",
      Handle: "Handle",
      MarkerType: { ArrowClosed: "arrowclosed" },
      MiniMap: "MiniMap",
      Panel: "Panel",
      Position: { Left: "left", Right: "right" },
      ReactFlow: "ReactFlow",
      ReactFlowProvider: "ReactFlowProvider",
      getBezierPath: ({ sourceX, sourceY, targetX, targetY }) => [
        `M ${sourceX} ${sourceY} C ${sourceX + 60} ${sourceY} ${targetX - 60} ${targetY} ${targetX} ${targetY}`,
        (sourceX + targetX) / 2,
        (sourceY + targetY) / 2,
      ],
      useViewport: () => ({ x: 0, y: 0, zoom: 1 }),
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
  assert.deepEqual([...groups[1].intentIds], ["i1", "i3"]);
  assert.equal(groups[0].assetLabel, "https://api.example.com/orders");
  assert.equal(groups[1].assetLabel, "https://api.example.com/admin");
});

test("collectIntentCoverageAssetGroups includes a single intent in both asset groups it targets", () => {
  const nodes = [
    baseNode({
      id: "iShared",
      coverage_targets: [
        { asset_id: 42, domain: "authentication" },
        { asset_id: 43, domain: "injection" },
        { asset_id: 42, domain: "xss" },
      ],
    }),
  ];
  const groups = explorationCoverageGroupsModule.collectIntentCoverageAssetGroups(nodes, {
    42: "https://api.example.com/orders",
    43: "https://api.example.com/admin",
  });
  assert.deepEqual(
    groups.map((g) => ({ assetId: g.assetId, intentIds: [...g.intentIds] })),
    [
      { assetId: 42, intentIds: ["iShared"] },
      { assetId: 43, intentIds: ["iShared"] },
    ],
  );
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

test("fetchExplorationAssetCoverageSummaries pages state slices with the same window as perStateLimit even if pageSize differs", async () => {
  const calls = [];
  const fetchPage = async (params = {}) => {
    calls.push(params);
    if (params.perStateLimit) {
      return {
        enabled: true,
        total_assets: 20,
        state_totals: [
          {
            state: "untested",
            asset_count: 20,
            total_applicable: 20,
            covered_sum: 0,
            denominator_sum: 20,
            approved_na_sum: 0,
            pending_na_sum: 0,
            in_flight_sum: 0,
            blocked_sum: 0,
            retry_blocked_sum: 0,
          },
        ],
        assets: [covSummary(1, "untested")],
        total: 20,
        has_more: true,
        state_has_more: { untested: true },
      };
    }
    if (params.state === "untested" && params.page === 2) {
      return {
        enabled: true,
        total_assets: 20,
        state_totals: [],
        assets: [covSummary(11, "untested")],
        total: 20,
        page: 2,
        page_size: params.pageSize,
        has_more: false,
      };
    }
    throw new Error(`unexpected page request ${JSON.stringify(params)}`);
  };
  const res = await explorationCoverageGroupsModule.fetchExplorationAssetCoverageSummaries([1, 11], fetchPage, {
    perStateLimit: 10,
    pageSize: 20,
  });
  assert.equal(res.enabled, true);
  assert.deepEqual(Object.keys(res.summaries).sort(), ["1", "11"]);
  assert.deepEqual(calls[0], { perStateLimit: 10 });
  assert.deepEqual(calls[1], { state: "untested", page: 2, pageSize: 10 });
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

test("ExplorationGraph renders a multi-target intent inside every targeted asset group", () => {
  const { ui, helpers } = mountGraph({ withFlowHooks: true });
  const nodes = [
    baseNode({ id: "root", type: "fact", state: "origin" }),
    baseNode({ id: "g1", type: "goal", state: "met" }),
    baseNode({
      id: "iShared",
      coverage_targets: [
        { asset_id: 42, domain: "authentication" },
        { asset_id: 43, domain: "injection" },
      ],
    }),
    baseNode({ id: "iOnly42", coverage_targets: [{ asset_id: 42, domain: "ssrf" }] }),
    baseNode({ id: "iOnly43", coverage_targets: [{ asset_id: 43, domain: "xss" }] }),
  ];
  const edges = [
    { src: "root", dst: "g1", rel: "spawns" },
    { src: "g1", dst: "iShared", rel: "spawns" },
    { src: "g1", dst: "iOnly42", rel: "spawns" },
    { src: "g1", dst: "iOnly43", rel: "spawns" },
  ];
  const summary42 = covSummary(42, "covered", { covered_count: 1, denominator: 1, total_applicable: 1 });
  const summary43 = covSummary(43, "blocked", { blocked_count: 1, denominator: 1, total_applicable: 1 });
  const { rf, nodes: rfNodes } = renderInnerGraph(ui, helpers, {
    taskId: "5",
    nodes,
    edges,
    assetLabels: { 42: "https://api.example.com/orders", 43: "https://api.example.com/admin" },
    domainCoverageEnabled: true,
    assetCoverage: { status: "ready", summaries: { 42: summary42, 43: summary43 }, error: null },
  });
  const g42 = rfNodes.find((n) => n.id === "coverage-group:42");
  const g43 = rfNodes.find((n) => n.id === "coverage-group:43");
  assert.ok(g42 && g43);
  assert.deepEqual(g42.data.group.intentIds, ["iShared", "iOnly42"]);
  assert.deepEqual(g43.data.group.intentIds, ["iShared", "iOnly43"]);
  const primary = rfNodes.find((n) => n.id === "iShared");
  const aliasId = ui.coverageAliasNodeId(43, "iShared");
  const alias = rfNodes.find((n) => n.id === aliasId);
  assert.ok(primary, "primary intent card must render in the first target group");
  assert.ok(alias, "second target group must render its own card instance");
  assert.equal(alias.data.node.id, "iShared");
  assert.equal(rfNodes.filter((n) => n.data?.node?.id === "iShared").length, 2);
  const inside = (pos, box) =>
    pos.x >= box.position.x - 0.01 &&
    pos.y >= box.position.y - 0.01 &&
    pos.x + 240 <= box.position.x + box.width + 0.01 &&
    pos.y + 100 <= box.position.y + box.height + 0.01;
  assert.ok(inside(primary.position, g42), "primary copy sits inside asset 42 group");
  assert.ok(inside(alias.position, g43), "alias copy sits inside asset 43 group");
  assert.ok(rf.props.edges.some((e) => e.source === "g1" && e.target === "iShared"));
});

test("expandCoverageAliasEdges replicates every relationship kind onto alias instances without inventing links", () => {
  const groups = [
    { assetId: 42, assetLabel: "#42", hasResolvedLabel: false, intentIds: ["s1", "s2", "a"] },
    { assetId: 43, assetLabel: "#43", hasResolvedLabel: false, intentIds: ["s1", "s2", "b"] },
  ];
  const edges = [
    { src: "root", dst: "s1", rel: "derived_from" },
    { src: "s1", dst: "s2", rel: "spawns" },
    { src: "s1", dst: "fact", rel: "yields" },
    { src: "fact", dst: "s2", rel: "proves" },
    { src: "s2", dst: "a", rel: "derived_from" },
    { src: "b", dst: "fact", rel: "yields" },
  ];
  const alias = (id) => explorationCoverageGroupsModule.coverageAliasNodeId(43, id);
  const expanded = explorationCoverageGroupsModule.expandCoverageAliasEdges(edges, groups);
  const key = (e) => `${e.src}|${e.rel}|${e.dst}`;
  const baseIds = (id) => id.replace(/^coverage-alias:\d+:/, "");
  const originalKeys = new Set(edges.map(key));
  assert.equal(new Set(expanded.map(key)).size, expanded.length, "alias replication must not duplicate edges");
  for (const edge of edges) assert.ok(expanded.some((e) => key(e) === key(edge)), `primary edge kept: ${key(edge)}`);
  for (const edge of expanded) {
    assert.ok(
      originalKeys.has(`${baseIds(edge.src)}|${edge.rel}|${baseIds(edge.dst)}`),
      `expanded edge must mirror an original relationship: ${key(edge)}`,
    );
  }
  const expectations = [
    { src: "root", dst: alias("s1"), rel: "derived_from" },
    { src: alias("s1"), dst: alias("s2"), rel: "spawns" },
    { src: alias("s1"), dst: "fact", rel: "yields" },
    { src: "fact", dst: alias("s2"), rel: "proves" },
    { src: alias("s2"), dst: "a", rel: "derived_from" },
    { src: "b", dst: "fact", rel: "yields" },
  ];
  for (const edge of expectations.slice(0, 5)) {
    assert.ok(expanded.some((e) => key(e) === key(edge)), `alias edge expected: ${key(edge)}`);
  }
  assert.ok(
    expanded.filter((e) => e.src === "b" && e.dst === "fact").length === 1,
    "edges between non-shared nodes are not repl",
  );
  assert.equal(expanded.length, edges.length + 5);
});

test("ExplorationGraph replicates edges onto multi-target alias cards and draws routed edges above containers", () => {
  const { ui, helpers } = mountGraph({ withFlowHooks: true });
  const nodes = [
    baseNode({ id: "root", type: "fact", state: "origin" }),
    baseNode({ id: "g1", type: "goal", state: "met" }),
    baseNode({
      id: "iShared",
      coverage_targets: [
        { asset_id: 42, domain: "authentication" },
        { asset_id: 43, domain: "injection" },
      ],
    }),
    baseNode({ id: "iOnly42", coverage_targets: [{ asset_id: 42, domain: "ssrf" }] }),
    baseNode({ id: "iOnly43", coverage_targets: [{ asset_id: 43, domain: "xss" }] }),
    baseNode({ id: "f1", type: "fact", state: "verified" }),
  ];
  const edges = [
    { src: "root", dst: "g1", rel: "spawns" },
    { src: "g1", dst: "iShared", rel: "spawns" },
    { src: "g1", dst: "iOnly42", rel: "spawns" },
    { src: "g1", dst: "iOnly43", rel: "spawns" },
    { src: "iShared", dst: "f1", rel: "yields" },
    { src: "f1", dst: "iShared", rel: "proves" },
  ];
  const summary42 = covSummary(42, "covered", { covered_count: 1, denominator: 1, total_applicable: 1 });
  const summary43 = covSummary(43, "blocked", { blocked_count: 1, denominator: 1, total_applicable: 1 });
  const { rf, nodes: rfNodes } = renderInnerGraph(ui, helpers, {
    taskId: "5",
    nodes,
    edges,
    assetLabels: { 42: "https://api.example.com/orders", 43: "https://api.example.com/admin" },
    domainCoverageEnabled: true,
    assetCoverage: { status: "ready", summaries: { 42: summary42, 43: summary43 }, error: null },
  });
  const aliasId = ui.coverageAliasNodeId(43, "iShared");
  const alias = rfNodes.find((n) => n.id === aliasId);
  const g43 = rfNodes.find((n) => n.id === "coverage-group:43");
  assert.ok(alias && g43);
  const rfEdges = rf.props.edges;
  const primaryIn = rfEdges.find((e) => e.source === "g1" && e.target === "iShared");
  const aliasIn = rfEdges.find((e) => e.source === "g1" && e.target === aliasId);
  assert.ok(primaryIn && aliasIn, "alias card must receive the replicated incoming edge");
  assert.equal(aliasIn.label, primaryIn.label);
  assert.equal(aliasIn.style.stroke, primaryIn.style.stroke);
  assert.deepEqual(aliasIn.markerEnd, primaryIn.markerEnd);
  const primaryOut = rfEdges.find((e) => e.source === "iShared" && e.target === "f1");
  const aliasOut = rfEdges.find((e) => e.source === aliasId && e.target === "f1");
  assert.ok(primaryOut && aliasOut, "alias card must receive the replicated outgoing edge");
  assert.equal(aliasOut.label, primaryOut.label);
  const aliasProved = rfEdges.find((e) => e.source === "f1" && e.target === aliasId);
  assert.ok(aliasProved, "alias card must receive replicated incoming proof edge");
  assert.equal(aliasProved.label, "interface.m0532");
  assert.equal(aliasProved.style.stroke, "#ef4444");
  const incident = rfEdges.filter((e) => e.source === aliasId || e.target === aliasId);
  assert.ok(incident.length >= 3, "alias card must not be isolated");
  for (const edge of rfEdges) {
    assert.equal(edge.type, "exploration", "coverage-group graphs use routed edges");
    assert.equal(edge.zIndex, 5, "edges sit above group fills (0) and below cards (10)");
    assert.ok(edge.data.groupBoxes.length === 2);
    const aliasBox = edge.data.nodeBoxes.find(
      (b) => Math.abs(b.x - alias.position.x) < 0.01 && Math.abs(b.y - alias.position.y) < 0.01,
    );
    assert.ok(aliasBox, "alias card box is an edge-routing obstacle");
  }
  assert.equal(rfEdges.length, edges.length + 3);
  assert.equal(rfEdges.filter((e) => e.source === "g1" && e.target === aliasId).length, 1);
});

test("exploration edge hover styles preserve relationship colors while thickening and glowing", () => {
  const {
    EDGE_IDLE_STROKE_WIDTH,
    EDGE_HIGHLIGHT_STROKE_WIDTH,
    explorationEdgeAriaLabel,
    explorationEdgeBaseStyle,
    explorationEdgeHighlightStyle,
  } = explorationEdgeHighlightModule;
  const relations = [
    ["spawns", "Derived", "#10b981"],
    ["derived_from", "Intent chain", "#6366f1"],
    ["yields", "Output", "#f59e0b"],
    ["proves", "Proof", "#ef4444"],
  ];
  for (const [rel, label, color] of relations) {
    const base = explorationEdgeBaseStyle(color, false);
    const animated = explorationEdgeBaseStyle(color, true);
    const highlight = explorationEdgeHighlightStyle(color);
    assert.equal(base.stroke, color, `${rel} idle stroke keeps its color`);
    assert.equal(base.strokeWidth, EDGE_IDLE_STROKE_WIDTH);
    assert.equal(base.strokeOpacity, 0.55);
    assert.equal(animated.strokeOpacity, 0.9, "live edges keep their animated opacity");
    assert.equal(highlight.stroke, color, `${rel} hover stroke keeps its color`);
    assert.equal(highlight.strokeWidth, EDGE_HIGHLIGHT_STROKE_WIDTH);
    assert.ok(highlight.strokeWidth > base.strokeWidth, `${rel} highlight is slightly thicker`);
    assert.equal(highlight.strokeOpacity, 1, `${rel} highlight is brighter/opaque`);
    assert.match(highlight.filter, /brightness\(/);
    assert.ok(highlight.filter.includes(`drop-shadow(0 0 4px ${color})`), `${rel} hover glow uses its color`);
    assert.ok(highlight.filter.includes(`drop-shadow(0 0 8px ${color})`));
    assert.equal(explorationEdgeAriaLabel(label, "1", "9"), `Edge from 1 to 9: ${label}`);
  }
  const lowZoom = explorationEdgeHighlightStyle("#6366f1", 0.33);
  assert.ok(lowZoom.strokeWidth > 3.5, "fit-view zoom thickens the glow stroke on screen");
  assert.ok(lowZoom.strokeWidth >= 3 / 0.33 - 0.01);
  assert.ok(lowZoom.filter.includes("drop-shadow(0 0 12.12px #6366f1)"), "fit-view zoom scales glow radius");
  assert.equal(lowZoom.stroke, "#6366f1");
  assert.equal(explorationEdgeHighlightStyle("#6366f1", 0).strokeWidth, 3.5, "invalid zoom falls back to 1x");
});

test("ExplorationEdge renders a hover highlight path and relationship tooltip for every relation", () => {
  const { ui, helpers } = mountGraph({ withFlowHooks: true });
  const relations = [
    ["spawns", "Derived", "#10b981"],
    ["derived_from", "Intent chain", "#6366f1"],
    ["yields", "Output", "#f59e0b"],
    ["proves", "Proof", "#ef4444"],
  ];
  for (const [rel, label, color] of relations) {
    helpers.begin();
    const tree = ui.ExplorationEdge({
      id: `e-${rel}`,
      sourceX: 100,
      sourceY: 80,
      targetX: 420,
      targetY: 200,
      sourcePosition: "right",
      targetPosition: "left",
      style: explorationEdgeHighlightModule.explorationEdgeBaseStyle(color, false),
      markerEnd: `url(#arrow-${rel})`,
      label,
      labelStyle: { fontSize: 10, fontWeight: 600, fill: color },
      data: { mode: "bezier", relation: rel },
    });
    const nodes = walk(tree);
    const wrapper = nodes.find((n) => n.props?.className === "exploration-edge");
    assert.ok(wrapper, `${rel} renders an exploration edge wrapper`);
    assert.equal(wrapper.props["data-exploration-edge"], `e-${rel}`);
    assert.equal(wrapper.props["data-exploration-edge-mode"], "bezier");
    assert.equal(textOf(nodes.find((n) => n.type === "title")), label);
    const base = nodes.find((n) => n.type === "BaseEdge");
    assert.ok(base, `${rel} keeps the base path`);
    assert.equal(base.props.style.stroke, color);
    assert.equal(base.props.style.strokeWidth, 2);
    const highlight = nodes.find((n) => n.props?.className === "exploration-edge-highlight");
    assert.ok(highlight, `${rel} renders a highlight overlay path`);
    assert.equal(highlight.type, "path");
    assert.equal(highlight.props.d, base.props.path);
    assert.equal(highlight.props.style.stroke, color, `${rel} highlight preserves color`);
    assert.equal(highlight.props.style.strokeWidth, 3.5);
    assert.match(highlight.props.style.filter, /drop-shadow/);
    assert.equal(highlight.props.markerEnd, base.props.markerEnd, "arrowhead matches the highlighted color");
    assert.equal(highlight.props.pointerEvents, "none", "highlight never steals pointer interaction");
    const edgeText = nodes.find((n) => n.type === "EdgeText");
    assert.equal(edgeText.props.label, label);
    assert.ok(nodes.some((n) => n.type === "EdgeLabelRenderer"), `${rel} renders the tooltip through EdgeLabelRenderer`);
    const tooltip = nodes.find((n) => n.props?.className === "exploration-edge-tooltip");
    assert.ok(tooltip, `${rel} renders a hover tooltip`);
    assert.equal(tooltip.props["data-exploration-edge-tooltip"], label);
    assert.equal(tooltip.props["data-edge-tooltip-for"], `e-${rel}`);
    assert.equal(tooltip.props["data-edge-tooltip-active"], "false", "tooltip is hidden until hover or focus");
    assert.equal(tooltip.props.style.opacity, 0);
    assert.equal(tooltip.props.style.borderColor, color, "tooltip border preserves the relationship color");
    assert.equal(textOf(tooltip), label, "tooltip label matches the relationship type");
    const dot = walk(tooltip).find((n) => n.props?.className === "exploration-edge-tooltip-dot");
    assert.equal(dot.props.style.backgroundColor, color);
  }
});

test("ExplorationEdge routes coverage edges unchanged while adding hover geometry", () => {
  const { ui, helpers } = mountGraph({ withFlowHooks: true });
  const route = explorationEdgeRoutingModule.routeExplorationEdge(
    { x: 100, y: 80 },
    { x: 520, y: 260 },
    { groupBoxes: [], nodeBoxes: [], headerHeight: 92 },
  );
  helpers.begin();
  const tree = ui.ExplorationEdge({
    id: "e-routed",
    sourceX: 100,
    sourceY: 80,
    targetX: 520,
    targetY: 260,
    sourcePosition: "right",
    targetPosition: "left",
    style: explorationEdgeHighlightModule.explorationEdgeBaseStyle("#6366f1", false),
    markerEnd: "url(#arrow)",
    label: "Intent chain",
    labelStyle: { fontSize: 10, fontWeight: 600, fill: "#6366f1" },
    data: { mode: "routed", relation: "derived_from", groupBoxes: [], nodeBoxes: [], headerHeight: 92 },
  });
  const nodes = walk(tree);
  const base = nodes.find((n) => n.type === "BaseEdge");
  assert.equal(base.props.path, route.path, "routed path geometry is unchanged");
  const highlight = nodes.find((n) => n.props?.className === "exploration-edge-highlight");
  assert.equal(highlight.props.d, route.path);
  const edgeText = nodes.find((n) => n.type === "EdgeText");
  assert.equal(edgeText.props.x, route.label.x);
  assert.equal(edgeText.props.y, route.label.y);
  const wrapper = nodes.find((n) => n.props?.className === "exploration-edge");
  assert.equal(wrapper.props["data-exploration-edge-mode"], "routed");
});

test("ExplorationGraph wires relationship hover labels and focus styles onto routed and bezier edges", () => {
  const { ui, helpers } = mountGraph({ withFlowHooks: true });
  const nodes = [
    baseNode({ id: "root", type: "fact", state: "origin" }),
    baseNode({ id: "g1", type: "goal", state: "met" }),
    baseNode({ id: "i1", coverage_targets: [{ asset_id: 42, domain: "authentication" }] }),
    baseNode({ id: "f1", type: "fact", state: "verified" }),
  ];
  const edges = [
    { src: "root", dst: "g1", rel: "spawns" },
    { src: "g1", dst: "i1", rel: "spawns" },
    { src: "i1", dst: "f1", rel: "yields" },
    { src: "f1", dst: "i1", rel: "proves" },
  ];
  const summary42 = covSummary(42, "covered", { covered_count: 1, denominator: 1, total_applicable: 1 });
  const routed = renderInnerGraph(ui, helpers, {
    taskId: "5",
    nodes,
    edges,
    assetLabels: { 42: "https://api.example.com/orders" },
    domainCoverageEnabled: true,
    assetCoverage: { status: "ready", summaries: { 42: summary42 }, error: null },
  });
  const routedEdges = routed.rf.props.edges;
  assert.ok(routedEdges.some((e) => e.data.relation === "proves"));
  for (const edge of routedEdges) {
    const color = ui.relColor[edge.data.relation];
    const label = ui.relLabel[edge.data.relation];
    assert.equal(edge.type, "exploration");
    assert.equal(edge.data.mode, "routed");
    assert.equal(edge.label, label);
    assert.equal(edge.ariaLabel, `Edge from ${edge.source} to ${edge.target}: ${label}`);
    assert.deepEqual(
      edge.style,
      explorationEdgeHighlightModule.explorationEdgeBaseStyle(color, Boolean(edge.animated)),
    );
    assert.equal(edge.markerEnd.color, color);
  }
  const bezier = renderInnerGraph(ui, helpers, { nodes, edges, domainCoverageEnabled: false });
  const bezierEdges = bezier.rf.props.edges;
  assert.equal(bezierEdges.length, edges.length);
  for (const edge of bezierEdges) {
    const color = ui.relColor[edge.data.relation];
    const label = ui.relLabel[edge.data.relation];
    assert.equal(edge.type, "exploration", "flag-off exploration edges still highlight on hover");
    assert.equal(edge.data.mode, "bezier");
    assert.equal(edge.data.groupBoxes, undefined);
    assert.equal(edge.label, label);
    assert.equal(edge.ariaLabel, `Edge from ${edge.source} to ${edge.target}: ${label}`);
    assert.equal(edge.style.stroke, color);
    assert.equal(edge.style.strokeWidth, 2);
  }
  const css = readFileSync(new URL("../app/globals.css", import.meta.url), "utf8");
  for (const selector of [
    ".react-flow__edge:hover .exploration-edge-highlight",
    ".react-flow__edge:focus .exploration-edge-highlight",
    ".react-flow__edge:focus-visible .exploration-edge-highlight",
  ]) {
    assert.ok(css.includes(selector), `globals.css enables hover/focus styling: ${selector}`);
  }
  assert.ok(css.includes(".exploration-edge-tooltip {"), "globals.css styles the relationship tooltip pill");
  assert.ok(css.includes("z-index: 20"), "tooltip renders above cards so it is never occluded");
  assert.ok(css.includes("pointer-events: none"), "tooltip never captures pointer interaction");
});

function buildRoutingFixture() {
  const { ui } = mountGraph();
  const nodes = [
    baseNode({ id: "root", type: "fact", state: "origin" }),
    baseNode({ id: "g1", type: "goal", state: "met" }),
    baseNode({
      id: "iShared",
      coverage_targets: [
        { asset_id: 42, domain: "authentication" },
        { asset_id: 43, domain: "injection" },
      ],
    }),
    baseNode({ id: "iOnly42", coverage_targets: [{ asset_id: 42, domain: "ssrf" }] }),
    baseNode({ id: "iOnly43", coverage_targets: [{ asset_id: 43, domain: "xss" }] }),
    baseNode({ id: "f1", type: "fact", state: "verified" }),
    baseNode({ id: "f2", type: "fact", state: "verified" }),
  ];
  const edges = [
    { src: "root", dst: "g1", rel: "spawns" },
    { src: "g1", dst: "iShared", rel: "spawns" },
    { src: "g1", dst: "iOnly42", rel: "spawns" },
    { src: "g1", dst: "iOnly43", rel: "spawns" },
    { src: "iShared", dst: "f1", rel: "yields" },
    { src: "iOnly42", dst: "f2", rel: "yields" },
  ];
  const groups = explorationCoverageGroupsModule.collectIntentCoverageAssetGroups(nodes);
  const layout = ui.computeCoverageGroupLayout(nodes, edges, groups);
  const instances = explorationCoverageGroupsModule.collectCoverageGroupInstances(groups);
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const cardHeight = (n) => (n?.coverage_targets?.length ? 150 + n.coverage_targets.length * 40 : 150);
  const nodeBoxes = [];
  const boxById = new Map();
  for (const n of nodes) {
    const pos = layout.positions.get(n.id);
    if (pos) {
      const box = { x: pos.x, y: pos.y, width: 240, height: cardHeight(n) };
      nodeBoxes.push(box);
      boxById.set(n.id, box);
    }
  }
  for (const alias of instances.aliases) {
    const pos = layout.positions.get(alias.id);
    const base = nodeById.get(alias.nodeId);
    if (pos) {
      const box = { x: pos.x, y: pos.y, width: 240, height: cardHeight(base) };
      nodeBoxes.push(box);
      boxById.set(alias.id, box);
    }
  }
  const groupBoxes = layout.boxes.map((b) => ({ x: b.x, y: b.y, width: b.width, height: b.height }));
  const expandedEdges = explorationCoverageGroupsModule.expandCoverageAliasEdges(edges, groups);
  return { groups, layout, instances, nodeBoxes, boxById, groupBoxes, expandedEdges };
}

test("routeExplorationEdge keeps edges off unrelated group containers and cards", () => {
  const { routeExplorationEdge, segmentEntersRectInterior } = explorationEdgeRoutingModule;
  const group = { x: 400, y: 100, width: 300, height: 400 };
  const sourceBox = { x: 100, y: 270, width: 120, height: 60 };
  const targetBox = { x: 900, y: 270, width: 120, height: 60 };
  const source = { x: 220, y: 300 };
  const target = { x: 900, y: 300 };
  const route = routeExplorationEdge(source, target, {
    groupBoxes: [group],
    nodeBoxes: [sourceBox, targetBox],
    headerHeight: 92,
  });
  assert.deepEqual(route.points[0], source);
  assert.deepEqual(route.points[route.points.length - 1], target);
  assert.ok(route.points.length >= 4, "straight line would cross the container, so the route must bend around it");
  for (let i = 1; i < route.points.length; i++) {
    const a = route.points[i - 1];
    const b = route.points[i];
    assert.ok(Math.abs(a.x - b.x) < 0.01 || Math.abs(a.y - b.y) < 0.01, "route segments are orthogonal");
    assert.equal(segmentEntersRectInterior(a, b, group), false, "route must not enter the group container");
  }
  assert.ok(route.points.some((p) => p.y <= group.y || p.y >= group.y + group.height));
  assert.match(route.path, /^M /);
  assert.match(route.path, / Q /);
  assert.ok(Number.isFinite(route.label.x) && Number.isFinite(route.label.y));
});

test("coverage group edge routes attach to alias/source cards without crossing unrelated borders or cards", () => {
  const { routeExplorationEdge, segmentEntersRectInterior, rectContainsPoint } = explorationEdgeRoutingModule;
  const { instances, nodeBoxes, boxById, groupBoxes, expandedEdges } = buildRoutingFixture();
  assert.ok(instances.aliases.length === 1, "fixture has one alias instance");
  const aliasId = instances.aliases[0].id;
  const aliasEdge = expandedEdges.find((e) => e.dst === aliasId);
  assert.ok(aliasEdge, "fixture includes an edge replicated onto the alias card");
  let routed = 0;
  for (const edge of expandedEdges) {
    const sourceBox = boxById.get(edge.src);
    const targetBox = boxById.get(edge.dst);
    assert.ok(sourceBox && targetBox, `edge endpoints resolve to cards: ${edge.src}->${edge.dst}`);
    const source = { x: sourceBox.x + sourceBox.width, y: sourceBox.y + sourceBox.height / 2 };
    const target = { x: targetBox.x, y: targetBox.y + targetBox.height / 2 };
    const route = routeExplorationEdge(source, target, { groupBoxes, nodeBoxes, headerHeight: 92 });
    routed += 1;
    assert.ok(Math.abs(route.points[0].x - source.x) < 0.01 && Math.abs(route.points[0].y - source.y) < 0.01);
    const last = route.points[route.points.length - 1];
    assert.ok(Math.abs(last.x - target.x) < 0.01 && Math.abs(last.y - target.y) < 0.01, "edge ends on the target card handle");
    assert.ok(route.points.length >= 2);
    for (let i = 1; i < route.points.length; i++) {
      const a = route.points[i - 1];
      const b = route.points[i];
      assert.ok(Math.abs(a.x - b.x) < 0.01 || Math.abs(a.y - b.y) < 0.01, "orthogonal segments");
      for (const group of groupBoxes) {
        const sourceInside = rectContainsPoint(group, source);
        const targetInside = rectContainsPoint(group, target);
        if (sourceInside || targetInside) continue;
        assert.equal(
          segmentEntersRectInterior(a, b, group),
          false,
          `edge ${edge.src}->${edge.dst} crosses unrelated group at segment ${i}`,
        );
      }
      for (const [cardId, box] of boxById) {
        if (cardId === edge.src || cardId === edge.dst) continue;
        assert.equal(
          segmentEntersRectInterior(a, b, box),
          false,
          `edge ${edge.src}->${edge.dst} overlaps unrelated card ${cardId}`,
        );
      }
    }
    // Edges start from the source card and finish inside the target card, never on a container border.
    const targetGroup = groupBoxes.find((g) => rectContainsPoint(g, target));
    if (targetGroup) {
      assert.ok(target.x > targetGroup.x && target.x < targetGroup.x + targetGroup.width);
      assert.ok(target.y > targetGroup.y && target.y < targetGroup.y + targetGroup.height);
      const prev = route.points[route.points.length - 2];
      assert.ok(Math.abs(prev.y - target.y) < 0.01, "edge enters target card horizontally at its handle row");
      assert.ok(prev.x < target.x, "edge approaches the target handle from the left");
    }
    const sourceGroup = groupBoxes.find((g) => rectContainsPoint(g, source));
    if (sourceGroup) {
      const next = route.points[1];
      assert.ok(Math.abs(next.y - source.y) < 0.01, "edge leaves source card horizontally at its handle row");
      assert.ok(next.x > source.x, "source handle exits to the right");
    }
    assert.match(route.path, /^M /);
    assert.ok(route.path.includes("L "));
  }
  assert.equal(routed, expandedEdges.length);
  const aliasTarget = boxById.get(aliasId);
  const aliasRoute = routeExplorationEdge(
    { x: boxById.get(aliasEdge.src).x + 240, y: boxById.get(aliasEdge.src).y + boxById.get(aliasEdge.src).height / 2 },
    { x: aliasTarget.x, y: aliasTarget.y + aliasTarget.height / 2 },
    { groupBoxes, nodeBoxes, headerHeight: 92 },
  );
  const aliasGroup = groupBoxes.find((g) => rectContainsPoint(g, { x: aliasTarget.x, y: aliasTarget.y + aliasTarget.height / 2 }));
  assert.ok(aliasGroup, "alias card sits inside its group");
  const end = aliasRoute.points[aliasRoute.points.length - 1];
  assert.ok(end.x > aliasGroup.x && end.x < aliasGroup.x + aliasGroup.width, "alias edge reaches the card, not the border");
});

test("GraphTab restores ready coverage when asset ids grow then revert while a request is in flight", async () => {
  const helpers = makeReact();
  let pollFn = null;
  let graphIds = [42];
  const coverageRequests = [];
  const deferred = () => {
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => {
      resolve = res;
      reject = rej;
    });
    return { promise, resolve, reject };
  };
  const flush = async () => {
    for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));
  };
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
          explorationGraph: async () => ({
            nodes: graphIds.map((id) =>
              baseNode({ id: `i${id}`, coverage_targets: [{ asset_id: id, domain: "xss" }] }),
            ),
            edges: [],
          }),
          taskIntentAssets: async () => [
            { asset_id: 42, label: "https://api.example.com/orders" },
            { asset_id: 43, label: "https://api.example.com/admin" },
          ],
          taskCoverageAssets: () => {
            const d = deferred();
            coverageRequests.push(d);
            return d.promise;
          },
        },
      },
    },
  });
  const props = { taskId: "5", coverageEnabled: true, domainCoverageEnabled: true };
  const summary42 = covSummary(42, "covered", { covered_count: 1, denominator: 1, total_applicable: 1 });
  const summary43 = covSummary(43, "blocked", { blocked_count: 1, denominator: 1, total_applicable: 1 });
  const page = (assets) => ({
    enabled: true,
    total_assets: assets.length,
    state_totals: [],
    assets,
    total: assets.length,
    has_more: false,
  });
  const readGraph = () => {
    helpers.begin();
    return walk(ui.GraphTab(props)).find((n) => n.type === "ExplorationGraph");
  };

  helpers.begin();
  ui.GraphTab(props);
  helpers.drain();
  await flush();
  assert.equal(coverageRequests.length, 1);
  coverageRequests[0].resolve(page([summary42]));
  await flush();
  let graph = readGraph();
  assert.equal(graph.props.assetCoverage.status, "ready");
  assert.equal(graph.props.assetCoverage.summaries["42"].state, "covered");
  assert.equal(graph.props.assetCoverage.summaries["43"], undefined);

  graphIds = [42, 43];
  assert.equal(typeof pollFn, "function");
  pollFn();
  await flush();
  assert.equal(coverageRequests.length, 2, "grown id set triggers a new request");
  graph = readGraph();
  assert.equal(graph.props.assetCoverage.status, "loading");

  graphIds = [42];
  pollFn();
  await flush();
  graph = readGraph();
  assert.equal(graph.props.assetCoverage.status, "ready", "reverting to the cached set must restore ready");
  assert.equal(graph.props.assetCoverage.summaries["42"].state, "covered");
  assert.equal(coverageRequests.length, 2, "reverting must not start an extra request");

  coverageRequests[1].resolve(page([summary42, summary43]));
  await flush();
  graph = readGraph();
  assert.equal(graph.props.assetCoverage.status, "ready");
  assert.equal(graph.props.assetCoverage.summaries["42"].state, "covered");
  assert.equal(graph.props.assetCoverage.summaries["43"], undefined, "late stale response must be discarded");

  for (let i = 0; i < 2; i++) {
    pollFn();
    await flush();
    graph = readGraph();
    assert.equal(graph.props.assetCoverage.status, "ready");
    assert.equal(graph.props.assetCoverage.summaries["42"].state, "covered");
    assert.equal(graph.props.assetCoverage.summaries["43"], undefined);
    assert.equal(coverageRequests.length, 2, "matching polls keep the cached summaries without refetching");
  }
});

function expandFunctionComponents(node) {
  if (!node || typeof node !== "object") return node;
  if (Array.isArray(node)) return node.map(expandFunctionComponents);
  if (typeof node.type === "function") return expandFunctionComponents(node.type(node.props));
  if (node.props && node.props.children !== undefined) {
    return { ...node, props: { ...node.props, children: expandFunctionComponents(node.props.children) } };
  }
  return node;
}

function translateTestKey(key, vars) {
  let raw = key;
  if (key.startsWith("app.")) raw = appMessages.en[key.slice(4)] ?? key;
  else if (key.startsWith("interface.")) raw = interfaceMessages.en[key.slice(10)] ?? key;
  if (!vars) return raw;
  return raw.replace(/\{(\w+)\}/g, (_m, k) => (k in vars ? String(vars[k]) : `{${k}}`));
}

function mountExplorationAssetSheet(apiImpl) {
  const helpers = makeReact();
  const coverageComponents = loadModule("../components/asset-coverage-graph.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/asset-coverage-graph": assetCoverageModule,
      "@/lib/domain-coverage": domainModule,
      "@/i18n": { useI18n: () => ({ t: translateTestKey, locale: "en" }) },
      "@/i18n/runtime": { translate: translateTestKey, getIntlLocale: () => "en" },
      "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
      "@/components/ui/badge": { Badge: "Badge" },
      "@/components/ui/button": { Button: "Button" },
      "@xyflow/react": {
        Background: "Background",
        BackgroundVariant: { Dots: "dots" },
        Controls: "Controls",
        Handle: "Handle",
        Position: { Top: "top", Bottom: "bottom", Left: "left", Right: "right" },
        ReactFlow: "ReactFlow",
        ReactFlowProvider: "ReactFlowProvider",
        useReactFlow: () => ({ fitView: () => undefined }),
        useNodesState: (initial) => [initial, () => undefined, () => undefined],
        useEdgesState: (initial) => [initial, () => undefined, () => undefined],
      },
      "@xyflow/react/dist/style.css": {},
      "lucide-react": new Proxy({}, { get: (_t, key) => String(key) }),
    },
  });
  const ui = loadModule("../components/exploration-asset-sheet.tsx", {
    react: helpers.react,
    extra: {
      "@/components/asset-coverage-graph": coverageComponents,
      "@/lib/asset-coverage-graph": assetCoverageModule,
      "@/lib/exploration-coverage-groups": explorationCoverageGroupsModule,
      "@/lib/domain-coverage": domainModule,
      "@/lib/api": { api: apiImpl },
      "@/i18n": { useI18n: () => ({ t: translateTestKey, locale: "en" }) },
      "@/i18n/runtime": { translate: translateTestKey, getIntlLocale: () => "en" },
      "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
      "@/components/ui/badge": { Badge: "Badge" },
      "@/components/ui/scroll-area": { ScrollArea: "ScrollArea" },
      "@/components/ui/sheet": {
        Sheet: "Sheet",
        SheetContent: "SheetContent",
        SheetHeader: "SheetHeader",
        SheetTitle: "SheetTitle",
      },
      "lucide-react": new Proxy({}, { get: (_t, key) => String(key) }),
    },
  });
  return { ui, helpers };
}

function deferredPromise() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function flushAsync(rounds = 8) {
  for (let i = 0; i < rounds; i++) await new Promise((r) => setImmediate(r));
}

function sheetProps(overrides = {}) {
  return {
    taskId: "5",
    group: {
      assetId: 42,
      assetLabel: "https://api.example.com/orders",
      hasResolvedLabel: true,
      intentIds: ["iShared"],
    },
    fallbackSummary: covSummary(42, "covered", { covered_count: 1, denominator: 1, total_applicable: 1 }),
    domainCoverageEnabled: true,
    onOpenChange: () => undefined,
    ...overrides,
  };
}

function makeSheetDetail(assetId = 42, overrides = {}) {
  const summary = covSummary(assetId, "covered", {
    asset_label: `https://api.example.com/asset-${assetId}`,
    covered_count: 2,
    denominator: 2,
    total_applicable: 2,
    domains: [
      { domain: "authentication", label: "Authentication", base_status: "covered", effective_status: "covered" },
      { domain: "injection", label: "Injection", base_status: "covered", effective_status: "covered" },
    ],
  });
  return {
    enabled: true,
    in_scope: true,
    asset_id: assetId,
    summary,
    domains: [
      {
        domain: "authentication",
        label: "Authentication",
        base_status: "covered",
        effective_status: "covered",
        claim: {
          id: 7,
          asset_id: assetId,
          domain: "authentication",
          status: "covered",
          outcome: "no_issue",
          method: "probed endpoint without token",
          intent_id: 900,
          evidence_node_id: 101,
          evidence_kind: "finding",
          evidence_summary: "No auth bypass found",
        },
      },
      {
        domain: "injection",
        label: "Injection",
        base_status: "covered",
        effective_status: "covered",
        claim: {
          id: 8,
          asset_id: assetId,
          domain: "injection",
          status: "covered",
          outcome: "no_issue",
          method: "payload probes rejected",
          intent_id: 900,
          evidence_node_id: 55,
          evidence_kind: "fact",
          evidence_summary: "Inputs sanitized",
        },
      },
    ],
    ...overrides,
  };
}

function makeSheetRefs() {
  return {
    intents: [{ id: 900, kind: "intent", state: "covered", summary: "Shared multi-target intent" }],
    facts: [{ id: 55, kind: "fact", state: "verified", summary: "Inputs sanitized" }],
    findings: [{ id: 101, kind: "finding", state: "confirmed", summary: "No auth bypass found" }],
  };
}

test("ExplorationAssetDetailSheet renders loading state while detail is pending", async () => {
  const detailReq = deferredPromise();
  const refsReq = deferredPromise();
  const calls = [];
  const api = {
    taskCoverageAssetDetail: (taskId, assetId) => {
      calls.push(["detail", taskId, assetId]);
      return detailReq.promise;
    },
    taskAssetRefs: (taskId, assetId) => {
      calls.push(["refs", taskId, assetId]);
      return refsReq.promise;
    },
  };
  const { ui, helpers } = mountExplorationAssetSheet(api);
  const props = sheetProps();
  helpers.begin();
  ui.ExplorationAssetDetailSheet(props);
  helpers.drain();
  await flushAsync();
  helpers.begin();
  const tree = expandFunctionComponents(ui.ExplorationAssetDetailSheet(props));
  const text = textOf(tree);
  assert.deepEqual(calls, [
    ["refs", "5", 42],
    ["detail", "5", 42],
  ]);
  assert.match(text, /Asset coverage detail/);
  assert.match(text, /Loading per-domain breakdown…/);
  assert.ok(walk(tree).find((n) => n.props?.["data-sheet-detail-loading"] === "true"));
  assert.equal(
    walk(tree).some((n) => n.props?.["data-sheet-detail-error"] === "true"),
    false,
  );
  detailReq.resolve(makeSheetDetail());
  refsReq.resolve(makeSheetRefs());
  await flushAsync();
  helpers.begin();
  ui.ExplorationAssetDetailSheet(props);
});

test("ExplorationAssetDetailSheet renders claim, intent, and evidence relationships on success", async () => {
  let detailCalls = 0;
  const api = {
    taskCoverageAssetDetail: async (taskId, assetId) => {
      detailCalls += 1;
      assert.equal(taskId, "5");
      assert.equal(assetId, 42);
      return makeSheetDetail(42);
    },
    taskAssetRefs: async () => makeSheetRefs(),
  };
  const { ui, helpers } = mountExplorationAssetSheet(api);
  const props = sheetProps({ fallbackSummary: null });
  helpers.begin();
  ui.ExplorationAssetDetailSheet(props);
  helpers.drain();
  await flushAsync();
  helpers.begin();
  const tree = expandFunctionComponents(ui.ExplorationAssetDetailSheet(props));
  const text = textOf(tree);
  assert.equal(detailCalls, 1);
  assert.equal(
    walk(tree).some((n) => n.props?.["data-sheet-detail-loading"] === "true"),
    false,
  );
  assert.match(text, /Covered · 2\/2/);
  assert.ok(walk(tree).find((n) => n.props?.["data-sheet-header-badge"] === "true"));
  const authRow = walk(tree).find((n) => n.props?.["data-asset-domain-row"] === "authentication");
  assert.ok(authRow);
  const authText = textOf(authRow);
  assert.match(authText, /Claim #7 \(covered · no_issue\)/);
  assert.match(authText, /Tested by Intent #900 \(covered\)/);
  assert.match(authText, /Backed by Finding #101/);
  const injectionRow = walk(tree).find((n) => n.props?.["data-asset-domain-row"] === "injection");
  assert.ok(injectionRow);
  const injectionText = textOf(injectionRow);
  assert.match(injectionText, /Claim #8 \(covered · no_issue\)/);
  assert.match(injectionText, /Tested by Intent #900 \(covered\)/);
  assert.match(injectionText, /Backed by Fact #55/);
  const refsSection = walk(tree).find((n) => n.props?.["data-asset-linked-refs"] === "true");
  assert.ok(refsSection);
  const refsText = textOf(refsSection);
  assert.match(refsText, /Linked intents/);
  assert.match(refsText, /Shared multi-target intent/);
  assert.match(refsText, /Covers Authentication \(Claim #7\)/);
  assert.match(refsText, /Linked facts/);
  assert.match(refsText, /Inputs sanitized/);
  assert.match(refsText, /Evidence for Injection \(Claim #8\)/);
  assert.match(refsText, /Linked findings/);
  assert.match(refsText, /No auth bypass found/);
  assert.match(refsText, /Evidence for Authentication \(Claim #7\)/);
});

test("ExplorationAssetDetailSheet hides breakdown when server coverage is disabled", async () => {
  const api = {
    taskCoverageAssetDetail: async () => ({ enabled: false, in_scope: false, asset_id: 42, domains: [] }),
    taskAssetRefs: async () => makeSheetRefs(),
  };
  const { ui, helpers } = mountExplorationAssetSheet(api);
  const props = sheetProps();
  helpers.begin();
  ui.ExplorationAssetDetailSheet(props);
  helpers.drain();
  await flushAsync();
  helpers.begin();
  const tree = expandFunctionComponents(ui.ExplorationAssetDetailSheet(props));
  const text = textOf(tree);
  assert.match(text, /Asset coverage detail/);
  assert.equal(
    walk(tree).some((n) => n.props?.["data-asset-domain-breakdown"] === "true"),
    false,
  );
  assert.equal(
    walk(tree).some((n) => n.props?.["data-asset-linked-refs"] === "true"),
    false,
  );
  assert.equal(
    walk(tree).some((n) => n.props?.["data-sheet-header-badge"] === "true"),
    false,
  );
});

test("ExplorationAssetDetailSheet shows out-of-scope state without domain rows or linked refs", async () => {
  const api = {
    taskCoverageAssetDetail: async () => ({ enabled: true, in_scope: false, asset_id: 42, domains: [] }),
    taskAssetRefs: async () => makeSheetRefs(),
  };
  const { ui, helpers } = mountExplorationAssetSheet(api);
  const props = sheetProps();
  helpers.begin();
  ui.ExplorationAssetDetailSheet(props);
  helpers.drain();
  await flushAsync();
  helpers.begin();
  const tree = expandFunctionComponents(ui.ExplorationAssetDetailSheet(props));
  const text = textOf(tree);
  assert.match(text, /outside the task's declared domain-coverage scope/);
  assert.ok(walk(tree).find((n) => n.props?.["data-asset-domain-breakdown"] === "true"));
  assert.equal(
    walk(tree).some((n) => n.props?.["data-asset-domain-row"]),
    false,
  );
  assert.equal(
    walk(tree).some((n) => n.props?.["data-asset-linked-refs"] === "true"),
    false,
  );
});

test("ExplorationAssetDetailSheet reports detail errors and recovers on retry", async () => {
  let detailCalls = 0;
  const first = deferredPromise();
  const second = deferredPromise();
  const api = {
    taskCoverageAssetDetail: () => {
      detailCalls += 1;
      return detailCalls === 1 ? first.promise : second.promise;
    },
    taskAssetRefs: async () => makeSheetRefs(),
  };
  const { ui, helpers } = mountExplorationAssetSheet(api);
  const props = sheetProps();
  helpers.begin();
  ui.ExplorationAssetDetailSheet(props);
  helpers.drain();
  first.reject(new Error("detail backend unavailable"));
  await flushAsync();
  helpers.begin();
  let tree = expandFunctionComponents(ui.ExplorationAssetDetailSheet(props));
  let errorBox = walk(tree).find((n) => n.props?.["data-sheet-detail-error"] === "true");
  assert.ok(errorBox);
  assert.match(textOf(errorBox), /Failed to load per-domain coverage details/);
  const retryButton = walk(errorBox).find((n) => n.type === "Button");
  assert.ok(retryButton);
  assert.equal(textOf(retryButton), "Retry");

  retryButton.props.onClick();
  helpers.begin();
  ui.ExplorationAssetDetailSheet(props);
  helpers.drain();
  helpers.begin();
  tree = expandFunctionComponents(ui.ExplorationAssetDetailSheet(props));
  assert.equal(detailCalls, 2);
  assert.ok(walk(tree).find((n) => n.props?.["data-sheet-detail-loading"] === "true"));
  second.resolve(makeSheetDetail(42));
  await flushAsync();
  helpers.begin();
  tree = expandFunctionComponents(ui.ExplorationAssetDetailSheet(props));
  assert.equal(
    walk(tree).some((n) => n.props?.["data-sheet-detail-error"] === "true"),
    false,
  );
  assert.ok(walk(tree).find((n) => n.props?.["data-asset-domain-row"] === "authentication"));
  assert.match(textOf(tree), /Tested by Intent #900 \(covered\)/);
});

test("ExplorationAssetDetailSheet shows the shared multi-target intent relationship for every asset group", async () => {
  for (const assetId of [42, 43]) {
    const detail = makeSheetDetail(assetId);
    const api = {
      taskCoverageAssetDetail: async () => detail,
      taskAssetRefs: async () => makeSheetRefs(),
    };
    const { ui, helpers } = mountExplorationAssetSheet(api);
    const props = sheetProps({
      group: {
        assetId,
        assetLabel: `https://api.example.com/asset-${assetId}`,
        hasResolvedLabel: true,
        intentIds: ["iShared"],
      },
      fallbackSummary: null,
    });
    helpers.begin();
    ui.ExplorationAssetDetailSheet(props);
    helpers.drain();
    await flushAsync();
    helpers.begin();
    const tree = expandFunctionComponents(ui.ExplorationAssetDetailSheet(props));
    const text = textOf(tree);
    assert.match(text, /Tested by Intent #900 \(covered\)/, `asset ${assetId} detail shows linked intent`);
    assert.match(text, /Covers Authentication \(Claim #7\)/, `asset ${assetId} ref list shows claim link`);
    const refsSection = walk(tree).find((n) => n.props?.["data-asset-linked-refs"] === "true");
    assert.ok(refsSection, `asset ${assetId} sheet shows linked refs`);
    assert.match(textOf(refsSection), /#900/);
    assert.match(textOf(refsSection), /Shared multi-target intent/);
  }
});
