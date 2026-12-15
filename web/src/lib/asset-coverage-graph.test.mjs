import ts from "typescript";

import * as appMessages from "../i18n/messages/app.ts";
import * as assetCoverageModule from "./asset-coverage-graph.ts";
import {
  ASSET_COVERAGE_STATE_ORDER,
  buildAssetRefRelationshipMap,
  buildCoverageGroupLayout,
  buildDomainRelationships,
  DEFAULT_GROUP_PAGE_SIZE,
  deriveAssetCoverageState,
  emptyLoadedByState,
  estimateAssetCardHeight,
  estimateTextWidthPx,
  formatAssetCoverageCompactSummary,
  getBlockedRetryStatus,
  groupAssetsByState,
  isRetryBlocked,
  mergeLoadedStateAssets,
} from "./asset-coverage-graph.ts";
import * as domainCoverageModule from "./domain-coverage.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const NOW = Date.parse("2026-12-15T12:00:00Z");

const ENDPOINT_DOMAINS = [
  "authentication",
  "access_control",
  "injection",
  "xss",
  "ssrf",
  "file_deserialization",
  "business_logic",
  "exposure",
];

function makeNode(id, overrides = {}) {
  return {
    key: `a:${id}`,
    kind: "endpoint",
    label: `https://app.example.com/api/item-${String(id).padStart(3, "0")}`,
    tested: false,
    in_scope: true,
    asset_id: id,
    ...overrides,
  };
}

function makeChip(domain, effectiveStatus = "untested", overrides = {}) {
  const baseStatus = effectiveStatus === "in_flight" || effectiveStatus === "pending_na" ? "untested" : effectiveStatus;
  return {
    domain,
    label: domainCoverageModule.formatCoverageDomainLabel(domain),
    base_status: baseStatus,
    effective_status: effectiveStatus,
    in_flight: effectiveStatus === "in_flight",
    pending_na: effectiveStatus === "pending_na",
    retryable: effectiveStatus === "retry_blocked",
    ...overrides,
  };
}

function makeSummary(assetId, overrides = {}) {
  const domains = overrides.domains ?? ENDPOINT_DOMAINS.map((d) => makeChip(d, "untested"));
  return {
    asset_id: assetId,
    asset_type: "endpoint",
    asset_label: `https://app.example.com/api/item-${String(assetId).padStart(3, "0")}`,
    state: "untested",
    total_applicable: domains.length,
    denominator: domains.length,
    covered_count: 0,
    partial_count: 0,
    blocked_count: 0,
    retry_blocked_count: 0,
    untested_count: domains.length,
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

function makeClaim(overrides = {}) {
  return {
    id: 1,
    task_id: 10,
    inherited: false,
    asset_id: 101,
    asset_type: "endpoint",
    asset_label: "https://app.example.com/login",
    domain: "authentication",
    status: "covered",
    approval_state: "not_required",
    attempt_count: 1,
    source: "worker",
    created_at: "2026-12-15T10:00:00Z",
    updated_at: "2026-12-15T10:05:00Z",
    ...overrides,
  };
}

function computeStateTotals(summaries) {
  const byState = new Map(
    ASSET_COVERAGE_STATE_ORDER.map((state) => [
      state,
      {
        state,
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
    ]),
  );
  for (const s of summaries) {
    const t = byState.get(s.state);
    t.asset_count++;
    t.total_applicable += s.total_applicable;
    t.covered_sum += s.covered_count;
    t.denominator_sum += s.denominator;
    t.approved_na_sum += s.approved_na_count;
    t.pending_na_sum += s.pending_na_count;
    t.in_flight_sum += s.in_flight_count;
    t.blocked_sum += s.blocked_count;
    t.retry_blocked_sum += s.retry_blocked_count;
  }
  return ASSET_COVERAGE_STATE_ORDER.map((s) => byState.get(s));
}

function transpile(relPath) {
  return ts.transpileModule(readFileSync(new URL(relPath, import.meta.url), "utf8"), {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
}

function makeReact() {
  const state = [];
  const refs = [];
  const effects = [];
  let cursor = 0;
  const pending = [];
  return {
    begin() {
      cursor = 0;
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
      useCallback(fn) {
        cursor++;
        return fn;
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

function loadComponent(relPath, { react, extra = {} }) {
  const m = { exports: {} };
  const h = (type, props) => ({ type, props: props ?? {} });
  vm.runInNewContext(transpile(relPath), {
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
    setInterval: () => 1,
    clearInterval: () => undefined,
    setTimeout: () => 1,
    clearTimeout: () => undefined,
    require(name) {
      if (name === "react") return react;
      if (name === "react/jsx-runtime") return { jsx: h, jsxs: h, Fragment: "fragment" };
      if (extra[name]) return extra[name];
      return new Proxy({}, { get: (_t, key) => (typeof key === "string" ? key : undefined) });
    },
  });
  return m.exports;
}

function walk(node, out = []) {
  if (!node || typeof node !== "object") return out;
  if (Array.isArray(node)) {
    for (const c of node) walk(c, out);
    return out;
  }
  out.push(node);
  const children = node.props?.children;
  if (Array.isArray(children)) for (const c of children) walk(c, out);
  else if (children !== undefined) walk(children, out);
  return out;
}

function textOf(node) {
  if (node === null || node === undefined || typeof node === "boolean") return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(textOf).join(" ");
  return textOf(node.props?.children);
}

function translateTest(locale = "en") {
  const table = locale === "zh" ? appMessages.zh : appMessages.en;
  return (key, vars) => {
    if (key.startsWith("app.")) {
      const raw = table[key.slice(4)] ?? key;
      if (!vars) return raw;
      return raw.replace(/\{(\w+)\}/g, (_m, k) => (k in vars ? String(vars[k]) : `{${k}}`));
    }
    return key;
  };
}

function mountAssetCoverageComponent({ locale = "en", fitViewSpy = () => undefined } = {}) {
  const helpers = makeReact();
  const tFn = translateTest(locale);
  const extra = {
    "@/lib/asset-coverage-graph": assetCoverageModule,
    "@/lib/domain-coverage": domainCoverageModule,
    "@/i18n": { useI18n: () => ({ t: tFn, locale }) },
    "@/i18n/runtime": { translate: tFn },
    "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
    "@xyflow/react": {
      Background: "Background",
      BackgroundVariant: { Dots: "dots" },
      Controls: "Controls",
      Handle: "Handle",
      Position: { Top: "top", Bottom: "bottom", Left: "left", Right: "right" },
      ReactFlow: "ReactFlow",
      ReactFlowProvider: "ReactFlowProvider",
      useReactFlow: () => ({ fitView: fitViewSpy }),
      useNodesState: (initial) => {
        const [val, setVal] = helpers.react.useState(initial);
        return [val, setVal, () => undefined];
      },
      useEdgesState: (initial) => {
        const [val, setVal] = helpers.react.useState(initial);
        return [val, setVal, () => undefined];
      },
    },
    "@xyflow/react/dist/style.css": {},
    "lucide-react": new Proxy({}, { get: (_t, key) => String(key) }),
  };
  const ui = loadComponent("../components/asset-coverage-graph.tsx", {
    react: helpers.react,
    extra,
  });
  return { ui, helpers, tFn };
}

test("deriveAssetCoverageState and getBlockedRetryStatus enforce exact precedence and mixed retry semantics", () => {
  assert.deepEqual(ASSET_COVERAGE_STATE_ORDER, [
    "in_flight",
    "blocked",
    "partial",
    "covered",
    "untested",
    "not_applicable",
  ]);
  assert.equal(
    deriveAssetCoverageState({
      totalApplicable: 8,
      denominator: 8,
      coveredCount: 1,
      partialCount: 0,
      blockedCount: 0,
      approvedNACount: 0,
      inFlightCount: 0,
    }),
    "partial",
  );
  assert.equal(
    deriveAssetCoverageState({
      totalApplicable: 8,
      denominator: 6,
      coveredCount: 6,
      partialCount: 0,
      blockedCount: 0,
      approvedNACount: 2,
      inFlightCount: 0,
    }),
    "covered",
  );
  assert.equal(
    deriveAssetCoverageState({
      totalApplicable: 8,
      denominator: 0,
      coveredCount: 0,
      partialCount: 0,
      blockedCount: 0,
      approvedNACount: 8,
      inFlightCount: 0,
    }),
    "not_applicable",
  );

  assert.equal(getBlockedRetryStatus(2, 0), "none");
  assert.equal(getBlockedRetryStatus(2, 1), "partial");
  assert.equal(getBlockedRetryStatus(2, 2), "all");
  assert.equal(getBlockedRetryStatus(0, 0), "none");

  assert.equal(isRetryBlocked("2026-12-15T11:59:59Z", undefined, NOW), true);
  assert.equal(isRetryBlocked("2026-12-15T12:05:00Z", undefined, NOW), false);
});

test("large scope (>20 assets and >1000 applicable pairs) shows exact server counts, no false Covered, and explicit pagination without FOLD_LIMIT omission", () => {
  // 135 endpoints * 8 domains = 1,080 applicable pairs.
  const nodes = [];
  const allSummaries = [];
  for (let i = 1; i <= 135; i++) {
    nodes.push(makeNode(i));
    if (i <= 31) {
      // 1 covered + 7 untested -> must stay partial (1/8), never falsely covered.
      allSummaries.push(
        makeSummary(i, {
          state: "partial",
          total_applicable: 8,
          denominator: 8,
          covered_count: 1,
          untested_count: 7,
          claimed_domain_count: 1,
          claim_record_count: 1,
          domains: [
            makeChip("authentication", "covered"),
            ...ENDPOINT_DOMAINS.slice(1).map((d) => makeChip(d, "untested")),
          ],
        }),
      );
    } else if (i === 32) {
      allSummaries.push(
        makeSummary(i, {
          state: "covered",
          total_applicable: 8,
          denominator: 6,
          covered_count: 6,
          approved_na_count: 2,
          untested_count: 0,
          claimed_domain_count: 8,
          claim_record_count: 9,
          finding_domain_count: 1,
        }),
      );
    } else {
      allSummaries.push(makeSummary(i, { state: "untested" }));
    }
  }

  const stateTotals = computeStateTotals(allSummaries);
  const totalPairs = stateTotals.reduce((acc, s) => acc + s.total_applicable, 0);
  assert.equal(totalPairs, 1080);

  // Page 1 bounded by DEFAULT_GROUP_PAGE_SIZE (24 per state).
  const groupedFull = groupAssetsByState(allSummaries);
  const page1ByState = {
    ...emptyLoadedByState(),
    partial: groupedFull.partial.slice(0, DEFAULT_GROUP_PAGE_SIZE),
    covered: groupedFull.covered,
    untested: groupedFull.untested.slice(0, DEFAULT_GROUP_PAGE_SIZE),
  };

  const layout1 = buildCoverageGroupLayout({
    graphNodes: nodes,
    graphEdges: [],
    coverageStatus: "ready",
    stateTotals,
    loadedByState: page1ByState,
    stateHasMore: { partial: true, untested: true, covered: false },
    pageSize: DEFAULT_GROUP_PAGE_SIZE,
  });

  const partialGroup = layout1.groups.find((g) => g.state === "partial");
  const untestedGroup = layout1.groups.find((g) => g.state === "untested");
  const coveredGroup = layout1.groups.find((g) => g.state === "covered");
  assert.equal(partialGroup.assetCount, 31, "partial group reports full 31 count, not FOLD_LIMIT=20 or page size 24");
  assert.equal(partialGroup.loadedCount, 24);
  assert.equal(untestedGroup.assetCount, 103);
  assert.equal(coveredGroup.assetCount, 1);

  // Unloaded in-scope assets in paged groups must NOT leak into context nodes outside groups!
  const contextItems = layout1.items.filter((it) => it.kind === "asset" && it.parentGroupId === null);
  assert.equal(contextItems.length, 0);

  // Explicit pager nodes exist for paged groups with exact remaining counts.
  const partialPager = layout1.items.find((it) => it.kind === "pager" && it.state === "partial");
  assert.ok(partialPager);
  assert.equal(partialPager.loadedCount, 24);
  assert.equal(partialPager.totalCount, 31);
  assert.equal(partialPager.remainingCount, 7);
  assert.equal(partialPager.nextBatchCount, 7);

  // Load page 2 of partial and merge: all 31 partial assets are rendered with zero omissions/duplicates.
  const mergedPartial = mergeLoadedStateAssets(
    page1ByState.partial,
    groupedFull.partial.slice(DEFAULT_GROUP_PAGE_SIZE),
  );
  assert.equal(mergedPartial.length, 31);
  const layout2 = buildCoverageGroupLayout({
    graphNodes: nodes,
    graphEdges: [],
    coverageStatus: "ready",
    stateTotals,
    loadedByState: { ...page1ByState, partial: mergedPartial },
    stateHasMore: { partial: false, untested: true, covered: false },
    pageSize: DEFAULT_GROUP_PAGE_SIZE,
  });
  const partialAssetsAfter = layout2.items.filter((it) => it.kind === "asset" && it.parentGroupId === "group:partial");
  assert.equal(partialAssetsAfter.length, 31);
  assert.equal(
    layout2.items.some((it) => it.kind === "pager" && it.state === "partial"),
    false,
    "pager disappears once all assets in group are loaded",
  );
  // Every partial asset still shows 1/8, never falsely Covered!
  for (const item of partialAssetsAfter) {
    assert.equal(item.summary.state, "partial");
    assert.equal(formatAssetCoverageCompactSummary(item.summary), "1/8");
  }
});

test("card and sheet agree on blocked retry badges (none, mixed, all), N/A approval rules, and accurate record vs domain labels", () => {
  const { ui, helpers, tFn } = mountAssetCoverageComponent();

  const allRetrySummary = makeSummary(10, {
    state: "blocked",
    blocked_count: 2,
    retry_blocked_count: 2,
    claimed_domain_count: 2,
    claim_record_count: 3,
    intent_count: 2,
    finding_domain_count: 1,
    domains: [makeChip("injection", "retry_blocked"), makeChip("ssrf", "retry_blocked")],
  });
  const mixedRetrySummary = makeSummary(11, {
    state: "blocked",
    blocked_count: 2,
    retry_blocked_count: 1,
    domains: [makeChip("injection", "retry_blocked"), makeChip("xss", "blocked")],
  });
  const activeBlockedSummary = makeSummary(12, {
    state: "blocked",
    blocked_count: 2,
    retry_blocked_count: 0,
    domains: [makeChip("injection", "blocked"), makeChip("xss", "blocked")],
  });

  assert.equal(ui.formatAssetStateBadgeLabel(allRetrySummary, tFn), "Retry ready");
  assert.equal(ui.formatAssetStateBadgeLabel(mixedRetrySummary, tFn), "Blocked · 1/2 retry");
  assert.equal(ui.formatAssetStateBadgeLabel(activeBlockedSummary, tFn), "Blocked");

  // Card displays explicit record vs domain labels.
  helpers.begin();
  const cardTree = ui.AssetCoverageNode({
    data: {
      node: makeNode(10),
      summary: allRetrySummary,
      coverageStatus: "ready",
      kindLabel: "Endpoint",
      iconBg: "bg-rose-500",
      Icon: "Link2",
    },
  });
  const cardText = textOf(cardTree);
  assert.match(cardText, /Retry ready/);
  assert.match(cardText, /3 claim records/);
  assert.match(cardText, /2 linked intents/);
  assert.match(cardText, /1 finding domain/);

  // Sheet header badge and breakdown agree with mixed retry card and enforce approved_by AND approved_at!
  const detail = {
    enabled: true,
    in_scope: true,
    asset_id: 11,
    summary: mixedRetrySummary,
    domains: [
      {
        domain: "injection",
        label: "Injection",
        base_status: "retry_blocked",
        effective_status: "retry_blocked",
        retryable: true,
        claim: makeClaim({
          id: 41,
          asset_id: 11,
          domain: "injection",
          status: "blocked",
          reason: "WAF 429 expired",
          blocked_until: "2026-12-15T11:00:00Z",
        }),
        all_claims: [
          makeClaim({ id: 41, asset_id: 11, domain: "injection", status: "blocked" }),
          makeClaim({ id: 40, asset_id: 11, domain: "injection", status: "partial" }),
        ],
      },
      {
        domain: "business_logic",
        label: "Business Logic",
        base_status: "untested",
        effective_status: "pending_na",
        pending_na: true,
        claim: makeClaim({
          id: 42,
          asset_id: 11,
          domain: "business_logic",
          status: "not_applicable",
          approval_state: "approved",
          approved_by: "ARTIFEX",
          // Missing approved_at -> must render as pending approval, never approved!
          reason: "stateless",
        }),
      },
      {
        domain: "file_deserialization",
        label: "File & Deserialization",
        base_status: "not_applicable",
        effective_status: "not_applicable",
        claim: makeClaim({
          id: 43,
          asset_id: 11,
          domain: "file_deserialization",
          status: "not_applicable",
          approval_state: "approved",
          approved_by: "ARTIFEX",
          approved_at: "2026-12-15T10:30:00Z",
          reason: "no uploads",
        }),
      },
    ],
  };

  // buildDomainRelationships enforces approved_by AND approved_at on N/A labels.
  const pendingRels = buildDomainRelationships(detail.domains[1]);
  assert.match(pendingRels[0].label, /pending approval/);
  const approvedRels = buildDomainRelationships(detail.domains[2]);
  assert.match(approvedRels[0].label, /approved/);
  assert.doesNotMatch(approvedRels[0].label, /pending approval/);

  helpers.begin();
  const sheetTree = ui.AssetDomainBreakdown({ enabled: true, detail, refs: { intents: [], facts: [], findings: [] } });
  const sheetText = textOf(sheetTree);
  assert.match(sheetText, /Blocked · 1\/2 retry/);
  assert.match(sheetText, /\+1 additional claim record/);

  const refMap = buildAssetRefRelationshipMap(detail, { intents: [], facts: [], findings: [] });
  assert.deepEqual(refMap, { intentLinks: {}, factLinks: {}, findingLinks: {} });
});

test("CJK row-height estimation accounts for full-width characters and keeps stacked rows non-overlapping", () => {
  const latinWidth = estimateTextWidthPx("XSS");
  const cjkWidth = estimateTextWidthPx("跨站腳本攻擊");
  assert.ok(cjkWidth > latinWidth * 2, "CJK width estimate must exceed Latin width");

  const cjkSummary = makeSummary(1, {
    state: "partial",
    covered_count: 1,
    claim_record_count: 3,
    intent_count: 2,
    finding_domain_count: 1,
    domains: [
      makeChip("authentication", "covered", { label: "身分驗證與工作階段管理" }),
      makeChip("access_control", "partial", { label: "存取控制與權限檢查" }),
      makeChip("file_deserialization", "blocked", { label: "檔案上傳與反序列化" }),
      makeChip("business_logic", "untested", { label: "商業邏輯與流程驗證" }),
      makeChip("xss", "untested", { label: "跨站腳本" }),
    ],
  });
  const enHeight = estimateAssetCardHeight(cjkSummary, { locale: "en" });
  const zhHeight = estimateAssetCardHeight(cjkSummary, { locale: "zh" });
  assert.ok(zhHeight > enHeight, `zh card height (${zhHeight}) must exceed en card height (${enHeight})`);

  const nodes = [1, 2, 3, 4, 5].map((id) => makeNode(id));
  const summaries = nodes.map((n) => ({ ...cjkSummary, asset_id: n.asset_id }));
  const layout = buildCoverageGroupLayout({
    graphNodes: nodes,
    graphEdges: [],
    coverageStatus: "ready",
    stateTotals: computeStateTotals(summaries),
    loadedByState: { ...emptyLoadedByState(), partial: summaries },
    locale: "zh",
  });
  const cards = layout.items.filter((it) => it.kind === "asset");
  const row0 = cards[0];
  const row1 = cards[3];
  assert.ok(row1.y >= row0.y + row0.height, "row 1 must start below row 0 estimated height");
});

test("AssetCoverageGraph preserves ReactFlow instance and viewport across coverage refreshes", () => {
  let fitViewCalls = 0;
  const { ui, helpers } = mountAssetCoverageComponent({
    fitViewSpy: () => {
      fitViewCalls++;
    },
  });

  const nodes = [makeNode(1), makeNode(2)];
  const s1 = [makeSummary(1, { state: "untested" }), makeSummary(2, { state: "untested" })];
  const baseProps = {
    taskId: "42",
    graphNodes: nodes,
    graphEdges: [{ src: "a:2", dst: "a:1" }],
    coverageStatus: "ready",
    stateTotals: computeStateTotals(s1),
    loadedByState: groupAssetsByState(s1),
    stateHasMore: {},
    loadingStates: {},
    stateErrors: {},
    totalAssets: 2,
    inScopeCount: 2,
    loading: false,
    coverageError: null,
    graphError: null,
    onRefresh: () => undefined,
    onRetryCoverage: () => undefined,
    onSelectAsset: () => undefined,
    onLoadMoreState: () => undefined,
  };

  helpers.begin();
  const tree1 = ui.AssetCoverageGraph(baseProps);
  helpers.drain();
  const rf1 = walk(tree1).find((n) => n.type === "ReactFlow");
  assert.ok(rf1);
  assert.equal(rf1.props.key, undefined, "ReactFlow must not carry a data-dependent key that forces remount");

  // Run ViewportFitController on initial non-empty render -> fitView called once.
  const ctrl1 = walk(tree1).find((n) => typeof n.type === "function" && n.type.name === "ViewportFitController");
  assert.ok(ctrl1);
  const ctrlHelpers = makeReact();
  const ctrlUi = loadComponent("../components/asset-coverage-graph.tsx", {
    react: ctrlHelpers.react,
    extra: {
      "@/lib/asset-coverage-graph": assetCoverageModule,
      "@/lib/domain-coverage": domainCoverageModule,
      "@/i18n": { useI18n: () => ({ t: translateTest("en"), locale: "en" }) },
      "@/i18n/runtime": { translate: translateTest("en") },
      "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
      "@xyflow/react": {
        Background: "Background",
        BackgroundVariant: { Dots: "dots" },
        Controls: "Controls",
        Handle: "Handle",
        Position: { Top: "top", Bottom: "bottom" },
        ReactFlow: "ReactFlow",
        ReactFlowProvider: "ReactFlowProvider",
        useReactFlow: () => ({ fitView: () => fitViewCalls++ }),
        useNodesState: (init) => [init, () => undefined, () => undefined],
        useEdgesState: (init) => [init, () => undefined, () => undefined],
      },
      "@xyflow/react/dist/style.css": {},
      "lucide-react": new Proxy({}, { get: (_t, key) => String(key) }),
    },
  });
  ctrlHelpers.begin();
  const innerTree1 = ctrlUi.AssetCoverageGraph(baseProps);
  const fitNode1 = walk(innerTree1).find(
    (n) => typeof n.type === "function" && n.type.name === "ViewportFitController",
  );
  fitNode1.type(fitNode1.props);
  ctrlHelpers.drain();
  assert.equal(fitViewCalls, 1, "initial non-empty load fits viewport once");

  // Refresh with updated coverage states: ReactFlow stays mounted and fitView is NOT called again!
  const s2 = [
    makeSummary(1, { state: "covered", covered_count: 8, untested_count: 0 }),
    makeSummary(2, { state: "partial", covered_count: 2, untested_count: 6 }),
  ];
  ctrlHelpers.begin();
  const innerTree2 = ctrlUi.AssetCoverageGraph({
    ...baseProps,
    stateTotals: computeStateTotals(s2),
    loadedByState: groupAssetsByState(s2),
  });
  const fitNode2 = walk(innerTree2).find(
    (n) => typeof n.type === "function" && n.type.name === "ViewportFitController",
  );
  fitNode2.type(fitNode2.props);
  ctrlHelpers.drain();
  assert.equal(fitViewCalls, 1, "coverage refresh must preserve user viewport without calling fitView again");
});

test("CoverageGraphTab uses independent loading, explicit loading/error fallback without blanking, and keeps classic flag-off path intact", async () => {
  const flush = () => new Promise((resolve) => setImmediate(resolve));

  function makeTab(apiImpl) {
    const helpers = makeReact();
    const tabMod = loadComponent("../app/(main)/function/tasks/detail/_tabs/coverage-graph-tab.tsx", {
      react: helpers.react,
      extra: {
        "@/lib/asset-coverage-graph": assetCoverageModule,
        "@/lib/domain-coverage": domainCoverageModule,
        "@/components/asset-coverage-graph": {
          AssetCoverageGraph: "AssetCoverageGraph",
          AssetDomainBreakdown: "AssetDomainBreakdown",
          COVERAGE_STATE_META: {},
          formatAssetStateBadgeLabel: () => "Covered",
        },
        "./domain-coverage-panel": { DomainCoveragePanel: "DomainCoveragePanel" },
        "@/lib/api": { api: apiImpl },
        "@/i18n": { useI18n: () => ({ t: translateTest("en"), locale: "en" }) },
        "@/i18n/runtime": { translate: translateTest("en") },
        "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
        "lucide-react": new Proxy({}, { get: (_t, key) => String(key) }),
      },
    });
    return { helpers, tabMod };
  }

  // 1. Flag OFF: zero calls to taskCoverageAssets or taskCoverageAssetDetail; classic graph only.
  let assetsCalls = 0;
  let detailCalls = 0;
  const off = makeTab({
    taskCoverageGraph: async () => ({ nodes: [makeNode(1)], edges: [] }),
    taskCoverageAssets: async () => {
      assetsCalls++;
      return { enabled: true, total_assets: 0, state_totals: [], assets: [], total: 0, has_more: false };
    },
    taskCoverageAssetDetail: async () => {
      detailCalls++;
      return { enabled: true, in_scope: true, asset_id: 1, domains: [] };
    },
    taskAssetRefs: async () => ({ intents: [], facts: [], findings: [] }),
  });
  off.helpers.begin();
  const offTree = off.tabMod.CoverageGraphTab({ taskId: "10", coverageEnabled: true, domainCoverageEnabled: false });
  assert.equal(
    walk(offTree).some((n) => n.type === "DomainCoveragePanel"),
    false,
  );
  const offInner = walk(offTree).find((n) => typeof n.type === "function");
  off.helpers.begin();
  const offInnerTree = offInner.type(offInner.props);
  off.helpers.drain();
  await flush();
  assert.equal(
    walk(offInnerTree).some((n) => n.type === "AssetCoverageGraph"),
    false,
  );
  assert.equal(assetsCalls, 0);
  assert.equal(detailCalls, 0);

  // 2. Flag ON: initial state is explicit "loading" (NOT optimistic "ready"), and a failed coverage request
  // keeps graphNodes visible with coverageStatus="error" instead of blanking the whole graph!
  let resolveAssets;
  let rejectAssets;
  const errCase = makeTab({
    taskCoverageGraph: async () => ({ nodes: [makeNode(1), makeNode(2)], edges: [{ src: "a:2", dst: "a:1" }] }),
    taskCoverageAssets: () =>
      new Promise((res, rej) => {
        assetsCalls++;
        resolveAssets = res;
        rejectAssets = rej;
      }),
    taskCoverageAssetDetail: async () => ({ enabled: false, in_scope: false, asset_id: 1, domains: [] }),
    taskAssetRefs: async () => ({ intents: [], facts: [], findings: [] }),
  });
  errCase.helpers.begin();
  const onTree = errCase.tabMod.CoverageGraphTab({ taskId: "10", coverageEnabled: true, domainCoverageEnabled: true });
  const onInner = walk(onTree).find((n) => typeof n.type === "function");

  // Render 1 (before promises settle): status must be "loading", never "ready".
  errCase.helpers.begin();
  const r1 = onInner.type(onInner.props);
  errCase.helpers.drain();
  const g1 = walk(r1).find((n) => n.type === "AssetCoverageGraph");
  assert.ok(g1);
  assert.equal(g1.props.coverageStatus, "loading");
  assert.equal(assetsCalls, 1, "single bounded initial request instead of 20-request waterfall");

  // Now coverage endpoint fails while graph topology succeeded!
  rejectAssets(new Error("HTTP 500"));
  await flush();
  errCase.helpers.begin();
  const r2 = onInner.type(onInner.props);
  const g2 = walk(r2).find((n) => n.type === "AssetCoverageGraph");
  assert.ok(g2);
  assert.equal(g2.props.coverageStatus, "error");
  assert.equal(g2.props.graphNodes.length, 2, "failed coverage request must NOT blank the graph");
  assert.match(g2.props.coverageError, /500/);

  // 3. Server-disabled response (enabled:false) cleanly falls back to classic G6 graph.
  const srvOff = makeTab({
    taskCoverageGraph: async () => ({ nodes: [makeNode(1)], edges: [] }),
    taskCoverageAssets: async () => ({
      enabled: false,
      total_assets: 0,
      state_totals: [],
      assets: [],
      total: 0,
      has_more: false,
    }),
    taskAssetRefs: async () => ({ intents: [], facts: [], findings: [] }),
  });
  srvOff.helpers.begin();
  const srvTree = srvOff.tabMod.CoverageGraphTab({ taskId: "11", coverageEnabled: true, domainCoverageEnabled: true });
  const srvInner = walk(srvTree).find((n) => typeof n.type === "function");
  srvOff.helpers.begin();
  srvInner.type(srvInner.props);
  srvOff.helpers.drain();
  await flush();
  srvOff.helpers.begin();
  const srvAfter = srvInner.type(srvInner.props);
  assert.equal(
    walk(srvAfter).some((n) => n.type === "AssetCoverageGraph"),
    false,
    "server enabled:false must fall back to classic graph",
  );
  void resolveAssets;
});

test("loading and error fallback layouts place all in-scope nodes in neutral unknown container without mislabeling as untested", () => {
  const nodes = Array.from({ length: 30 }, (_, idx) => makeNode(idx + 1));
  const errLayout = buildCoverageGroupLayout({
    graphNodes: nodes,
    graphEdges: [{ src: "a:2", dst: "a:1" }],
    coverageStatus: "error",
    stateTotals: [],
    loadedByState: emptyLoadedByState(),
    unknownVisibleLimit: DEFAULT_GROUP_PAGE_SIZE,
  });
  assert.equal(errLayout.groups.length, 1);
  assert.equal(errLayout.groups[0].kind, "unknown");
  assert.equal(errLayout.groups[0].unknownStatus, "error");
  assert.equal(errLayout.groups[0].assetCount, 30);
  const pager = errLayout.items.find((it) => it.kind === "pager");
  assert.ok(pager?.isUnknown && pager.remainingCount === 6);

  const { ui, helpers } = mountAssetCoverageComponent();
  helpers.begin();
  const errCard = ui.AssetCoverageNode({
    data: {
      node: nodes[0],
      summary: null,
      coverageStatus: "error",
      kindLabel: "Endpoint",
      iconBg: "bg-rose-500",
      Icon: "Link2",
    },
  });
  const cardEl = walk(errCard).find((n) => n.props?.["data-asset-node"] === "1");
  assert.equal(cardEl.props["data-coverage-state"], "unknown");
  assert.match(textOf(cardEl), /Unknown/);
  assert.doesNotMatch(textOf(cardEl), /Untested|Covered/);

  // Refresh failure while retaining prior coverage data must place newly discovered unmatched in-scope
  // nodes into the neutral unknown group instead of mislabeling them as out-of-scope context.
  const staleNodes = [makeNode(1), makeNode(2)];
  const priorSummaries = [makeSummary(1, { state: "covered", covered_count: 8, untested_count: 0 })];
  const staleLayout = buildCoverageGroupLayout({
    graphNodes: staleNodes,
    graphEdges: [],
    coverageStatus: "ready",
    coverageStale: true,
    stateTotals: computeStateTotals(priorSummaries),
    loadedByState: groupAssetsByState(priorSummaries),
    stateHasMore: {},
  });
  const staleItem2 = staleLayout.items.find((it) => it.kind === "asset" && it.id === "a:2");
  assert.ok(staleItem2);
  assert.equal(staleItem2.parentGroupId, "group:unknown");
  assert.equal(staleItem2.coverageStatus, "error");
});

test("every dcGraph* i18n key in app.ts is referenced in source code (no unused keys)", () => {
  const sources = [
    readFileSync(new URL("../components/asset-coverage-graph.tsx", import.meta.url), "utf8"),
    readFileSync(new URL("../app/(main)/function/tasks/detail/_tabs/coverage-graph-tab.tsx", import.meta.url), "utf8"),
  ].join("\n");
  const graphKeys = Object.keys(appMessages.en).filter((k) => k.startsWith("dcGraph"));
  assert.ok(graphKeys.length > 0);
  for (const key of graphKeys) {
    assert.ok(sources.includes(`app.${key}`), `unused i18n key: app.${key}`);
    assert.ok(typeof appMessages.zh[key] === "string" && appMessages.zh[key].length > 0, `missing zh key: ${key}`);
  }
});
