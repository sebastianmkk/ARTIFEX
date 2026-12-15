import ts from "typescript";

import * as appMessages from "../i18n/messages/app.ts";
import * as assetCoverageModule from "./asset-coverage-graph.ts";
import {
  ASSET_COVERAGE_STATE_ORDER,
  buildAssetCoverageRollups,
  buildAssetRefRelationshipMap,
  buildCoverageGroupLayout,
  deriveAssetCoverageState,
  fetchAllDomainCoverageInputs,
  formatAssetCoverageCompactSummary,
  isRetryBlocked,
} from "./asset-coverage-graph.ts";
import * as domainCoverageModule from "./domain-coverage.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const NOW = Date.parse("2026-12-15T12:00:00Z");

function makeNode(id, overrides = {}) {
  return {
    key: `a:${id}`,
    kind: "endpoint",
    label: `https://app.example.com/path-${id}`,
    tested: false,
    in_scope: true,
    asset_id: id,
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

function makeGap(overrides = {}) {
  return {
    asset_id: 101,
    type: "endpoint",
    label: "https://app.example.com/login",
    domain: "xss",
    status: "untested",
    ...overrides,
  };
}

test("deriveAssetCoverageState enforces strict precedence: in_flight > blocked > partial > covered > not_applicable > untested", () => {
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
      totalApplicable: 4,
      denominator: 4,
      coveredCount: 1,
      partialCount: 1,
      blockedCount: 1,
      approvedNACount: 0,
      inFlightCount: 1,
    }),
    "in_flight",
  );

  assert.equal(
    deriveAssetCoverageState({
      totalApplicable: 4,
      denominator: 4,
      coveredCount: 2,
      partialCount: 1,
      blockedCount: 1,
      approvedNACount: 0,
      inFlightCount: 0,
    }),
    "blocked",
  );

  assert.equal(
    deriveAssetCoverageState({
      totalApplicable: 3,
      denominator: 3,
      coveredCount: 0,
      partialCount: 1,
      blockedCount: 0,
      approvedNACount: 0,
      inFlightCount: 0,
    }),
    "partial",
  );

  assert.equal(
    deriveAssetCoverageState({
      totalApplicable: 3,
      denominator: 3,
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
      totalApplicable: 3,
      denominator: 2,
      coveredCount: 2,
      partialCount: 0,
      blockedCount: 0,
      approvedNACount: 1,
      inFlightCount: 0,
    }),
    "covered",
  );

  assert.equal(
    deriveAssetCoverageState({
      totalApplicable: 2,
      denominator: 0,
      coveredCount: 0,
      partialCount: 0,
      blockedCount: 0,
      approvedNACount: 2,
      inFlightCount: 0,
    }),
    "not_applicable",
  );

  assert.equal(
    deriveAssetCoverageState({
      totalApplicable: 2,
      denominator: 2,
      coveredCount: 0,
      partialCount: 0,
      blockedCount: 0,
      approvedNACount: 0,
      inFlightCount: 0,
    }),
    "untested",
  );
});

test("isRetryBlocked classifies past retry_after/blocked_until timestamps as retryable", () => {
  assert.equal(isRetryBlocked("2026-12-15T11:59:59Z", undefined, NOW), true);
  assert.equal(isRetryBlocked("2026-12-15T12:00:00Z", undefined, NOW), true);
  assert.equal(isRetryBlocked("2026-12-15T12:05:00Z", undefined, NOW), false);
  assert.equal(isRetryBlocked(undefined, "2026-12-15T11:30:00Z", NOW), true);
  assert.equal(isRetryBlocked("not-a-date", undefined, NOW), false);
  assert.equal(isRetryBlocked(undefined, undefined, NOW), false);
});

test("N/A denominator rules exclude only approved N/A and keep pending N/A as untested", () => {
  const nodes = [makeNode(101), makeNode(102), makeNode(103)];
  const claims = [
    // Asset 101: 1 covered + 1 approved N/A + 1 pending N/A -> denominator = 2, covered = 1 => partial
    makeClaim({ id: 1, asset_id: 101, domain: "authentication", status: "covered", outcome: "no_issue" }),
    makeClaim({
      id: 2,
      asset_id: 101,
      domain: "file_deserialization",
      status: "not_applicable",
      approval_state: "approved",
      approved_by: "ARTIFEX",
      reason: "no upload surface",
    }),
    makeClaim({
      id: 3,
      asset_id: 101,
      domain: "ssrf",
      status: "not_applicable",
      approval_state: "pending",
      reason: "proposed N/A awaiting approval",
      evidence_node_id: 401,
    }),
    // Asset 102: all approved N/A -> denominator = 0 => not_applicable
    makeClaim({
      id: 4,
      asset_id: 102,
      domain: "exposure",
      status: "not_applicable",
      approval_state: "approved",
      approved_by: "ARTIFEX",
    }),
    makeClaim({
      id: 5,
      asset_id: 102,
      domain: "service_surface",
      status: "not_applicable",
      approval_state: "approved",
      approved_by: "ARTIFEX",
    }),
    // Asset 103: only pending N/A -> denominator = 1, untested = 1 => untested (never N/A)
    makeClaim({
      id: 6,
      asset_id: 103,
      domain: "exposure",
      status: "not_applicable",
      approval_state: "pending",
      reason: "awaiting review",
    }),
  ];
  const gaps = [
    makeGap({
      asset_id: 101,
      domain: "ssrf",
      status: "untested",
      pending_na_approval: true,
      pending_na_claim_id: 3,
      pending_na_evidence_node_id: 401,
    }),
    makeGap({
      asset_id: 103,
      domain: "exposure",
      status: "untested",
      pending_na_approval: true,
      pending_na_claim_id: 6,
    }),
  ];

  const rollups = buildAssetCoverageRollups({ nodes, claims, gaps, enabled: true, nowMs: NOW });

  const r101 = rollups.get(101);
  assert.equal(r101.state, "partial");
  assert.equal(r101.totalApplicable, 3);
  assert.equal(r101.approvedNACount, 1);
  assert.equal(r101.pendingNACount, 1);
  assert.equal(r101.denominator, 2);
  assert.equal(r101.coveredCount, 1);
  assert.equal(r101.untestedCount, 1);
  assert.equal(formatAssetCoverageCompactSummary(r101), "1/2 · 1 N/A");
  assert.equal(r101.domains.find((d) => d.domain === "ssrf").effectiveStatus, "pending_na");

  const r102 = rollups.get(102);
  assert.equal(r102.state, "not_applicable");
  assert.equal(r102.denominator, 0);
  assert.equal(r102.approvedNACount, 2);
  assert.equal(formatAssetCoverageCompactSummary(r102), "0/0 · 2 N/A");

  const r103 = rollups.get(103);
  assert.equal(r103.state, "untested");
  assert.equal(r103.denominator, 1);
  assert.equal(r103.pendingNACount, 1);
  assert.equal(formatAssetCoverageCompactSummary(r103), "0/1");
});

test("buildAssetCoverageRollups returns empty map when feature flag is off and ignores out-of-scope nodes", () => {
  const nodes = [
    { key: "c:1", kind: "company", label: "Acme", tested: false, in_scope: false, company_id: 1 },
    makeNode(101),
  ];
  const off = buildAssetCoverageRollups({
    nodes,
    claims: [makeClaim({ asset_id: 101 })],
    gaps: [makeGap({ asset_id: 101 })],
    enabled: false,
    nowMs: NOW,
  });
  assert.equal(off.size, 0);

  const on = buildAssetCoverageRollups({
    nodes,
    claims: [makeClaim({ asset_id: 101 })],
    gaps: [],
    enabled: true,
    nowMs: NOW,
  });
  assert.equal(on.size, 1);
  assert.equal(on.has(101), true);
});

test("buildAssetCoverageRollups handles multiple assets, multiple domains, inherited covered precedence, retryable blocked, and in-flight reservations", () => {
  const nodes = [
    makeNode(1, { kind: "service", label: "https://api.example.com" }),
    makeNode(2, { kind: "endpoint", label: "https://api.example.com/login" }),
    makeNode(3, { kind: "endpoint", label: "https://api.example.com/upload" }),
    makeNode(4, { kind: "subdomain", label: "static.example.com" }),
  ];
  const claims = [
    // Asset 1: inherited covered wins over local partial on authentication; xss is covered -> fully covered
    makeClaim({
      id: 11,
      task_id: 5,
      inherited: true,
      source_task_id: 5,
      asset_id: 1,
      domain: "authentication",
      status: "covered",
      outcome: "finding",
      intent_id: 50,
      intent_summary: "Check OAuth bypass",
      evidence_node_id: 500,
      evidence_kind: "finding",
      evidence_summary: "JWT alg none accepted",
    }),
    makeClaim({
      id: 12,
      asset_id: 1,
      domain: "authentication",
      status: "partial",
    }),
    makeClaim({
      id: 13,
      asset_id: 1,
      domain: "xss",
      status: "covered",
      outcome: "no_issue",
      intent_id: 51,
      evidence_node_id: 501,
      evidence_kind: "fact",
      evidence_summary: "HTML entities escaped",
    }),
    // Asset 2: covered authentication + in-flight injection -> in_flight
    makeClaim({ id: 21, asset_id: 2, domain: "authentication", status: "covered", outcome: "no_issue" }),
    // Asset 3: retryable blocked file_deserialization + partial business_logic -> blocked (with hasRetryableBlocked)
    makeClaim({
      id: 31,
      asset_id: 3,
      domain: "file_deserialization",
      status: "blocked",
      reason: "WAF 429 cooldown",
      blocked_until: "2026-12-15T11:50:00Z",
      retry_after: "2026-12-15T11:50:00Z",
      intent_id: 60,
    }),
    makeClaim({ id: 32, asset_id: 3, domain: "business_logic", status: "partial", reason: "need second role" }),
  ];
  const gaps = [
    makeGap({
      asset_id: 2,
      domain: "injection",
      status: "untested",
      in_flight: true,
      reserved: true,
      reserved_intent_id: 88,
      reserved_intent_summary: "Test SQLi on login username",
      reserved_intent_state: "running",
    }),
    makeGap({
      asset_id: 3,
      domain: "file_deserialization",
      status: "blocked",
      blocked_until: "2026-12-15T11:50:00Z",
      retry_after: "2026-12-15T11:50:00Z",
      reason: "WAF 429 cooldown",
    }),
    makeGap({ asset_id: 3, domain: "business_logic", status: "partial", reason: "need second role" }),
    makeGap({ asset_id: 4, domain: "exposure", status: "untested" }),
    makeGap({ asset_id: 4, domain: "service_surface", status: "untested" }),
  ];

  const rollups = buildAssetCoverageRollups({ nodes, claims, gaps, enabled: true, nowMs: NOW });

  assert.equal(rollups.get(1).state, "covered");
  assert.equal(rollups.get(1).coveredCount, 2);
  assert.equal(rollups.get(1).denominator, 2);
  assert.equal(rollups.get(1).findingCount, 1);

  assert.equal(rollups.get(2).state, "in_flight");
  assert.equal(rollups.get(2).inFlightCount, 1);
  assert.deepEqual(rollups.get(2).intentIds, [88]);

  assert.equal(rollups.get(3).state, "blocked");
  assert.equal(rollups.get(3).hasRetryableBlocked, true);
  assert.equal(rollups.get(3).retryBlockedCount, 1);
  assert.equal(rollups.get(3).domains[0].effectiveStatus, "retry_blocked");

  assert.equal(rollups.get(4).state, "untested");
  assert.equal(rollups.get(4).denominator, 2);
  assert.equal(rollups.get(4).summaryText, "0/2");
});

test("relationship labels connect domains to claims, intents, and facts/findings/evidence without inventing links", () => {
  const nodes = [makeNode(101)];
  const claims = [
    makeClaim({
      id: 70,
      asset_id: 101,
      domain: "authentication",
      status: "covered",
      outcome: "finding",
      intent_id: 801,
      intent_summary: "Verify JWT signature validation",
      evidence_node_id: 901,
      evidence_kind: "finding",
      evidence_summary: "Forged JWT accepted by /admin",
    }),
    makeClaim({
      id: 71,
      asset_id: 101,
      domain: "exposure",
      status: "covered",
      outcome: "no_issue",
      intent_id: 802,
      evidence_node_id: 902,
      evidence_kind: "fact",
      evidence_summary: "No debug endpoints exposed",
    }),
  ];
  const gaps = [
    makeGap({
      asset_id: 101,
      domain: "xss",
      status: "untested",
      in_flight: true,
      reserved: true,
      reserved_intent_id: 803,
      reserved_intent_summary: "Probe reflected XSS in search q",
      reserved_intent_state: "running",
    }),
  ];

  const rollups = buildAssetCoverageRollups({ nodes, claims, gaps, enabled: true, nowMs: NOW });
  const r = rollups.get(101);

  const auth = r.domains.find((d) => d.domain === "authentication");
  assert.deepEqual(
    auth.relationships.map((rel) => `${rel.role}:#${rel.id}`),
    ["claim:#70", "claim_intent:#801", "evidence_finding:#901"],
  );
  assert.match(auth.relationships[0].label, /Claim #70/);
  assert.match(auth.relationships[1].label, /Intent #801/);
  assert.match(auth.relationships[2].label, /Finding #901/);

  const xss = r.domains.find((d) => d.domain === "xss");
  assert.deepEqual(
    xss.relationships.map((rel) => `${rel.role}:#${rel.id}`),
    ["reserved_intent:#803"],
  );
  assert.match(xss.relationships[0].label, /Intent #803/);

  const refs = {
    intents: [
      { id: 801, kind: "intent", state: "done", summary: "Verify JWT signature validation" },
      { id: 803, kind: "intent", state: "running", summary: "Probe reflected XSS in search q" },
      { id: 899, kind: "intent", state: "done", summary: "General recon" },
    ],
    facts: [{ id: 902, kind: "fact", state: "active", summary: "No debug endpoints exposed" }],
    findings: [{ id: 901, kind: "finding", state: "confirmed", summary: "Forged JWT accepted by /admin" }],
  };

  const refMap = buildAssetRefRelationshipMap(r, refs);
  assert.equal(refMap.intentLinks[801][0].relation, "covers");
  assert.equal(refMap.intentLinks[801][0].domainLabel, "Authentication");
  assert.equal(refMap.intentLinks[801][0].claimId, 70);
  assert.equal(refMap.intentLinks[803][0].relation, "reserves");
  assert.equal(refMap.intentLinks[803][0].domainLabel, "XSS");
  assert.equal(refMap.intentLinks[899], undefined);
  assert.equal(refMap.factLinks[902][0].relation, "evidence_for");
  assert.equal(refMap.findingLinks[901][0].relation, "evidence_for");
});

test("fetchAllDomainCoverageInputs skips API calls when flag is off and honors server enabled=false", async () => {
  let calls = 0;
  const fakeApi = {
    taskCoverageClaims: async () => {
      calls++;
      return { enabled: true, claims: [], total: 0, page: 1, page_size: 100, has_more: false };
    },
    taskCoverageGaps: async () => {
      calls++;
      return { enabled: true, gaps: [], total: 0, page: 1, page_size: 100, has_more: false };
    },
  };

  const offRes = await fetchAllDomainCoverageInputs("10", fakeApi, {
    coverageEnabled: true,
    domainCoverageEnabled: false,
  });
  assert.equal(offRes.enabled, false);
  assert.equal(calls, 0);

  const serverOffApi = {
    taskCoverageClaims: async () => ({
      enabled: false,
      claims: [],
      total: 0,
      page: 1,
      page_size: 100,
      has_more: false,
    }),
    taskCoverageGaps: async () => ({ enabled: false, gaps: [], total: 0, page: 1, page_size: 100, has_more: false }),
  };
  const serverOff = await fetchAllDomainCoverageInputs("10", serverOffApi, {
    coverageEnabled: true,
    domainCoverageEnabled: true,
  });
  assert.equal(serverOff.enabled, false);
  assert.deepEqual(serverOff.claims, []);
  assert.deepEqual(serverOff.gaps, []);
});

test("buildCoverageGroupLayout puts assets into non-overlapping coverage-state group containers and preserves only existing edges", () => {
  const company = { key: "c:1", kind: "company", label: "Acme", tested: false, in_scope: false, company_id: 1 };
  const a1 = makeNode(1, { kind: "service", label: "https://api.example.com" });
  const a2 = makeNode(2, { kind: "endpoint", label: "https://api.example.com/login" });
  const renderNodes = [
    { fold: false, key: company.key, kind: company.kind, node: company },
    { fold: false, key: a1.key, kind: a1.kind, node: a1 },
    { fold: false, key: a2.key, kind: a2.kind, node: a2 },
  ];
  const renderEdges = [
    { src: "a:1", dst: "c:1" },
    { src: "a:2", dst: "a:1" },
  ];
  const rollups = buildAssetCoverageRollups({
    nodes: [company, a1, a2],
    claims: [makeClaim({ asset_id: 1, domain: "exposure", status: "covered" })],
    gaps: [makeGap({ asset_id: 2, domain: "xss", status: "untested" })],
    enabled: true,
    nowMs: NOW,
  });

  const layout = buildCoverageGroupLayout(renderNodes, renderEdges, rollups);
  const groups = layout.groups;
  assert.deepEqual(
    groups.map((g) => g.state),
    ["covered", "untested"],
  );
  // Out-of-scope company node stays outside coverage groups.
  const companyItem = layout.items.find((it) => it.id === "c:1");
  assert.equal(companyItem.parentGroupId, null);
  const a1Item = layout.items.find((it) => it.id === "a:1");
  const a2Item = layout.items.find((it) => it.id === "a:2");
  assert.equal(a1Item.parentGroupId, "group:covered");
  assert.equal(a2Item.parentGroupId, "group:untested");
  // Group containers must not overlap.
  const [g0, g1] = groups;
  const overlaps =
    g0.x < g1.x + g1.width && g1.x < g0.x + g0.width && g0.y < g1.y + g1.height && g1.y < g0.y + g0.height;
  assert.equal(overlaps, false);
  // Exact existing edges only — zero invented edges.
  assert.deepEqual(layout.edges, renderEdges);
});

// ---- Cycle 2: React component & tab integration tests ----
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

function translateTest(key, vars) {
  if (key.startsWith("app.")) {
    const raw = appMessages.en[key.slice(4)] ?? key;
    if (!vars) return raw;
    return raw.replace(/\{(\w+)\}/g, (_m, k) => (k in vars ? String(vars[k]) : `{${k}}`));
  }
  return key;
}

function mountAssetCoverageComponent() {
  const helpers = makeReact();
  const extra = {
    "@/lib/asset-coverage-graph": assetCoverageModule,
    "@/lib/domain-coverage": domainCoverageModule,
    "@/i18n": { useI18n: () => ({ t: translateTest, locale: "en" }) },
    "@/i18n/runtime": { translate: translateTest },
    "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
    "@xyflow/react": {
      Background: "Background",
      BackgroundVariant: { Dots: "dots" },
      Controls: "Controls",
      Handle: "Handle",
      Position: { Top: "top", Bottom: "bottom", Left: "left", Right: "right" },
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
    },
    "@xyflow/react/dist/style.css": {},
    "lucide-react": new Proxy({}, { get: (_t, key) => String(key) }),
  };
  const ui = loadComponent("../components/asset-coverage-graph.tsx", {
    react: helpers.react,
    extra,
  });
  return { ui, helpers };
}

test("CoverageGroupNode renders a large rounded thick-bordered container with dark-mode support", () => {
  const { ui, helpers } = mountAssetCoverageComponent();
  helpers.begin();
  const tree = ui.CoverageGroupNode({
    data: {
      group: {
        id: "group:covered",
        state: "covered",
        x: 0,
        y: 0,
        width: 620,
        height: 300,
        assetCount: 2,
        coveredSum: 4,
        denominatorSum: 4,
        approvedNASum: 1,
        inFlightSum: 0,
        retryBlockedSum: 0,
      },
    },
  });
  const container = walk(tree).find((n) => n.props?.["data-coverage-group"] === "covered");
  assert.ok(container, "coverage group container renders");
  assert.match(container.props.className, /rounded-3xl/);
  assert.match(container.props.className, /border-\[4px\]/);
  assert.match(container.props.className, /border-emerald-500/);
  assert.match(container.props.className, /dark:border-emerald-400/);
  const text = textOf(container);
  assert.match(text, /Covered/);
  assert.match(text, /2 assets/);
  assert.match(text, /4\/4/);
});

test("AssetCoverageNode shows state border, compact summary, relationship cue, and capped domain badges", () => {
  const { ui, helpers } = mountAssetCoverageComponent();
  const node = makeNode(101, { kind: "endpoint", label: "https://api.example.com/v1/orders" });
  const claims = [
    makeClaim({
      id: 1,
      asset_id: 101,
      domain: "authentication",
      status: "covered",
      outcome: "finding",
      intent_id: 50,
      evidence_node_id: 90,
      evidence_kind: "finding",
    }),
    makeClaim({ id: 2, asset_id: 101, domain: "access_control", status: "partial", intent_id: 51 }),
    makeClaim({
      id: 3,
      asset_id: 101,
      domain: "file_deserialization",
      status: "not_applicable",
      approval_state: "approved",
      approved_by: "ARTIFEX",
    }),
  ];
  const gaps = [
    makeGap({ asset_id: 101, domain: "access_control", status: "partial" }),
    makeGap({ asset_id: 101, domain: "xss", status: "untested" }),
    makeGap({ asset_id: 101, domain: "injection", status: "untested" }),
    makeGap({ asset_id: 101, domain: "ssrf", status: "untested" }),
  ];
  const rollup = buildAssetCoverageRollups({ nodes: [node], claims, gaps, enabled: true, nowMs: NOW }).get(101);

  helpers.begin();
  const tree = ui.AssetCoverageNode({
    data: { node, rollup, kindLabel: "Endpoint", iconBg: "bg-rose-500", Icon: "Link2" },
    selected: false,
  });
  const card = walk(tree).find((n) => n.props?.["data-asset-node"] === "101");
  assert.ok(card);
  assert.equal(card.props["data-coverage-state"], "partial");
  assert.match(card.props.className, /border-2/);
  assert.match(card.props.className, /border-amber-500/);
  assert.match(card.props.className, /dark:border-amber-400/);

  const summary = walk(tree).find((n) => n.props?.["data-coverage-summary"] === "true");
  assert.match(textOf(summary), /1\/5 · 1 N\/A/);

  const badges = walk(tree).filter((n) => n.props?.["data-domain-badge"]);
  assert.equal(badges.length, assetCoverageModule.MAX_CARD_DOMAIN_BADGES);
  assert.match(textOf(card), /\+2 more/);
});

test("AssetCoverageGraph places group nodes before child asset nodes, renders 6-state legend, and preserves exact edges", () => {
  const { ui, helpers } = mountAssetCoverageComponent();
  const a1 = makeNode(1, { kind: "service", label: "https://api.example.com" });
  const a2 = makeNode(2, { kind: "endpoint", label: "https://api.example.com/login" });
  const renderNodes = [
    { fold: false, key: a1.key, kind: a1.kind, node: a1 },
    { fold: false, key: a2.key, kind: a2.kind, node: a2 },
  ];
  const renderEdges = [{ src: "a:2", dst: "a:1" }];
  const rollups = buildAssetCoverageRollups({
    nodes: [a1, a2],
    claims: [makeClaim({ asset_id: 1, domain: "exposure", status: "covered" })],
    gaps: [
      makeGap({
        asset_id: 2,
        domain: "xss",
        status: "untested",
        in_flight: true,
        reserved: true,
        reserved_intent_id: 77,
      }),
    ],
    enabled: true,
    nowMs: NOW,
  });

  helpers.begin();
  const tree = ui.AssetCoverageGraph({
    renderNodes,
    renderEdges,
    rollups,
    inScopeCount: 2,
    totalCount: 2,
    loading: false,
    truncated: false,
    onRefresh: () => undefined,
    onSelectAsset: () => undefined,
    onSelectFold: () => undefined,
  });

  const legend = walk(tree).find((n) => n.props?.["data-coverage-legend"] === "true");
  assert.ok(legend, "coverage-state legend renders");
  const legendText = textOf(legend);
  for (const label of [/In-flight/, /Blocked \/ Retry/, /Partial/, /Covered/, /Untested/, /N\/A/]) {
    assert.match(legendText, label);
  }

  const rf = walk(tree).find((n) => n.type === "ReactFlow");
  assert.ok(rf, "ReactFlow graph renders");
  const rfNodes = rf.props.nodes;
  const firstChildIdx = rfNodes.findIndex((n) => n.parentId);
  const lastGroupIdx = rfNodes.reduce((acc, n, i) => (n.type === "coverageGroup" ? i : acc), -1);
  assert.ok(lastGroupIdx >= 0 && firstChildIdx > lastGroupIdx, "all parent group nodes precede their child nodes");
  assert.equal(rf.props.edges.length, 1);
  assert.equal(rf.props.edges[0].id, "a:2->a:1");
});

test("AssetDomainBreakdown renders per-domain statuses and explicit claim/intent/evidence relationships, and omits when flag off", () => {
  const { ui, helpers } = mountAssetCoverageComponent();
  const node = makeNode(101);
  const claims = [
    makeClaim({
      id: 70,
      asset_id: 101,
      domain: "authentication",
      status: "covered",
      outcome: "finding",
      intent_id: 801,
      intent_summary: "Verify JWT signature validation",
      evidence_node_id: 901,
      evidence_kind: "finding",
      evidence_summary: "Forged JWT accepted",
      method: "Tampered alg=none token",
    }),
  ];
  const gaps = [
    makeGap({
      asset_id: 101,
      domain: "xss",
      status: "untested",
      in_flight: true,
      reserved: true,
      reserved_intent_id: 803,
      reserved_intent_summary: "Probe reflected XSS",
      reserved_intent_state: "running",
    }),
  ];
  const rollup = buildAssetCoverageRollups({ nodes: [node], claims, gaps, enabled: true, nowMs: NOW }).get(101);
  const refs = {
    intents: [
      { id: 801, kind: "intent", state: "done", summary: "Verify JWT signature validation" },
      { id: 803, kind: "intent", state: "running", summary: "Probe reflected XSS" },
    ],
    facts: [],
    findings: [{ id: 901, kind: "finding", state: "confirmed", summary: "Forged JWT accepted" }],
  };

  helpers.begin();
  const offTree = ui.AssetDomainBreakdown({ enabled: false, rollup, refs });
  assert.equal(offTree, null, "flag-off omits domain breakdown");

  helpers.begin();
  const onTree = ui.AssetDomainBreakdown({ enabled: true, rollup, refs });
  const section = walk(onTree).find((n) => n.props?.["data-asset-domain-breakdown"] === "true");
  assert.ok(section);
  const text = textOf(section);
  assert.match(text, /Authentication/);
  assert.match(text, /XSS/);
  assert.match(text, /Claim #70/);
  assert.match(text, /Intent #801/);
  assert.match(text, /Finding #901/);
  assert.match(text, /Intent #803/);
  assert.match(text, /Tampered alg=none token/);
});

test("CoverageGraphTab respects feature flags and keeps DomainCoveragePanel behavior unchanged", () => {
  const helpers = makeReact();
  let claimsCalls = 0;
  let gapsCalls = 0;
  const tabMod = loadComponent("../app/(main)/function/tasks/detail/_tabs/coverage-graph-tab.tsx", {
    react: helpers.react,
    extra: {
      "@/lib/asset-coverage-graph": assetCoverageModule,
      "@/lib/domain-coverage": domainCoverageModule,
      "@/components/asset-coverage-graph": {
        AssetCoverageGraph: "AssetCoverageGraph",
        AssetDomainBreakdown: "AssetDomainBreakdown",
        COVERAGE_STATE_META: {},
      },
      "./domain-coverage-panel": { DomainCoveragePanel: "DomainCoveragePanel" },
      "@/lib/api": {
        api: {
          taskCoverageGraph: async () => ({ nodes: [], edges: [] }),
          taskCoverageClaims: async () => {
            claimsCalls++;
            return { enabled: true, claims: [], total: 0, page: 1, page_size: 100, has_more: false };
          },
          taskCoverageGaps: async () => {
            gapsCalls++;
            return { enabled: true, gaps: [], total: 0, page: 1, page_size: 100, has_more: false };
          },
          taskAssetRefs: async () => ({ intents: [], facts: [], findings: [] }),
        },
      },
      "@/i18n": { useI18n: () => ({ t: translateTest, locale: "en" }) },
      "@/i18n/runtime": { translate: translateTest },
      "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
      "lucide-react": new Proxy({}, { get: (_t, key) => String(key) }),
    },
  });

  // Flag OFF: no DomainCoveragePanel, no AssetCoverageGraph, no claims/gaps requests.
  helpers.begin();
  const offTree = tabMod.CoverageGraphTab({
    taskId: "10",
    coverageEnabled: true,
    domainCoverageEnabled: false,
  });
  assert.equal(
    walk(offTree).some((n) => n.type === "DomainCoveragePanel"),
    false,
  );
  const offInner = walk(offTree).find((n) => typeof n.type === "function");
  assert.ok(offInner);
  helpers.begin();
  const offInnerTree = offInner.type(offInner.props);
  helpers.drain();
  assert.equal(
    walk(offInnerTree).some((n) => n.type === "AssetCoverageGraph"),
    false,
  );
  assert.equal(claimsCalls, 0);
  assert.equal(gapsCalls, 0);

  // Flag ON: renders DomainCoveragePanel alongside AssetCoverageGraph and fetches claims/gaps.
  const helpersOn = makeReact();
  const tabModOn = loadComponent("../app/(main)/function/tasks/detail/_tabs/coverage-graph-tab.tsx", {
    react: helpersOn.react,
    extra: {
      "@/lib/asset-coverage-graph": assetCoverageModule,
      "@/lib/domain-coverage": domainCoverageModule,
      "@/components/asset-coverage-graph": {
        AssetCoverageGraph: "AssetCoverageGraph",
        AssetDomainBreakdown: "AssetDomainBreakdown",
        COVERAGE_STATE_META: {},
      },
      "./domain-coverage-panel": { DomainCoveragePanel: "DomainCoveragePanel" },
      "@/lib/api": {
        api: {
          taskCoverageGraph: async () => ({ nodes: [makeNode(1)], edges: [] }),
          taskCoverageClaims: async () => {
            claimsCalls++;
            return {
              enabled: true,
              claims: [makeClaim({ asset_id: 1 })],
              total: 1,
              page: 1,
              page_size: 100,
              has_more: false,
            };
          },
          taskCoverageGaps: async () => {
            gapsCalls++;
            return { enabled: true, gaps: [], total: 0, page: 1, page_size: 100, has_more: false };
          },
          taskAssetRefs: async () => ({ intents: [], facts: [], findings: [] }),
        },
      },
      "@/i18n": { useI18n: () => ({ t: translateTest, locale: "en" }) },
      "@/i18n/runtime": { translate: translateTest },
      "@/lib/utils": { cn: (...args) => args.filter(Boolean).join(" ") },
      "lucide-react": new Proxy({}, { get: (_t, key) => String(key) }),
    },
  });
  helpersOn.begin();
  const onTree = tabModOn.CoverageGraphTab({
    taskId: "10",
    coverageEnabled: true,
    domainCoverageEnabled: true,
  });
  assert.equal(
    walk(onTree).some((n) => n.type === "DomainCoveragePanel"),
    true,
  );
  const onInner = walk(onTree).find((n) => typeof n.type === "function");
  assert.ok(onInner);
  helpersOn.begin();
  const onInnerTree = onInner.type(onInner.props);
  helpersOn.drain();
  assert.equal(
    walk(onInnerTree).some((n) => n.type === "AssetCoverageGraph"),
    true,
  );
  assert.ok(claimsCalls > 0, "flag-on fetches coverage claims");
});
