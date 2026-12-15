import assert from "node:assert/strict";
import test from "node:test";
import {
  buildCoverageApprovalPayload,
  buildIntentAssetLabelMap,
  COVERAGE_DOMAIN_LABELS,
  canApproveCoverageClaim,
  claimApprovalKind,
  clampCoveragePageSize,
  collectCoverageTargetAssetIds,
  domainCoverageBannerState,
  effectiveDomainDenominator,
  formatCoverageDomainLabel,
  formatCoveragePct,
  hasDomainCoverageInvariant,
  isEffectiveDomainCoverage,
  isValidCoverageApprovalReason,
  parseIntentCoverageTargets,
} from "./domain-coverage.ts";

test("effective domain coverage flag follows coverage_enabled && domain_coverage_enabled", () => {
  assert.equal(isEffectiveDomainCoverage(true, true), true);
  assert.equal(isEffectiveDomainCoverage(true, undefined), true);
  assert.equal(isEffectiveDomainCoverage(undefined, undefined), true);
  assert.equal(isEffectiveDomainCoverage(undefined, true), true);
  assert.equal(isEffectiveDomainCoverage(true, false), false);
  assert.equal(isEffectiveDomainCoverage(false, undefined), false);
  assert.equal(isEffectiveDomainCoverage(false, true), false);
  assert.equal(isEffectiveDomainCoverage(false, false), false);
});

test("zero denominator, all N/A, all blocked, partial, and in-flight-only states format cleanly", () => {
  assert.equal(formatCoveragePct(null), "—");
  assert.equal(formatCoveragePct(Number.NaN), "—");
  assert.equal(formatCoveragePct(0), "0%");
  assert.equal(formatCoveragePct(0.439), "44%");
  assert.equal(formatCoveragePct(1.5), "100%");

  const zeroDenom = {
    enabled: true,
    applicable: 0,
    covered: 0,
    partial: 0,
    untested: 0,
    blocked: 0,
    not_applicable: 0,
    pending_not_applicable: 0,
    in_flight: 0,
    retry_blocked: 0,
    pct: null,
    reason: "no_applicable_pairs",
    by_domain: [],
  };
  assert.equal(effectiveDomainDenominator(zeroDenom), 0);
  assert.equal(domainCoverageBannerState(zeroDenom), "no_applicable_pairs");
  assert.equal(hasDomainCoverageInvariant(zeroDenom), true);

  const allNA = { ...zeroDenom, applicable: 8, not_applicable: 8, reason: "no_applicable_pairs" };
  assert.equal(effectiveDomainDenominator(allNA), 0);
  assert.equal(domainCoverageBannerState(allNA), "no_applicable_pairs");
  assert.equal(hasDomainCoverageInvariant(allNA), true);

  const allBlocked = { ...zeroDenom, applicable: 8, blocked: 8, pct: 0, reason: "no_unreserved_gaps" };
  assert.equal(effectiveDomainDenominator(allBlocked), 8);
  assert.equal(domainCoverageBannerState(allBlocked), "no_unreserved_gaps");
  assert.equal(hasDomainCoverageInvariant(allBlocked), true);

  const inFlightOnly = {
    ...zeroDenom,
    applicable: 10,
    covered: 7,
    partial: 1,
    untested: 2,
    in_flight: 3,
    pct: 0.7,
    reason: "no_unreserved_gaps",
  };
  assert.equal(domainCoverageBannerState(inFlightOnly), "no_unreserved_gaps");
  assert.equal(hasDomainCoverageInvariant(inFlightOnly), true);

  const allCovered = { ...zeroDenom, applicable: 10, covered: 8, not_applicable: 2, pct: 1, reason: "all_covered" };
  assert.equal(effectiveDomainDenominator(allCovered), 8);
  assert.equal(domainCoverageBannerState(allCovered), "all_covered");
  assert.equal(hasDomainCoverageInvariant(allCovered), true);
});

test("approval states and page size bounds are normalized", () => {
  assert.equal(claimApprovalKind({ status: "covered", approval_state: "not_required" }), "not_required");
  assert.equal(claimApprovalKind({ status: "not_applicable", approval_state: "pending" }), "pending");
  // Approved N/A strictly requires both non-empty approved_by AND approved_at.
  assert.equal(
    claimApprovalKind({ status: "not_applicable", approval_state: "approved", approved_by: "planner" }),
    "pending",
  );
  assert.equal(
    claimApprovalKind({
      status: "not_applicable",
      approval_state: "approved",
      approved_at: "2026-12-15T10:00:00Z",
    }),
    "pending",
  );
  assert.equal(
    claimApprovalKind({
      status: "not_applicable",
      approval_state: "approved",
      approved_by: "   ",
      approved_at: "2026-12-15T10:00:00Z",
    }),
    "pending",
  );
  assert.equal(
    claimApprovalKind({
      status: "not_applicable",
      approval_state: "approved",
      approved_by: "planner",
      approved_at: "2026-12-15T10:00:00Z",
    }),
    "approved",
  );
  assert.equal(clampCoveragePageSize(undefined), 20);
  assert.equal(clampCoveragePageSize(-5), 20);
  assert.equal(clampCoveragePageSize(500), 100);
  assert.equal(clampCoveragePageSize(25), 25);
});

test("isValidCoverageApprovalReason requires 5+ codepoints and rejects placeholder filler", () => {
  assert.equal(isValidCoverageApprovalReason(""), false);
  assert.equal(isValidCoverageApprovalReason("   "), false);
  assert.equal(isValidCoverageApprovalReason(null), false);
  assert.equal(isValidCoverageApprovalReason(undefined), false);
  assert.equal(isValidCoverageApprovalReason("test"), false);
  assert.equal(isValidCoverageApprovalReason("tests"), true);

  for (const weak of ["n/a", "na", "none", "null", "unknown", "tested", "checked", "done", "ok", "-"]) {
    assert.equal(isValidCoverageApprovalReason(weak), false, `weak placeholder ${weak} must be rejected`);
    assert.equal(isValidCoverageApprovalReason(`  ${weak.toUpperCase()}  `), false, `padded ${weak} must be rejected`);
  }

  assert.equal(isValidCoverageApprovalReason("stateless read-only endpoint"), true);
  assert.equal(isValidCoverageApprovalReason("端點僅提供唯讀查詢"), true);
  assert.equal(isValidCoverageApprovalReason("不適用"), false);
  // Codepoints, not UTF-16 units: three emoji are three codepoints.
  assert.equal(isValidCoverageApprovalReason("🔒🔒🔒"), false);
});

test("buildCoverageApprovalPayload trims valid rationales and rejects empty or weak ones", () => {
  assert.deepEqual(buildCoverageApprovalPayload("  stateless read-only endpoint  "), {
    reason: "stateless read-only endpoint",
  });
  assert.deepEqual(buildCoverageApprovalPayload("  端點僅提供唯讀查詢  "), { reason: "端點僅提供唯讀查詢" });

  assert.throws(() => buildCoverageApprovalPayload(""), /rationale/i);
  assert.throws(() => buildCoverageApprovalPayload("     "), /rationale/i);
  assert.throws(() => buildCoverageApprovalPayload(" n/a "), /rationale/i);
  assert.throws(() => buildCoverageApprovalPayload("ok"), /rationale/i);
  assert.throws(() => buildCoverageApprovalPayload("tested"), /rationale/i);
});

test("coverage domain labels mirror the backend taxonomy and pass unknown keys through", () => {
  assert.deepEqual(COVERAGE_DOMAIN_LABELS, {
    authentication: "Authentication",
    access_control: "Access Control",
    injection: "Injection",
    xss: "XSS",
    ssrf: "SSRF",
    file_deserialization: "File & Deserialization",
    business_logic: "Business Logic",
    exposure: "Exposure",
    service_surface: "Service Surface",
  });
  for (const [key, label] of Object.entries(COVERAGE_DOMAIN_LABELS)) {
    assert.equal(formatCoverageDomainLabel(key), label);
    assert.equal(formatCoverageDomainLabel(`  ${key.toUpperCase()}  `), label);
  }
  assert.equal(formatCoverageDomainLabel("custom_domain"), "custom_domain");
  assert.equal(formatCoverageDomainLabel("  custom_domain  "), "custom_domain");
  assert.equal(formatCoverageDomainLabel(""), "");
});

test("parseIntentCoverageTargets reads payload targets and falls back to the #id label", () => {
  const node = {
    type: "intent",
    payload: JSON.stringify({
      summary: "probe login",
      coverage_targets: [
        { asset_id: 42, domain: "authentication" },
        { asset_id: 43, domain: "  XSS  " },
      ],
    }),
  };
  const parsed = parseIntentCoverageTargets(node);
  assert.equal(parsed.length, 2);
  assert.deepEqual(parsed[0], {
    assetId: 42,
    assetLabel: "#42",
    hasResolvedLabel: false,
    domain: "authentication",
    domainLabel: "Authentication",
  });
  assert.equal(parsed[1].domain, "XSS");
  assert.equal(parsed[1].domainLabel, "XSS");
  assert.equal(parsed[1].assetLabel, "#43");
});

test("parseIntentCoverageTargets prefers the direct DTO field and resolves labels in order", () => {
  const payloadOnly = {
    type: "intent",
    payload: JSON.stringify({ coverage_targets: [{ asset_id: 7, domain: "exposure" }] }),
  };
  const dto = {
    type: "intent",
    payload: payloadOnly.payload,
    coverage_targets: [{ asset_id: 9, domain: "ssrf" }],
  };
  assert.equal(parseIntentCoverageTargets(dto)[0].assetId, 9);
  // An empty DTO array is not authoritative; the payload is still read.
  assert.equal(parseIntentCoverageTargets({ ...dto, coverage_targets: [] })[0].assetId, 7);

  const labels = { 42: "  https://api.example.com  ", 43: "   " };
  const fromPayload = parseIntentCoverageTargets(
    { type: "intent", payload: JSON.stringify({ coverage_targets: [{ asset_id: 42, domain: "authentication" }] }) },
    labels,
  )[0];
  assert.equal(fromPayload.assetLabel, "https://api.example.com");
  assert.equal(fromPayload.hasResolvedLabel, true);

  const own = parseIntentCoverageTargets(
    {
      type: "intent",
      payload: JSON.stringify({
        coverage_targets: [{ asset_id: 42, domain: "authentication", asset_label: "  app.example.com  " }],
      }),
    },
    labels,
  )[0];
  assert.equal(own.assetLabel, "app.example.com");

  // A label that only repeats the fallback id is not a resolved label.
  const echoed = parseIntentCoverageTargets(
    { type: "intent", payload: JSON.stringify({ coverage_targets: [{ asset_id: 42, domain: "authentication" }] }) },
    { 42: "#42" },
  )[0];
  assert.equal(echoed.assetLabel, "#42");
  assert.equal(echoed.hasResolvedLabel, false);

  // Blank inherited labels fall back to the id as well.
  const blank = parseIntentCoverageTargets(
    { type: "intent", payload: JSON.stringify({ coverage_targets: [{ asset_id: 43, domain: "xss" }] }) },
    labels,
  )[0];
  assert.equal(blank.assetLabel, "#43");
  assert.equal(blank.hasResolvedLabel, false);
});

test("parseIntentCoverageTargets accepts numeric strings and dedupes by asset and domain", () => {
  const parsed = parseIntentCoverageTargets({
    type: "intent",
    payload: JSON.stringify({
      coverage_targets: [
        { asset_id: "42", domain: "authentication" },
        { asset_id: 42, domain: "AUTHENTICATION" },
        { asset_id: 42, domain: "xss" },
        { asset_id: "  43  ", domain: "exposure" },
      ],
    }),
  });
  assert.deepEqual(
    parsed.map((t) => `${t.assetId}:${t.domain}`),
    ["42:authentication", "42:xss", "43:exposure"],
  );
});

test("parseIntentCoverageTargets rejects malformed, empty, and non-intent nodes", () => {
  assert.deepEqual(parseIntentCoverageTargets({ type: "intent", payload: "" }), []);
  assert.deepEqual(parseIntentCoverageTargets({ type: "intent", payload: "   " }), []);
  assert.deepEqual(parseIntentCoverageTargets({ type: "intent", payload: "not json" }), []);
  assert.deepEqual(parseIntentCoverageTargets({ type: "intent", payload: "null" }), []);
  assert.deepEqual(parseIntentCoverageTargets({ type: "intent", payload: "[]" }), []);
  assert.deepEqual(parseIntentCoverageTargets({ type: "intent", payload: '{"coverage_targets":{}}' }), []);
  assert.deepEqual(parseIntentCoverageTargets({ type: "intent" }), []);
  assert.deepEqual(
    parseIntentCoverageTargets({
      type: "intent",
      payload: JSON.stringify({
        coverage_targets: [
          null,
          "asset",
          { asset_id: 0, domain: "xss" },
          { asset_id: -3, domain: "xss" },
          { asset_id: 1.5, domain: "xss" },
          { asset_id: "1.5", domain: "xss" },
          { asset_id: "abc", domain: "xss" },
          { asset_id: Number.MAX_SAFE_INTEGER + 2, domain: "xss" },
          { asset_id: 5, domain: "" },
          { asset_id: 5, domain: "   " },
          { asset_id: 5, domain: 7 },
          { domain: "xss" },
        ],
      }),
    }),
    [],
  );
  for (const type of ["fact", "goal", "finding", "digest", "hint", "task", "begin"]) {
    assert.deepEqual(
      parseIntentCoverageTargets({
        type,
        payload: JSON.stringify({ coverage_targets: [{ asset_id: 42, domain: "xss" }] }),
      }),
      [],
      `${type} nodes never expose coverage targets`,
    );
  }
});

test("collectCoverageTargetAssetIds gathers numerically sorted unique ids across intent nodes", () => {
  const payload = (ids) => JSON.stringify({ coverage_targets: ids.map((asset_id) => ({ asset_id, domain: "xss" })) });
  const nodes = [
    { type: "intent", payload: payload([10, 9, 3]) },
    { type: "intent", payload: payload([3]) },
    { type: "fact", payload: payload([100]) },
    { type: "intent", payload: "not json" },
    {},
  ];
  assert.deepEqual(collectCoverageTargetAssetIds(nodes), ["3", "9", "10"]);
  assert.deepEqual(collectCoverageTargetAssetIds([]), []);
  assert.deepEqual(collectCoverageTargetAssetIds([{ type: "intent", payload: "" }]), []);
});

test("buildIntentAssetLabelMap keys ids as strings and prefers concrete labels over #id fallback", () => {
  assert.deepEqual(
    buildIntentAssetLabelMap([
      { asset_id: 42, label: "  api.example.com  " },
      { asset_id: 42, label: "second.example.com" },
      { asset_id: 43, label: "   " },
      { asset_id: 44, label: "" },
      { asset_id: 43, label: " later.example.com " },
      { asset_id: 45, label: "#45" },
      { asset_id: 45, label: "resolved.example.com" },
    ]),
    { 42: "api.example.com", 43: "later.example.com", 45: "resolved.example.com" },
  );
  assert.deepEqual(buildIntentAssetLabelMap([]), {});
});

test("canApproveCoverageClaim gates approval strictly to local pending N/A claims with reason and evidence", () => {
  assert.equal(
    canApproveCoverageClaim({
      status: "not_applicable",
      approval_state: "pending",
      inherited: false,
      reason: "stateless read endpoint",
      evidence_node_id: 42,
    }),
    true,
  );
  assert.equal(
    canApproveCoverageClaim({
      status: "not_applicable",
      approval_state: "approved",
      approved_by: "ARTIFEX",
      approved_at: "2026-12-15T10:00:00Z",
      inherited: false,
      reason: "stateless read endpoint",
      evidence_node_id: 42,
    }),
    false,
  );
  // Missing approved_at keeps the claim pending and approvable.
  assert.equal(
    canApproveCoverageClaim({
      status: "not_applicable",
      approval_state: "approved",
      approved_by: "ARTIFEX",
      inherited: false,
      reason: "stateless read endpoint",
      evidence_node_id: 42,
    }),
    true,
  );
  assert.equal(
    canApproveCoverageClaim({
      status: "not_applicable",
      approval_state: "pending",
      inherited: true,
      reason: "stateless read endpoint",
      evidence_node_id: 42,
    }),
    false,
  );
  assert.equal(
    canApproveCoverageClaim({
      status: "not_applicable",
      approval_state: "pending",
      inherited: false,
      reason: "   ",
      evidence_node_id: 42,
    }),
    false,
  );
  assert.equal(
    canApproveCoverageClaim({
      status: "not_applicable",
      approval_state: "pending",
      inherited: false,
      reason: "stateless read endpoint",
      evidence_node_id: undefined,
    }),
    false,
  );
  assert.equal(
    canApproveCoverageClaim({
      status: "covered",
      approval_state: "not_required",
      inherited: false,
      reason: "tested",
      evidence_node_id: 42,
    }),
    false,
  );
});
