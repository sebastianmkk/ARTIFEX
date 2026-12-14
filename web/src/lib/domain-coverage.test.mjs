import assert from "node:assert/strict";
import test from "node:test";
import {
  buildCoverageApprovalPayload,
  canApproveCoverageClaim,
  claimApprovalKind,
  clampCoveragePageSize,
  domainCoverageBannerState,
  effectiveDomainDenominator,
  formatCoveragePct,
  hasDomainCoverageInvariant,
  isEffectiveDomainCoverage,
  isValidCoverageApprovalReason,
} from "./domain-coverage.ts";

test("effective domain coverage flag follows coverage_enabled && domain_coverage_enabled", () => {
  assert.equal(isEffectiveDomainCoverage(true, true), true);
  assert.equal(isEffectiveDomainCoverage(undefined, true), true);
  assert.equal(isEffectiveDomainCoverage(true, false), false);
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
  assert.equal(
    claimApprovalKind({ status: "not_applicable", approval_state: "approved", approved_by: "planner" }),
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
      inherited: false,
      reason: "stateless read endpoint",
      evidence_node_id: 42,
    }),
    false,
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
