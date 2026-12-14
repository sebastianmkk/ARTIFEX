import type { CoverageClaimRecord, DomainCoverageSummary } from "./types.ts";

export const MAX_UI_COVERAGE_PAGE_SIZE = 100;
export const DEFAULT_UI_COVERAGE_PAGE_SIZE = 20;

export function isEffectiveDomainCoverage(coverageEnabled?: boolean, domainCoverageEnabled?: boolean): boolean {
  return coverageEnabled !== false && domainCoverageEnabled === true;
}

export function formatCoveragePct(pct: number | null | undefined): string {
  if (pct == null || !Number.isFinite(pct)) return "—";
  const clamped = Math.max(0, Math.min(1, pct));
  return `${Math.round(clamped * 100)}%`;
}

export function effectiveDomainDenominator(summary: DomainCoverageSummary | null | undefined): number {
  if (!summary) return 0;
  return Math.max(0, summary.applicable - summary.not_applicable);
}

export type DomainCoverageBanner = "none" | "no_applicable_pairs" | "all_covered" | "no_unreserved_gaps";

export function domainCoverageBannerState(summary: DomainCoverageSummary | null | undefined): DomainCoverageBanner {
  if (!summary || !summary.enabled) return "none";
  const denom = effectiveDomainDenominator(summary);
  if (summary.applicable === 0 || denom === 0) return "no_applicable_pairs";
  if (summary.reason === "no_unreserved_gaps") return "no_unreserved_gaps";
  if (summary.reason === "all_covered" || (summary.untested === 0 && summary.partial === 0 && summary.blocked === 0)) {
    return "all_covered";
  }
  if (summary.untested === 0 && summary.partial === 0 && summary.blocked > 0) {
    return "no_unreserved_gaps";
  }
  return "none";
}

export function clampCoveragePageSize(size: number | undefined): number {
  if (!size || !Number.isFinite(size) || size <= 0) return DEFAULT_UI_COVERAGE_PAGE_SIZE;
  return Math.min(Math.floor(size), MAX_UI_COVERAGE_PAGE_SIZE);
}

export function claimApprovalKind(claim: Pick<CoverageClaimRecord, "status" | "approval_state" | "approved_by">): "approved" | "pending" | "not_required" {
  if (claim.status !== "not_applicable") return "not_required";
  if (claim.approval_state === "approved" || Boolean(claim.approved_by)) return "approved";
  return "pending";
}

export function canApproveCoverageClaim(
  claim: Pick<CoverageClaimRecord, "status" | "approval_state" | "approved_by" | "inherited" | "reason" | "evidence_node_id">,
): boolean {
  if (claim.inherited) return false;
  if (claimApprovalKind(claim) !== "pending") return false;
  return Boolean(claim.reason && claim.reason.trim().length > 0 && claim.evidence_node_id && claim.evidence_node_id > 0);
}

export function hasDomainCoverageInvariant(summary: DomainCoverageSummary): boolean {
  const sum = summary.covered + summary.partial + summary.blocked + summary.not_applicable + summary.untested;
  const pctOk = summary.pct === null || (summary.pct >= 0 && summary.pct <= 1);
  return sum === summary.applicable && pctOk;
}

export const MIN_COVERAGE_APPROVAL_REASON_CHARS = 5;

const WEAK_COVERAGE_APPROVAL_REASONS = new Set([
  "n/a",
  "na",
  "none",
  "null",
  "unknown",
  "tested",
  "checked",
  "done",
  "ok",
  "-",
]);

// Mirrors the backend rationale rule: 5+ trimmed codepoints and no placeholder filler.
export function isValidCoverageApprovalReason(reason: string | null | undefined): boolean {
  const trimmed = (reason ?? "").trim();
  if (Array.from(trimmed).length < MIN_COVERAGE_APPROVAL_REASON_CHARS) return false;
  return !WEAK_COVERAGE_APPROVAL_REASONS.has(trimmed.toLowerCase());
}

export function buildCoverageApprovalPayload(reason: string): { reason: string } {
  const trimmed = reason.trim();
  if (!isValidCoverageApprovalReason(trimmed)) {
    throw new Error("A concrete approval rationale is required");
  }
  return { reason: trimmed };
}
