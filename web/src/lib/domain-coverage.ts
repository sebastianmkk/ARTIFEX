import type { CoverageClaimRecord, DomainCoverageSummary, IntentAsset, TaskNode } from "./types.ts";

export const MAX_UI_COVERAGE_PAGE_SIZE = 100;
export const DEFAULT_UI_COVERAGE_PAGE_SIZE = 20;

export function isEffectiveDomainCoverage(coverageEnabled?: boolean, domainCoverageEnabled?: boolean): boolean {
  return coverageEnabled !== false && domainCoverageEnabled !== false;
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

export function claimApprovalKind(
  claim: Pick<CoverageClaimRecord, "status" | "approval_state" | "approved_by" | "approved_at">,
): "approved" | "pending" | "not_required" {
  if (claim.status !== "not_applicable") return "not_required";
  const hasApprover = Boolean(claim.approved_by?.trim());
  const hasTimestamp = Boolean(claim.approved_at?.trim());
  if (hasApprover && hasTimestamp) return "approved";
  return "pending";
}

export function canApproveCoverageClaim(
  claim: Pick<
    CoverageClaimRecord,
    "status" | "approval_state" | "approved_by" | "approved_at" | "inherited" | "reason" | "evidence_node_id"
  >,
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

// Mirrors db/domain_coverage.go CoverageDomains labels so the graph and the tab agree.
export const COVERAGE_DOMAIN_LABELS: Readonly<Record<string, string>> = {
  authentication: "Authentication",
  access_control: "Access Control",
  injection: "Injection",
  xss: "XSS",
  ssrf: "SSRF",
  file_deserialization: "File & Deserialization",
  business_logic: "Business Logic",
  exposure: "Exposure",
  service_surface: "Service Surface",
};

export function formatCoverageDomainLabel(domain: string): string {
  const trimmed = domain.trim();
  return COVERAGE_DOMAIN_LABELS[trimmed.toLowerCase()] ?? trimmed;
}

export interface ResolvedIntentCoverageTarget {
  assetId: number;
  assetLabel: string;
  hasResolvedLabel: boolean;
  domain: string;
  domainLabel: string;
}

type IntentCoverageNode = Pick<TaskNode, "type" | "payload" | "coverage_targets">;

function rawCoverageTargets(node: IntentCoverageNode): unknown[] {
  if (Array.isArray(node.coverage_targets) && node.coverage_targets.length > 0) return node.coverage_targets;
  const raw = node.payload;
  if (typeof raw !== "string" || !raw.trim()) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object") return [];
    const targets = (parsed as { coverage_targets?: unknown }).coverage_targets;
    return Array.isArray(targets) ? targets : [];
  } catch {
    return [];
  }
}

function normalizeCoverageAssetId(value: unknown): number | null {
  if (typeof value === "number") return Number.isSafeInteger(value) && value > 0 ? value : null;
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

export function parseIntentCoverageTargets(
  node: IntentCoverageNode,
  assetLabels?: Readonly<Record<string, string>>,
): ResolvedIntentCoverageTarget[] {
  if (node.type !== "intent") return [];
  const out: ResolvedIntentCoverageTarget[] = [];
  const seen = new Set<string>();
  for (const entry of rawCoverageTargets(node)) {
    if (!entry || typeof entry !== "object") continue;
    const rec = entry as { asset_id?: unknown; domain?: unknown; asset_label?: unknown };
    const assetId = normalizeCoverageAssetId(rec.asset_id);
    const domain = typeof rec.domain === "string" ? rec.domain.trim() : "";
    if (assetId === null || !domain) continue;
    const key = `${assetId}:${domain.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const own = typeof rec.asset_label === "string" ? rec.asset_label.trim() : "";
    const anchored = assetLabels ? assetLabels[String(assetId)] : "";
    const resolved = own || (typeof anchored === "string" ? anchored.trim() : "");
    out.push({
      assetId,
      assetLabel: resolved || `#${assetId}`,
      hasResolvedLabel: Boolean(resolved && resolved !== `#${assetId}`),
      domain,
      domainLabel: formatCoverageDomainLabel(domain),
    });
  }
  return out;
}

export function collectCoverageTargetAssetIds(nodes: ReadonlyArray<IntentCoverageNode>): string[] {
  const ids = new Set<string>();
  for (const node of nodes) {
    for (const target of parseIntentCoverageTargets(node)) ids.add(String(target.assetId));
  }
  return [...ids].sort((a, b) => Number(a) - Number(b));
}

export function buildIntentAssetLabelMap(
  assets: ReadonlyArray<Pick<IntentAsset, "asset_id" | "label">>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const asset of assets) {
    const key = String(asset.asset_id);
    const fallback = `#${key}`;
    if (out[key] && out[key] !== fallback) continue;
    const label = typeof asset.label === "string" ? asset.label.trim() : "";
    if (label) out[key] = label;
  }
  return out;
}
