import {
  COVERAGE_DOMAIN_LABELS,
  claimApprovalKind,
  formatCoverageDomainLabel,
  isEffectiveDomainCoverage,
  MAX_UI_COVERAGE_PAGE_SIZE,
} from "./domain-coverage.ts";
import type {
  CoverageAssetRefs,
  CoverageClaimPage,
  CoverageClaimRecord,
  CoverageGap,
  CoverageGapPage,
  CoverageGraphEdge,
  CoverageGraphNode,
} from "./types.ts";

export type AssetCoverageState = "in_flight" | "blocked" | "partial" | "covered" | "untested" | "not_applicable";

export type AssetDomainBaseStatus = "covered" | "not_applicable" | "partial" | "blocked" | "retry_blocked" | "untested";

export type AssetDomainEffectiveStatus =
  | "covered"
  | "in_flight"
  | "retry_blocked"
  | "blocked"
  | "partial"
  | "pending_na"
  | "not_applicable"
  | "untested";

export const ASSET_COVERAGE_STATE_ORDER: readonly AssetCoverageState[] = [
  "in_flight",
  "blocked",
  "partial",
  "covered",
  "untested",
  "not_applicable",
];

const DOMAIN_CANONICAL_ORDER = new Map<string, number>(Object.keys(COVERAGE_DOMAIN_LABELS).map((k, idx) => [k, idx]));

const DOMAIN_ATTENTION_ORDER: Readonly<Record<AssetDomainEffectiveStatus, number>> = {
  in_flight: 0,
  retry_blocked: 1,
  blocked: 2,
  partial: 3,
  pending_na: 4,
  covered: 5,
  not_applicable: 6,
  untested: 7,
};

export interface AssetCoverageRelationship {
  kind: "claim" | "intent" | "evidence";
  role: "claim" | "reserved_intent" | "claim_intent" | "evidence_finding" | "evidence_fact" | "evidence_node";
  id: number;
  label: string;
  summary: string;
  state?: string;
  outcome?: string;
  inherited?: boolean;
  sourceTaskId?: number;
}

export interface AssetDomainDetail {
  domain: string;
  domainLabel: string;
  baseStatus: AssetDomainBaseStatus;
  effectiveStatus: AssetDomainEffectiveStatus;
  inFlight: boolean;
  pendingNA: boolean;
  retryable: boolean;
  claim: CoverageClaimRecord | null;
  allClaims: CoverageClaimRecord[];
  gap: CoverageGap | null;
  relationships: AssetCoverageRelationship[];
}

export interface AssetCoverageRollup {
  assetId: number;
  state: AssetCoverageState;
  hasRetryableBlocked: boolean;
  totalApplicable: number;
  denominator: number;
  coveredCount: number;
  partialCount: number;
  blockedCount: number;
  retryBlockedCount: number;
  untestedCount: number;
  approvedNACount: number;
  pendingNACount: number;
  inFlightCount: number;
  summaryText: string;
  domains: AssetDomainDetail[];
  claimCount: number;
  intentIds: number[];
  evidenceIds: number[];
  findingCount: number;
}

export interface RefCoverageLink {
  domain: string;
  domainLabel: string;
  claimId?: number;
  relation: "reserves" | "covers" | "evidence_for";
  label: string;
}

export interface AssetRefRelationshipMap {
  intentLinks: Record<number, RefCoverageLink[]>;
  factLinks: Record<number, RefCoverageLink[]>;
  findingLinks: Record<number, RefCoverageLink[]>;
}

function firstNonEmpty(...values: Array<string | null | undefined>): string {
  for (const v of values) {
    const trimmed = v?.trim() ?? "";
    if (trimmed) return trimmed;
  }
  return "";
}

export function isRetryBlocked(
  blockedUntil?: string | null,
  retryAfter?: string | null,
  nowMs: number = Date.now(),
): boolean {
  const raw = firstNonEmpty(retryAfter, blockedUntil);
  if (!raw) return false;
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) && parsed <= nowMs;
}

export function deriveAssetCoverageState(counts: {
  totalApplicable: number;
  denominator: number;
  coveredCount: number;
  partialCount: number;
  blockedCount: number;
  approvedNACount: number;
  inFlightCount: number;
}): AssetCoverageState {
  if (counts.inFlightCount > 0) return "in_flight";
  if (counts.blockedCount > 0) return "blocked";
  if (counts.partialCount > 0 || (counts.coveredCount > 0 && counts.coveredCount < counts.denominator)) {
    return "partial";
  }
  if (counts.denominator > 0 && counts.coveredCount === counts.denominator) {
    return "covered";
  }
  if (counts.totalApplicable > 0 && counts.denominator === 0 && counts.approvedNACount > 0) {
    return "not_applicable";
  }
  return "untested";
}

export function formatAssetCoverageCompactSummary(rollup: {
  totalApplicable: number;
  denominator: number;
  coveredCount: number;
  approvedNACount: number;
}): string {
  if (rollup.totalApplicable <= 0) return "—";
  if (rollup.approvedNACount > 0) {
    return `${rollup.coveredCount}/${rollup.denominator} · ${rollup.approvedNACount} N/A`;
  }
  return `${rollup.coveredCount}/${rollup.denominator}`;
}

function claimSortRank(a: CoverageClaimRecord, b: CoverageClaimRecord): number {
  if (a.inherited !== b.inherited) return a.inherited ? 1 : -1;
  const ta = Date.parse(a.updated_at || "") || 0;
  const tb = Date.parse(b.updated_at || "") || 0;
  if (ta !== tb) return tb - ta;
  return b.id - a.id;
}

function buildDomainRelationships(
  claim: CoverageClaimRecord | null,
  gap: CoverageGap | null,
): AssetCoverageRelationship[] {
  const rels: AssetCoverageRelationship[] = [];
  if (claim) {
    const parts = [claim.status];
    if (claim.outcome) parts.push(claim.outcome);
    if (claim.status === "not_applicable") {
      parts.push(claimApprovalKind(claim) === "approved" ? "approved" : "pending approval");
    }
    rels.push({
      kind: "claim",
      role: "claim",
      id: claim.id,
      label: `Claim #${claim.id} (${parts.join(" · ")})`,
      summary: claim.method || claim.reason || "",
      state: claim.status,
      outcome: claim.outcome,
      inherited: claim.inherited,
      sourceTaskId: claim.source_task_id,
    });
  } else if (gap?.pending_na_claim_id && gap.pending_na_claim_id > 0) {
    rels.push({
      kind: "claim",
      role: "claim",
      id: gap.pending_na_claim_id,
      label: `Claim #${gap.pending_na_claim_id} (not_applicable · pending approval)`,
      summary: gap.reason || "",
      state: "not_applicable",
    });
  }

  if (gap && (gap.in_flight || gap.reserved) && gap.reserved_intent_id && gap.reserved_intent_id > 0) {
    const st = gap.reserved_intent_state ? ` (${gap.reserved_intent_state})` : "";
    rels.push({
      kind: "intent",
      role: "reserved_intent",
      id: gap.reserved_intent_id,
      label: `Reserved by Intent #${gap.reserved_intent_id}${st}`,
      summary: gap.reserved_intent_summary || "",
      state: gap.reserved_intent_state,
    });
  }

  if (claim?.intent_id && claim.intent_id > 0) {
    const sameAsReserved = gap && (gap.in_flight || gap.reserved) && gap.reserved_intent_id === claim.intent_id;
    if (!sameAsReserved) {
      rels.push({
        kind: "intent",
        role: "claim_intent",
        id: claim.intent_id,
        label: `Tested by Intent #${claim.intent_id}`,
        summary: claim.intent_summary || "",
        inherited: claim.inherited,
        sourceTaskId: claim.source_task_id,
      });
    }
  }

  const evId = claim?.evidence_node_id ?? gap?.pending_na_evidence_node_id;
  if (evId && evId > 0) {
    const kind = (claim?.evidence_kind ?? "").toLowerCase();
    let role: AssetCoverageRelationship["role"] = "evidence_node";
    let kindName = "Evidence";
    if (kind === "finding") {
      role = "evidence_finding";
      kindName = "Finding";
    } else if (kind === "fact") {
      role = "evidence_fact";
      kindName = "Fact";
    }
    rels.push({
      kind: "evidence",
      role,
      id: evId,
      label: `Backed by ${kindName} #${evId}`,
      summary: claim?.evidence_summary ?? "",
      inherited: claim?.inherited,
      sourceTaskId: claim?.source_task_id,
    });
  }

  return rels;
}

export function buildAssetCoverageRollups(input: {
  nodes: ReadonlyArray<CoverageGraphNode>;
  claims: ReadonlyArray<CoverageClaimRecord>;
  gaps: ReadonlyArray<CoverageGap>;
  enabled: boolean;
  nowMs?: number;
}): Map<number, AssetCoverageRollup> {
  const out = new Map<number, AssetCoverageRollup>();
  if (!input.enabled) return out;
  const nowMs = input.nowMs ?? Date.now();

  const claimsByAsset = new Map<number, Map<string, CoverageClaimRecord[]>>();
  for (const claim of input.claims) {
    const dom = claim.domain.trim().toLowerCase();
    if (!claim.asset_id || !dom) continue;
    let byDom = claimsByAsset.get(claim.asset_id);
    if (!byDom) {
      byDom = new Map();
      claimsByAsset.set(claim.asset_id, byDom);
    }
    const list = byDom.get(dom);
    if (list) list.push(claim);
    else byDom.set(dom, [claim]);
  }

  const gapsByAsset = new Map<number, Map<string, CoverageGap>>();
  for (const gap of input.gaps) {
    const dom = gap.domain.trim().toLowerCase();
    if (!gap.asset_id || !dom) continue;
    let byDom = gapsByAsset.get(gap.asset_id);
    if (!byDom) {
      byDom = new Map();
      gapsByAsset.set(gap.asset_id, byDom);
    }
    byDom.set(dom, gap);
  }

  for (const node of input.nodes) {
    if (!node.in_scope || !node.asset_id || node.asset_id <= 0) continue;
    const assetId = node.asset_id;
    const assetClaims = claimsByAsset.get(assetId);
    const assetGaps = gapsByAsset.get(assetId);

    const domainKeys = new Set<string>();
    if (assetClaims) for (const k of assetClaims.keys()) domainKeys.add(k);
    if (assetGaps) for (const k of assetGaps.keys()) domainKeys.add(k);

    const domains: AssetDomainDetail[] = [];
    let coveredCount = 0;
    let partialCount = 0;
    let blockedCount = 0;
    let retryBlockedCount = 0;
    let untestedCount = 0;
    let approvedNACount = 0;
    let pendingNACount = 0;
    let inFlightCount = 0;
    let claimCount = 0;
    let findingCount = 0;
    const intentSet = new Set<number>();
    const evidenceSet = new Set<number>();

    for (const dom of domainKeys) {
      const list = [...(assetClaims?.get(dom) ?? [])].sort(claimSortRank);
      const gap = assetGaps?.get(dom) ?? null;

      // Mirror db/domain_coverage.go claim folding precedence.
      const coveredClaim = list.find((c) => c.status === "covered") ?? null;
      const localApprovedNA =
        list.find((c) => !c.inherited && c.status === "not_applicable" && claimApprovalKind(c) === "approved") ?? null;
      const localPartial = list.find((c) => !c.inherited && c.status === "partial") ?? null;
      const localBlocked = list.find((c) => !c.inherited && c.status === "blocked") ?? null;
      const localPendingNA =
        list.find((c) => !c.inherited && c.status === "not_applicable" && claimApprovalKind(c) === "pending") ?? null;

      let claim: CoverageClaimRecord | null = null;
      let baseStatus: AssetDomainBaseStatus = "untested";
      let pendingNA = false;
      let retryable = false;

      if (coveredClaim) {
        claim = coveredClaim;
        baseStatus = "covered";
        coveredCount++;
      } else if (localApprovedNA) {
        claim = localApprovedNA;
        baseStatus = "not_applicable";
        approvedNACount++;
      } else if (localPartial || gap?.status === "partial") {
        claim = localPartial;
        baseStatus = "partial";
        partialCount++;
      } else if (localBlocked || gap?.status === "blocked") {
        claim = localBlocked;
        retryable = isRetryBlocked(
          localBlocked?.blocked_until ?? gap?.blocked_until,
          localBlocked?.retry_after ?? gap?.retry_after,
          nowMs,
        );
        baseStatus = retryable ? "retry_blocked" : "blocked";
        blockedCount++;
        if (retryable) retryBlockedCount++;
      } else {
        claim = localPendingNA;
        pendingNA = Boolean(localPendingNA || gap?.pending_na_approval);
        baseStatus = "untested";
        untestedCount++;
        if (pendingNA) pendingNACount++;
      }

      const inFlight = Boolean(
        gap && (gap.in_flight || gap.reserved) && baseStatus !== "covered" && baseStatus !== "not_applicable",
      );
      if (inFlight) inFlightCount++;

      let effectiveStatus: AssetDomainEffectiveStatus;
      if (baseStatus === "covered") effectiveStatus = "covered";
      else if (baseStatus === "not_applicable") effectiveStatus = "not_applicable";
      else if (inFlight) effectiveStatus = "in_flight";
      else if (baseStatus === "retry_blocked") effectiveStatus = "retry_blocked";
      else if (baseStatus === "blocked") effectiveStatus = "blocked";
      else if (baseStatus === "partial") effectiveStatus = "partial";
      else if (pendingNA) effectiveStatus = "pending_na";
      else effectiveStatus = "untested";

      if (claim) claimCount++;
      if (claim?.outcome === "finding" || claim?.evidence_kind === "finding") findingCount++;
      if (claim?.intent_id && claim.intent_id > 0) intentSet.add(claim.intent_id);
      if (inFlight && gap?.reserved_intent_id && gap.reserved_intent_id > 0) {
        intentSet.add(gap.reserved_intent_id);
      }
      const evId = claim?.evidence_node_id ?? gap?.pending_na_evidence_node_id;
      if (evId && evId > 0) evidenceSet.add(evId);

      domains.push({
        domain: dom,
        domainLabel: formatCoverageDomainLabel(dom),
        baseStatus,
        effectiveStatus,
        inFlight,
        pendingNA,
        retryable,
        claim,
        allClaims: list,
        gap,
        relationships: buildDomainRelationships(claim, gap),
      });
    }

    domains.sort((a, b) => {
      const pa = DOMAIN_ATTENTION_ORDER[a.effectiveStatus];
      const pb = DOMAIN_ATTENTION_ORDER[b.effectiveStatus];
      if (pa !== pb) return pa - pb;
      const ca = DOMAIN_CANONICAL_ORDER.get(a.domain) ?? 99;
      const cb = DOMAIN_CANONICAL_ORDER.get(b.domain) ?? 99;
      if (ca !== cb) return ca - cb;
      return a.domain.localeCompare(b.domain);
    });

    const totalApplicable = domains.length;
    const denominator = Math.max(0, totalApplicable - approvedNACount);
    const state = deriveAssetCoverageState({
      totalApplicable,
      denominator,
      coveredCount,
      partialCount,
      blockedCount,
      approvedNACount,
      inFlightCount,
    });

    out.set(assetId, {
      assetId,
      state,
      hasRetryableBlocked: retryBlockedCount > 0,
      totalApplicable,
      denominator,
      coveredCount,
      partialCount,
      blockedCount,
      retryBlockedCount,
      untestedCount,
      approvedNACount,
      pendingNACount,
      inFlightCount,
      summaryText: formatAssetCoverageCompactSummary({
        totalApplicable,
        denominator,
        coveredCount,
        approvedNACount,
      }),
      domains,
      claimCount,
      intentIds: [...intentSet].sort((a, b) => a - b),
      evidenceIds: [...evidenceSet].sort((a, b) => a - b),
      findingCount,
    });
  }

  return out;
}

function pushRefLink(target: Record<number, RefCoverageLink[]>, id: number, link: RefCoverageLink) {
  const existing = target[id];
  if (
    existing?.some(
      (item) => item.domain === link.domain && item.relation === link.relation && item.claimId === link.claimId,
    )
  ) {
    return;
  }
  if (existing) existing.push(link);
  else target[id] = [link];
}

export function buildAssetRefRelationshipMap(
  rollup: AssetCoverageRollup | null | undefined,
  refs: CoverageAssetRefs | null | undefined,
): AssetRefRelationshipMap {
  const intentLinks: Record<number, RefCoverageLink[]> = {};
  const factLinks: Record<number, RefCoverageLink[]> = {};
  const findingLinks: Record<number, RefCoverageLink[]> = {};
  if (!rollup) return { intentLinks, factLinks, findingLinks };

  const findingIdSet = new Set((refs?.findings ?? []).map((f) => f.id));
  const factIdSet = new Set((refs?.facts ?? []).map((f) => f.id));

  for (const dom of rollup.domains) {
    if (dom.inFlight && dom.gap?.reserved_intent_id && dom.gap.reserved_intent_id > 0) {
      pushRefLink(intentLinks, dom.gap.reserved_intent_id, {
        domain: dom.domain,
        domainLabel: dom.domainLabel,
        relation: "reserves",
        label: `Reserves ${dom.domainLabel} (In-flight)`,
      });
    }
    if (dom.claim?.intent_id && dom.claim.intent_id > 0) {
      pushRefLink(intentLinks, dom.claim.intent_id, {
        domain: dom.domain,
        domainLabel: dom.domainLabel,
        claimId: dom.claim.id,
        relation: "covers",
        label: `Covers ${dom.domainLabel} (Claim #${dom.claim.id})`,
      });
    }
    const evId = dom.claim?.evidence_node_id ?? dom.gap?.pending_na_evidence_node_id;
    if (evId && evId > 0) {
      const claimId = dom.claim?.id ?? dom.gap?.pending_na_claim_id;
      const evKind = (dom.claim?.evidence_kind || "").toLowerCase();
      const link: RefCoverageLink = {
        domain: dom.domain,
        domainLabel: dom.domainLabel,
        claimId,
        relation: "evidence_for",
        label: claimId ? `Evidence for ${dom.domainLabel} (Claim #${claimId})` : `Evidence for ${dom.domainLabel}`,
      };
      if (findingIdSet.has(evId) || evKind === "finding") {
        pushRefLink(findingLinks, evId, link);
      }
      if (factIdSet.has(evId) || evKind === "fact" || (!findingIdSet.has(evId) && evKind !== "finding")) {
        pushRefLink(factLinks, evId, link);
      }
    }
  }

  return { intentLinks, factLinks, findingLinks };
}

export function resolveDomainRelationshipsWithRefs(
  domain: AssetDomainDetail,
  refs: CoverageAssetRefs | null | undefined,
): AssetCoverageRelationship[] {
  if (!refs) return domain.relationships;
  const intentsById = new Map(refs.intents.map((r) => [r.id, r]));
  const factsById = new Map(refs.facts.map((r) => [r.id, r]));
  const findingsById = new Map(refs.findings.map((r) => [r.id, r]));

  return domain.relationships.map((rel) => {
    if (rel.kind === "intent") {
      const ref = intentsById.get(rel.id);
      if (!ref) return rel;
      const state = rel.state || ref.state;
      const baseLabel =
        rel.role === "reserved_intent"
          ? `Reserved by Intent #${rel.id}${state ? ` (${state})` : ""}`
          : `Tested by Intent #${rel.id}${state ? ` (${state})` : ""}`;
      return {
        ...rel,
        state,
        label: baseLabel,
        summary: rel.summary || ref.summary || "",
      };
    }
    if (rel.kind === "evidence") {
      const finding = findingsById.get(rel.id);
      if (finding) {
        return {
          ...rel,
          role: "evidence_finding",
          state: rel.state || finding.state,
          label: `Backed by Finding #${rel.id}`,
          summary: rel.summary || finding.summary || "",
        };
      }
      const fact = factsById.get(rel.id);
      if (fact) {
        return {
          ...rel,
          role: "evidence_fact",
          state: rel.state || fact.state,
          label: `Backed by Fact #${rel.id}`,
          summary: rel.summary || fact.summary || "",
        };
      }
    }
    return rel;
  });
}

export interface DomainCoverageFetchClient {
  taskCoverageClaims: (
    id: string,
    params?: { page?: number; pageSize?: number; assetId?: number },
  ) => Promise<CoverageClaimPage>;
  taskCoverageGaps: (
    id: string,
    params?: { status?: string; page?: number; pageSize?: number; cursor?: string },
  ) => Promise<CoverageGapPage>;
}

export interface DomainCoverageInputs {
  enabled: boolean;
  claims: CoverageClaimRecord[];
  gaps: CoverageGap[];
  claimsTruncated: boolean;
  gapsTruncated: boolean;
}

const MAX_GRAPH_FETCH_PAGES = 10;

export async function fetchAllDomainCoverageInputs(
  taskId: string,
  client: DomainCoverageFetchClient,
  flags: { coverageEnabled?: boolean; domainCoverageEnabled?: boolean; maxPages?: number },
): Promise<DomainCoverageInputs> {
  if (!isEffectiveDomainCoverage(flags.coverageEnabled, flags.domainCoverageEnabled)) {
    return { enabled: false, claims: [], gaps: [], claimsTruncated: false, gapsTruncated: false };
  }
  const maxPages = Math.max(1, flags.maxPages ?? MAX_GRAPH_FETCH_PAGES);

  const claims: CoverageClaimRecord[] = [];
  let claimsEnabled = true;
  let claimsTruncated = false;
  for (let page = 1; page <= maxPages; page++) {
    const resp = await client.taskCoverageClaims(taskId, {
      page,
      pageSize: MAX_UI_COVERAGE_PAGE_SIZE,
    });
    if (!resp.enabled) {
      claimsEnabled = false;
      break;
    }
    claims.push(...(resp.claims ?? []));
    if (!resp.has_more) break;
    if (page === maxPages) claimsTruncated = true;
  }

  if (!claimsEnabled) {
    return { enabled: false, claims: [], gaps: [], claimsTruncated: false, gapsTruncated: false };
  }

  const gaps: CoverageGap[] = [];
  let gapsEnabled = true;
  let gapsTruncated = false;
  let cursor = "";
  for (let page = 1; page <= maxPages; page++) {
    const resp = await client.taskCoverageGaps(taskId, {
      status: "all_open",
      page: cursor ? undefined : page,
      pageSize: MAX_UI_COVERAGE_PAGE_SIZE,
      cursor: cursor || undefined,
    });
    if (!resp.enabled) {
      gapsEnabled = false;
      break;
    }
    gaps.push(...(resp.gaps ?? []));
    if (!resp.has_more) break;
    if (page === maxPages) {
      gapsTruncated = true;
      break;
    }
    if (resp.next_cursor) {
      if (resp.next_cursor === cursor) break;
      cursor = resp.next_cursor;
    }
  }

  if (!gapsEnabled) {
    return { enabled: false, claims: [], gaps: [], claimsTruncated: false, gapsTruncated: false };
  }

  return { enabled: true, claims, gaps, claimsTruncated, gapsTruncated };
}

export type LayoutRenderNode =
  | { fold: false; key: string; kind: CoverageGraphNode["kind"]; node: CoverageGraphNode }
  | {
      fold: true;
      key: string;
      groupId: string;
      parentKey: string;
      kind: CoverageGraphNode["kind"];
      hidden: CoverageGraphNode[];
    };

export interface CoverageGroupBox {
  id: string;
  state: AssetCoverageState;
  x: number;
  y: number;
  width: number;
  height: number;
  assetCount: number;
  coveredSum: number;
  denominatorSum: number;
  approvedNASum: number;
  inFlightSum: number;
  retryBlockedSum: number;
}

export interface CoverageLayoutItem {
  id: string;
  renderNode: LayoutRenderNode;
  parentGroupId: string | null;
  x: number;
  y: number;
  width: number;
  height: number;
  rollup: AssetCoverageRollup | null;
}

export interface CoverageGroupLayout {
  groups: CoverageGroupBox[];
  items: CoverageLayoutItem[];
  edges: CoverageGraphEdge[];
}

export const MAX_CARD_DOMAIN_BADGES = 4;
const CARD_W = 312;
const CONTEXT_CARD_W = 224;
const CONTEXT_CARD_H = 58;
const CARD_GAP_X = 20;
const CARD_GAP_Y = 18;
const GROUP_PAD_X = 24;
const GROUP_PAD_TOP = 56;
const GROUP_PAD_BOTTOM = 20;
const GROUP_GAP_X = 36;
const GROUP_GAP_Y = 32;

function gridColumnsForCount(count: number): number {
  if (count <= 1) return 1;
  if (count <= 4) return 2;
  return 3;
}

function estimateAssetCardHeight(rollup: AssetCoverageRollup | null): number {
  if (!rollup) return 92;
  const visible = rollup.domains.slice(0, MAX_CARD_DOMAIN_BADGES);
  const extra = rollup.domains.length > MAX_CARD_DOMAIN_BADGES ? 1 : 0;
  // Estimate wrapped badge rows against the 288px inner card width.
  let rows = visible.length + extra > 0 ? 1 : 0;
  let lineW = 0;
  const maxLineW = CARD_W - 28;
  for (const d of visible) {
    const pillW = Math.min(136, 26 + d.domainLabel.length * 6.2);
    if (lineW > 0 && lineW + 4 + pillW > maxLineW) {
      rows++;
      lineW = pillW;
    } else {
      lineW = lineW > 0 ? lineW + 4 + pillW : pillW;
    }
  }
  if (extra > 0) {
    const extraW = 58;
    if (lineW > 0 && lineW + 4 + extraW > maxLineW) rows++;
  }
  const hasRelRow = rollup.claimCount > 0 || rollup.intentIds.length > 0 || rollup.evidenceIds.length > 0;
  return 88 + (hasRelRow ? 22 : 0) + rows * 25;
}

export function buildCoverageGroupLayout(
  renderNodes: ReadonlyArray<LayoutRenderNode>,
  renderEdges: ReadonlyArray<CoverageGraphEdge>,
  rollups: ReadonlyMap<number, AssetCoverageRollup>,
): CoverageGroupLayout {
  const companyContext: LayoutRenderNode[] = [];
  const otherContext: LayoutRenderNode[] = [];
  const byState = new Map<AssetCoverageState, Array<{ rn: LayoutRenderNode; rollup: AssetCoverageRollup | null }>>();

  for (const rn of renderNodes) {
    if (rn.fold || !rn.node.in_scope || !rn.node.asset_id) {
      if (!rn.fold && rn.node.kind === "company") companyContext.push(rn);
      else otherContext.push(rn);
      continue;
    }
    const rollup = rollups.get(rn.node.asset_id) ?? null;
    const state: AssetCoverageState = rollup?.state ?? "untested";
    const bucket = byState.get(state);
    if (bucket) bucket.push({ rn, rollup });
    else byState.set(state, [{ rn, rollup }]);
  }

  const groups: CoverageGroupBox[] = [];
  const items: CoverageLayoutItem[] = [];

  const activeStates = ASSET_COVERAGE_STATE_ORDER.filter((s) => (byState.get(s)?.length ?? 0) > 0);
  const groupCols = gridColumnsForCount(activeStates.length);

  const measured = activeStates.map((state) => {
    const entries = [...(byState.get(state) ?? [])].sort((a, b) => {
      const la = a.rn.fold ? a.rn.key : a.rn.node.label;
      const lb = b.rn.fold ? b.rn.key : b.rn.node.label;
      return la.localeCompare(lb);
    });
    const innerCols = gridColumnsForCount(entries.length);
    const rowCount = Math.ceil(entries.length / innerCols);
    const rowHeights: number[] = Array.from({ length: rowCount }, () => 0);
    const entryHeights = entries.map((e) => estimateAssetCardHeight(e.rollup));
    entries.forEach((_e, idx) => {
      const r = Math.floor(idx / innerCols);
      rowHeights[r] = Math.max(rowHeights[r], entryHeights[idx]);
    });

    const rowY: number[] = [];
    let curY = GROUP_PAD_TOP;
    for (let r = 0; r < rowCount; r++) {
      rowY.push(curY);
      curY += rowHeights[r] + (r < rowCount - 1 ? CARD_GAP_Y : 0);
    }

    const width = GROUP_PAD_X * 2 + innerCols * CARD_W + (innerCols - 1) * CARD_GAP_X;
    const height = curY + GROUP_PAD_BOTTOM;
    const groupId = `group:${state}`;

    let coveredSum = 0;
    let denominatorSum = 0;
    let approvedNASum = 0;
    let inFlightSum = 0;
    let retryBlockedSum = 0;
    const children: CoverageLayoutItem[] = entries.map((e, idx) => {
      const col = idx % innerCols;
      const row = Math.floor(idx / innerCols);
      if (e.rollup) {
        coveredSum += e.rollup.coveredCount;
        denominatorSum += e.rollup.denominator;
        approvedNASum += e.rollup.approvedNACount;
        inFlightSum += e.rollup.inFlightCount;
        retryBlockedSum += e.rollup.retryBlockedCount;
      }
      return {
        id: e.rn.key,
        renderNode: e.rn,
        parentGroupId: groupId,
        x: GROUP_PAD_X + col * (CARD_W + CARD_GAP_X),
        y: rowY[row],
        width: CARD_W,
        height: entryHeights[idx],
        rollup: e.rollup,
      };
    });

    return {
      groupId,
      state,
      width,
      height,
      assetCount: entries.length,
      coveredSum,
      denominatorSum,
      approvedNASum,
      inFlightSum,
      retryBlockedSum,
      children,
    };
  });

  // Compute total grid width so top context rows center cleanly above the coverage groups.
  let gridWidth = 0;
  for (let i = 0; i < measured.length; i += groupCols) {
    const rowSlice = measured.slice(i, i + groupCols);
    const w = rowSlice.reduce((sum, g, idx) => sum + g.width + (idx > 0 ? GROUP_GAP_X : 0), 0);
    gridWidth = Math.max(gridWidth, w);
  }

  let groupsTopY = 0;
  const contextTiers = [companyContext, otherContext].filter((tier) => tier.length > 0);
  if (contextTiers.length > 0) {
    let tierY = 0;
    for (const tier of contextTiers) {
      const cols = Math.min(tier.length, 4);
      const tierWidth = cols * CONTEXT_CARD_W + (cols - 1) * CARD_GAP_X;
      const startX = gridWidth > tierWidth ? Math.round((gridWidth - tierWidth) / 2) : 0;
      tier.forEach((rn, idx) => {
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        items.push({
          id: rn.key,
          renderNode: rn,
          parentGroupId: null,
          x: startX + col * (CONTEXT_CARD_W + CARD_GAP_X),
          y: tierY + row * (CONTEXT_CARD_H + CARD_GAP_Y),
          width: CONTEXT_CARD_W,
          height: CONTEXT_CARD_H,
          rollup: null,
        });
      });
      const tierRows = Math.ceil(tier.length / cols);
      tierY += tierRows * CONTEXT_CARD_H + (tierRows - 1) * CARD_GAP_Y + CARD_GAP_Y + 8;
    }
    groupsTopY = tierY + 14;
  }

  // Pack measured groups into non-overlapping rows with uniform row heights.
  let rowY = groupsTopY;
  for (let i = 0; i < measured.length; i += groupCols) {
    const rowSlice = measured.slice(i, i + groupCols);
    const maxH = Math.max(...rowSlice.map((g) => g.height));
    let curX = 0;
    for (const g of rowSlice) {
      groups.push({
        id: g.groupId,
        state: g.state,
        x: curX,
        y: rowY,
        width: g.width,
        height: maxH,
        assetCount: g.assetCount,
        coveredSum: g.coveredSum,
        denominatorSum: g.denominatorSum,
        approvedNASum: g.approvedNASum,
        inFlightSum: g.inFlightSum,
        retryBlockedSum: g.retryBlockedSum,
      });
      items.push(...g.children);
      curX += g.width + GROUP_GAP_X;
    }
    rowY += maxH + GROUP_GAP_Y;
  }

  return {
    groups,
    items,
    edges: [...renderEdges],
  };
}
