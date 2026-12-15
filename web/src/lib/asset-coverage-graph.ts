import { claimApprovalKind, formatCoverageDomainLabel } from "./domain-coverage.ts";
import type {
  AssetCoverageDetail,
  AssetCoverageDomainDetail,
  AssetCoverageState,
  AssetCoverageStateTotals,
  AssetCoverageSummary,
  AssetDomainEffectiveStatus,
  CoverageAssetRefs,
  CoverageClaimRecord,
  CoverageGraphEdge,
  CoverageGraphNode,
} from "./types.ts";

export type {
  AssetCoverageDetail,
  AssetCoverageDomainDetail,
  AssetCoverageState,
  AssetCoverageStateTotals,
  AssetCoverageSummary,
  AssetDomainEffectiveStatus,
};

export type DomainCoverageLoadStatus = "disabled" | "loading" | "ready" | "error";

export type BlockedRetryStatus = "none" | "partial" | "all";

export const ASSET_COVERAGE_STATE_ORDER: readonly AssetCoverageState[] = [
  "in_flight",
  "blocked",
  "partial",
  "covered",
  "untested",
  "not_applicable",
];

export const DEFAULT_GROUP_PAGE_SIZE = 24;
export const MAX_CARD_DOMAIN_BADGES = 4;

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

const WIDE_CHAR_RE = /[\u1100-\u115F\u2E80-\u9FFF\uAC00-\uD7A3\uF900-\uFAFF\uFE10-\uFE6F\uFF00-\uFFEF]/;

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

export function getBlockedRetryStatus(blockedCount: number, retryBlockedCount: number): BlockedRetryStatus {
  if (blockedCount <= 0 || retryBlockedCount <= 0) return "none";
  if (retryBlockedCount >= blockedCount) return "all";
  return "partial";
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

export function formatAssetCoverageCompactSummary(summary: {
  total_applicable: number;
  denominator: number;
  covered_count: number;
  approved_na_count: number;
}): string {
  if (summary.total_applicable <= 0) return "—";
  if (summary.approved_na_count > 0) {
    return `${summary.covered_count}/${summary.denominator} · ${summary.approved_na_count} N/A`;
  }
  return `${summary.covered_count}/${summary.denominator}`;
}

export function emptyLoadedByState(): Record<AssetCoverageState, AssetCoverageSummary[]> {
  return {
    in_flight: [],
    blocked: [],
    partial: [],
    covered: [],
    untested: [],
    not_applicable: [],
  };
}

export function groupAssetsByState(
  assets: ReadonlyArray<AssetCoverageSummary>,
): Record<AssetCoverageState, AssetCoverageSummary[]> {
  const grouped = emptyLoadedByState();
  for (const a of assets) {
    if (a.state in grouped) grouped[a.state].push(a);
  }
  return grouped;
}

export function mergeLoadedStateAssets(
  existing: ReadonlyArray<AssetCoverageSummary>,
  incoming: ReadonlyArray<AssetCoverageSummary>,
): AssetCoverageSummary[] {
  const byId = new Map<number, AssetCoverageSummary>();
  const order: number[] = [];
  for (const item of existing) {
    if (!byId.has(item.asset_id)) order.push(item.asset_id);
    byId.set(item.asset_id, item);
  }
  for (const item of incoming) {
    if (!byId.has(item.asset_id)) order.push(item.asset_id);
    byId.set(item.asset_id, item);
  }
  const out: AssetCoverageSummary[] = [];
  for (const id of order) {
    const item = byId.get(id);
    if (item) out.push(item);
  }
  return out;
}

export function buildDomainRelationships(domain: AssetCoverageDomainDetail): AssetCoverageRelationship[] {
  const rels: AssetCoverageRelationship[] = [];
  const claim: CoverageClaimRecord | undefined = domain.claim;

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
  }

  if (domain.in_flight && domain.reserved_intent_id && domain.reserved_intent_id > 0) {
    const st = domain.reserved_intent_state ? ` (${domain.reserved_intent_state})` : "";
    rels.push({
      kind: "intent",
      role: "reserved_intent",
      id: domain.reserved_intent_id,
      label: `Reserved by Intent #${domain.reserved_intent_id}${st}`,
      summary: domain.reserved_intent_summary ?? "",
      state: domain.reserved_intent_state,
    });
  }

  if (claim?.intent_id && claim.intent_id > 0) {
    const sameAsReserved = domain.in_flight && domain.reserved_intent_id === claim.intent_id;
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

  const evId = claim?.evidence_node_id;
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

export function resolveDomainRelationshipsWithRefs(
  domain: AssetCoverageDomainDetail,
  refs: CoverageAssetRefs | null | undefined,
): AssetCoverageRelationship[] {
  const base = buildDomainRelationships(domain);
  if (!refs) return base;
  const intentsById = new Map(refs.intents.map((r) => [r.id, r]));
  const factsById = new Map(refs.facts.map((r) => [r.id, r]));
  const findingsById = new Map(refs.findings.map((r) => [r.id, r]));

  return base.map((rel) => {
    if (rel.kind === "intent") {
      const ref = intentsById.get(rel.id);
      if (!ref) return rel;
      const state = rel.state || ref.state;
      const label =
        rel.role === "reserved_intent"
          ? `Reserved by Intent #${rel.id}${state ? ` (${state})` : ""}`
          : `Tested by Intent #${rel.id}${state ? ` (${state})` : ""}`;
      return {
        ...rel,
        state,
        label,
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
  detail: AssetCoverageDetail | null | undefined,
  refs: CoverageAssetRefs | null | undefined,
): AssetRefRelationshipMap {
  const intentLinks: Record<number, RefCoverageLink[]> = {};
  const factLinks: Record<number, RefCoverageLink[]> = {};
  const findingLinks: Record<number, RefCoverageLink[]> = {};
  if (!detail?.enabled || !detail.in_scope) return { intentLinks, factLinks, findingLinks };

  const findingIdSet = new Set((refs?.findings ?? []).map((f) => f.id));
  const factIdSet = new Set((refs?.facts ?? []).map((f) => f.id));

  for (const dom of detail.domains) {
    const domainLabel = dom.label || formatCoverageDomainLabel(dom.domain);
    if (dom.in_flight && dom.reserved_intent_id && dom.reserved_intent_id > 0) {
      pushRefLink(intentLinks, dom.reserved_intent_id, {
        domain: dom.domain,
        domainLabel,
        relation: "reserves",
        label: `Reserves ${domainLabel} (In-flight)`,
      });
    }
    let claimsToLink: CoverageClaimRecord[] = [];
    if (dom.all_claims && dom.all_claims.length > 0) claimsToLink = dom.all_claims;
    else if (dom.claim) claimsToLink = [dom.claim];
    for (const c of claimsToLink) {
      if (c.intent_id && c.intent_id > 0) {
        pushRefLink(intentLinks, c.intent_id, {
          domain: dom.domain,
          domainLabel,
          claimId: c.id,
          relation: "covers",
          label: `Covers ${domainLabel} (Claim #${c.id})`,
        });
      }
      if (c.evidence_node_id && c.evidence_node_id > 0) {
        const evKind = (c.evidence_kind ?? "").toLowerCase();
        const link: RefCoverageLink = {
          domain: dom.domain,
          domainLabel,
          claimId: c.id,
          relation: "evidence_for",
          label: `Evidence for ${domainLabel} (Claim #${c.id})`,
        };
        if (findingIdSet.has(c.evidence_node_id) || evKind === "finding") {
          pushRefLink(findingLinks, c.evidence_node_id, link);
        }
        if (
          factIdSet.has(c.evidence_node_id) ||
          evKind === "fact" ||
          (!findingIdSet.has(c.evidence_node_id) && evKind !== "finding")
        ) {
          pushRefLink(factLinks, c.evidence_node_id, link);
        }
      }
    }
  }

  return { intentLinks, factLinks, findingLinks };
}

export interface CoverageGroupBox {
  id: string;
  kind: "state" | "unknown";
  state?: AssetCoverageState;
  unknownStatus?: "loading" | "error";
  x: number;
  y: number;
  width: number;
  height: number;
  assetCount: number;
  loadedCount: number;
  coveredSum: number;
  denominatorSum: number;
  approvedNASum: number;
  inFlightSum: number;
  blockedSum: number;
  retryBlockedSum: number;
}

export interface CoveragePagerItem {
  id: string;
  kind: "pager";
  parentGroupId: string;
  state?: AssetCoverageState;
  isUnknown?: boolean;
  loadedCount: number;
  totalCount: number;
  remainingCount: number;
  nextBatchCount: number;
  loading: boolean;
  error?: string;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface CoverageAssetLayoutItem {
  id: string;
  kind: "asset";
  node: CoverageGraphNode;
  summary: AssetCoverageSummary | null;
  coverageStatus: "ready" | "loading" | "error";
  parentGroupId: string | null;
  x: number;
  y: number;
  width: number;
  height: number;
}

export type CoverageLayoutItem = CoverageAssetLayoutItem | CoveragePagerItem;

export interface CoverageGroupLayout {
  groups: CoverageGroupBox[];
  items: CoverageLayoutItem[];
  edges: CoverageGraphEdge[];
}

const CARD_W = 312;
const CONTEXT_CARD_W = 224;
const CONTEXT_CARD_H = 58;
const CARD_GAP_X = 20;
const CARD_GAP_Y = 18;
const GROUP_PAD_X = 24;
const GROUP_PAD_TOP = 64;
const GROUP_PAD_BOTTOM = 20;
const GROUP_MIN_W = 384;
const GROUP_GAP_X = 36;
const GROUP_GAP_Y = 32;
const GROUP_PAGER_H = 56;

function gridColumnsForCount(count: number): number {
  if (count <= 1) return 1;
  if (count <= 4) return 2;
  if (count < 12) return 3;
  return 4;
}

export function estimateTextWidthPx(text: string, asciiPx = 6.5, widePx = 12): number {
  let width = 0;
  for (const ch of text) {
    width += WIDE_CHAR_RE.test(ch) ? widePx : asciiPx;
  }
  return width;
}

export function estimateAssetCardHeight(
  summary: AssetCoverageSummary | null,
  options?: { locale?: string; extraBadgeLabel?: string },
): number {
  const cjk = options?.locale?.toLowerCase().startsWith("zh") ?? false;
  if (!summary) return cjk ? 104 : 94;

  const visible = summary.domains.slice(0, MAX_CARD_DOMAIN_BADGES);
  const extra = summary.domains.length > MAX_CARD_DOMAIN_BADGES ? 1 : 0;
  let rows = visible.length + extra > 0 ? 1 : 0;
  let lineW = 0;
  const maxLineW = CARD_W - 28;

  for (const d of visible) {
    const label = d.label || formatCoverageDomainLabel(d.domain);
    const pillW = Math.min(136, 28 + estimateTextWidthPx(label, 6.6, 11.8));
    if (lineW > 0 && lineW + 4 + pillW > maxLineW) {
      rows++;
      lineW = pillW;
    } else {
      lineW = lineW > 0 ? lineW + 4 + pillW : pillW;
    }
  }
  if (extra > 0) {
    const extraW = Math.max(60, 18 + estimateTextWidthPx(options?.extraBadgeLabel ?? "+9 more", 6.6, 11.8));
    if (lineW > 0 && lineW + 4 + extraW > maxLineW) rows++;
  }

  const hasRelRow = summary.claim_record_count > 0 || summary.intent_count > 0 || summary.finding_domain_count > 0;

  const baseHeader = cjk ? 78 : 72;
  const summaryRow = cjk ? 28 : 24;
  const relRowH = cjk ? 24 : 20;
  const relRow = hasRelRow ? relRowH : 0;
  const badgeRowH = cjk ? 28 : 25;
  const safetyPad = cjk ? 14 : 10;

  return baseHeader + summaryRow + relRow + rows * badgeRowH + safetyPad;
}

const VALID_NODE_KINDS = new Set<CoverageGraphNode["kind"]>([
  "company",
  "root_domain",
  "subdomain",
  "ip",
  "service",
  "app",
  "endpoint",
]);

function fallbackNodeFromSummary(summary: AssetCoverageSummary): CoverageGraphNode {
  const kind: CoverageGraphNode["kind"] = VALID_NODE_KINDS.has(summary.asset_type as CoverageGraphNode["kind"])
    ? (summary.asset_type as CoverageGraphNode["kind"])
    : "endpoint";
  return {
    key: `a:${summary.asset_id}`,
    kind,
    label: summary.asset_label || `#${summary.asset_id}`,
    tested: summary.covered_count > 0,
    in_scope: true,
    asset_id: summary.asset_id,
    url: kind === "endpoint" || kind === "service" ? summary.asset_label : undefined,
    domain: kind === "root_domain" || kind === "subdomain" ? summary.asset_label : undefined,
    ip: kind === "ip" ? summary.asset_label : undefined,
  };
}

export function buildCoverageGroupLayout(input: {
  graphNodes: ReadonlyArray<CoverageGraphNode>;
  graphEdges: ReadonlyArray<CoverageGraphEdge>;
  coverageStatus: "loading" | "ready" | "error";
  stateTotals: ReadonlyArray<AssetCoverageStateTotals>;
  loadedByState: Readonly<Partial<Record<AssetCoverageState, ReadonlyArray<AssetCoverageSummary>>>>;
  stateHasMore?: Readonly<Partial<Record<AssetCoverageState, boolean>>>;
  loadingStates?: Readonly<Partial<Record<AssetCoverageState, boolean>>>;
  stateErrors?: Readonly<Partial<Record<AssetCoverageState, string>>>;
  coverageStale?: boolean;
  unknownVisibleLimit?: number;
  pageSize?: number;
  locale?: string;
}): CoverageGroupLayout {
  const pageSize = Math.max(1, input.pageSize ?? DEFAULT_GROUP_PAGE_SIZE);
  const graphByAssetId = new Map<number, CoverageGraphNode>();
  const companyContext: CoverageGraphNode[] = [];
  const otherContext: CoverageGraphNode[] = [];
  const inScopeGraphNodes: CoverageGraphNode[] = [];

  for (const n of input.graphNodes) {
    if (n.asset_id && n.asset_id > 0) graphByAssetId.set(n.asset_id, n);
    if (!n.in_scope || !n.asset_id) {
      if (n.kind === "company") companyContext.push(n);
      else otherContext.push(n);
    } else {
      inScopeGraphNodes.push(n);
    }
  }

  const groups: CoverageGroupBox[] = [];
  const items: CoverageLayoutItem[] = [];
  const visibleNodeIds = new Set<string>();

  type MeasuredGroup = {
    box: Omit<CoverageGroupBox, "x" | "y">;
    children: CoverageLayoutItem[];
  };
  const measured: MeasuredGroup[] = [];

  if (input.coverageStatus === "ready") {
    const totalsByState = new Map<AssetCoverageState, AssetCoverageStateTotals>();
    for (const t of input.stateTotals) totalsByState.set(t.state, t);

    const loadedAssetIds = new Set<number>();
    let anyStateHasMore = false;
    for (const state of ASSET_COVERAGE_STATE_ORDER) {
      const loaded = input.loadedByState[state] ?? [];
      for (const s of loaded) loadedAssetIds.add(s.asset_id);
      const tot = totalsByState.get(state);
      const totalCount = Math.max(tot?.asset_count ?? 0, loaded.length);
      if (input.stateHasMore?.[state] || totalCount > loaded.length) anyStateHasMore = true;
    }

    // Only classify unmatched in-scope graph nodes as outside domain scope when all states loaded cleanly.
    // When a coverage refresh failed (coverageStale), surface unmatched in-scope nodes as unknown instead of out-of-scope.
    const staleUnknownNodes: CoverageGraphNode[] = [];
    if (!anyStateHasMore) {
      for (const n of inScopeGraphNodes) {
        if (n.asset_id && !loadedAssetIds.has(n.asset_id)) {
          if (input.coverageStale) staleUnknownNodes.push(n);
          else otherContext.push(n);
        }
      }
    }

    for (const state of ASSET_COVERAGE_STATE_ORDER) {
      const loaded = input.loadedByState[state] ?? [];
      const tot = totalsByState.get(state);
      const totalCount = Math.max(tot?.asset_count ?? 0, loaded.length);
      if (totalCount === 0 && loaded.length === 0) continue;

      const innerCols = gridColumnsForCount(Math.max(1, loaded.length));
      const innerGridW = innerCols * CARD_W + (innerCols - 1) * CARD_GAP_X;
      const width = Math.max(GROUP_MIN_W, GROUP_PAD_X * 2 + innerGridW);
      const contentPadX = Math.floor((width - innerGridW) / 2);
      const rowCount = Math.ceil(loaded.length / innerCols);
      const rowHeights = Array.from({ length: rowCount }, () => 0);
      const entryHeights = loaded.map((s) => estimateAssetCardHeight(s, { locale: input.locale }));
      loaded.forEach((_s, idx) => {
        const r = Math.floor(idx / innerCols);
        rowHeights[r] = Math.max(rowHeights[r], entryHeights[idx]);
      });

      const rowY: number[] = [];
      let curY = GROUP_PAD_TOP;
      for (let r = 0; r < rowCount; r++) {
        rowY.push(curY);
        curY += rowHeights[r] + (r < rowCount - 1 ? CARD_GAP_Y : 0);
      }

      const groupId = `group:${state}`;
      const children: CoverageLayoutItem[] = loaded.map((summary, idx) => {
        const col = idx % innerCols;
        const row = Math.floor(idx / innerCols);
        const node = graphByAssetId.get(summary.asset_id) ?? fallbackNodeFromSummary(summary);
        visibleNodeIds.add(node.key);
        return {
          id: node.key,
          kind: "asset",
          node,
          summary,
          coverageStatus: "ready",
          parentGroupId: groupId,
          x: contentPadX + col * (CARD_W + CARD_GAP_X),
          y: rowY[row],
          width: CARD_W,
          height: entryHeights[idx],
        };
      });

      const remainingCount = Math.max(0, totalCount - loaded.length);
      const stateErr = input.stateErrors?.[state];
      const showPager = remainingCount > 0 || Boolean(input.stateHasMore?.[state]) || Boolean(stateErr);
      if (showPager) {
        const pagerY = rowCount > 0 ? curY + CARD_GAP_Y : GROUP_PAD_TOP;
        const pagerW = width - GROUP_PAD_X * 2;
        children.push({
          id: `pager:${state}`,
          kind: "pager",
          parentGroupId: groupId,
          state,
          loadedCount: loaded.length,
          totalCount,
          remainingCount,
          nextBatchCount: remainingCount > 0 ? Math.min(remainingCount, pageSize) : pageSize,
          loading: Boolean(input.loadingStates?.[state]),
          error: stateErr,
          x: GROUP_PAD_X,
          y: pagerY,
          width: pagerW,
          height: GROUP_PAGER_H,
        });
        curY = pagerY + GROUP_PAGER_H;
      }

      measured.push({
        box: {
          id: groupId,
          kind: "state",
          state,
          width,
          height: curY + GROUP_PAD_BOTTOM,
          assetCount: totalCount,
          loadedCount: loaded.length,
          coveredSum: tot?.covered_sum ?? loaded.reduce((s, a) => s + a.covered_count, 0),
          denominatorSum: tot?.denominator_sum ?? loaded.reduce((s, a) => s + a.denominator, 0),
          approvedNASum: tot?.approved_na_sum ?? loaded.reduce((s, a) => s + a.approved_na_count, 0),
          inFlightSum: tot?.in_flight_sum ?? loaded.reduce((s, a) => s + a.in_flight_count, 0),
          blockedSum: tot?.blocked_sum ?? loaded.reduce((s, a) => s + a.blocked_count, 0),
          retryBlockedSum: tot?.retry_blocked_sum ?? loaded.reduce((s, a) => s + a.retry_blocked_count, 0),
        },
        children,
      });
    }

    if (staleUnknownNodes.length > 0) {
      const sorted = [...staleUnknownNodes].sort(
        (a, b) => a.label.localeCompare(b.label) || (a.asset_id ?? 0) - (b.asset_id ?? 0),
      );
      const innerCols = gridColumnsForCount(sorted.length);
      const innerGridW = innerCols * CARD_W + (innerCols - 1) * CARD_GAP_X;
      const width = Math.max(GROUP_MIN_W, GROUP_PAD_X * 2 + innerGridW);
      const contentPadX = Math.floor((width - innerGridW) / 2);
      const cardH = estimateAssetCardHeight(null, { locale: input.locale });
      const rowCount = Math.ceil(sorted.length / innerCols);
      const groupId = "group:unknown";
      const children: CoverageLayoutItem[] = sorted.map((node, idx) => {
        const col = idx % innerCols;
        const row = Math.floor(idx / innerCols);
        visibleNodeIds.add(node.key);
        return {
          id: node.key,
          kind: "asset",
          node,
          summary: null,
          coverageStatus: "error",
          parentGroupId: groupId,
          x: contentPadX + col * (CARD_W + CARD_GAP_X),
          y: GROUP_PAD_TOP + row * (cardH + CARD_GAP_Y),
          width: CARD_W,
          height: cardH,
        };
      });
      const curY = GROUP_PAD_TOP + rowCount * cardH + Math.max(0, rowCount - 1) * CARD_GAP_Y;
      measured.push({
        box: {
          id: groupId,
          kind: "unknown",
          unknownStatus: "error",
          width,
          height: curY + GROUP_PAD_BOTTOM,
          assetCount: sorted.length,
          loadedCount: sorted.length,
          coveredSum: 0,
          denominatorSum: 0,
          approvedNASum: 0,
          inFlightSum: 0,
          blockedSum: 0,
          retryBlockedSum: 0,
        },
        children,
      });
    }
  } else if (inScopeGraphNodes.length > 0) {
    // Loading or error fallback: keep all in-scope graph assets visible in a neutral container.
    const sorted = [...inScopeGraphNodes].sort(
      (a, b) => a.label.localeCompare(b.label) || (a.asset_id ?? 0) - (b.asset_id ?? 0),
    );
    const limit = Math.max(pageSize, input.unknownVisibleLimit ?? pageSize);
    const shown = sorted.slice(0, limit);
    const innerCols = gridColumnsForCount(shown.length);
    const innerGridW = innerCols * CARD_W + (innerCols - 1) * CARD_GAP_X;
    const width = Math.max(GROUP_MIN_W, GROUP_PAD_X * 2 + innerGridW);
    const contentPadX = Math.floor((width - innerGridW) / 2);
    const cardH = estimateAssetCardHeight(null, { locale: input.locale });
    const rowCount = Math.ceil(shown.length / innerCols);
    const groupId = "group:unknown";

    const children: CoverageLayoutItem[] = shown.map((node, idx) => {
      const col = idx % innerCols;
      const row = Math.floor(idx / innerCols);
      visibleNodeIds.add(node.key);
      return {
        id: node.key,
        kind: "asset",
        node,
        summary: null,
        coverageStatus: input.coverageStatus,
        parentGroupId: groupId,
        x: contentPadX + col * (CARD_W + CARD_GAP_X),
        y: GROUP_PAD_TOP + row * (cardH + CARD_GAP_Y),
        width: CARD_W,
        height: cardH,
      };
    });

    let curY = GROUP_PAD_TOP + rowCount * cardH + Math.max(0, rowCount - 1) * CARD_GAP_Y;
    const remainingCount = Math.max(0, sorted.length - shown.length);
    if (remainingCount > 0) {
      const pagerY = curY + CARD_GAP_Y;
      children.push({
        id: "pager:unknown",
        kind: "pager",
        parentGroupId: groupId,
        isUnknown: true,
        loadedCount: shown.length,
        totalCount: sorted.length,
        remainingCount,
        nextBatchCount: Math.min(remainingCount, pageSize),
        loading: false,
        x: GROUP_PAD_X,
        y: pagerY,
        width: width - GROUP_PAD_X * 2,
        height: GROUP_PAGER_H,
      });
      curY = pagerY + GROUP_PAGER_H;
    }

    measured.push({
      box: {
        id: groupId,
        kind: "unknown",
        unknownStatus: input.coverageStatus,
        width,
        height: curY + GROUP_PAD_BOTTOM,
        assetCount: sorted.length,
        loadedCount: shown.length,
        coveredSum: 0,
        denominatorSum: 0,
        approvedNASum: 0,
        inFlightSum: 0,
        blockedSum: 0,
        retryBlockedSum: 0,
      },
      children,
    });
  }

  const groupCols = gridColumnsForCount(measured.length);
  let gridWidth = 0;
  for (let i = 0; i < measured.length; i += groupCols) {
    const rowSlice = measured.slice(i, i + groupCols);
    const w = rowSlice.reduce((sum, g, idx) => sum + g.box.width + (idx > 0 ? GROUP_GAP_X : 0), 0);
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
      tier.forEach((node, idx) => {
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        visibleNodeIds.add(node.key);
        items.push({
          id: node.key,
          kind: "asset",
          node,
          summary: null,
          coverageStatus: input.coverageStatus,
          parentGroupId: null,
          x: startX + col * (CONTEXT_CARD_W + CARD_GAP_X),
          y: tierY + row * (CONTEXT_CARD_H + CARD_GAP_Y),
          width: CONTEXT_CARD_W,
          height: CONTEXT_CARD_H,
        });
      });
      const tierRows = Math.ceil(tier.length / cols);
      tierY += tierRows * CONTEXT_CARD_H + (tierRows - 1) * CARD_GAP_Y + CARD_GAP_Y + 8;
    }
    groupsTopY = tierY + 14;
  }

  let rowY = groupsTopY;
  for (let i = 0; i < measured.length; i += groupCols) {
    const rowSlice = measured.slice(i, i + groupCols);
    const maxH = Math.max(...rowSlice.map((g) => g.box.height));
    let curX = 0;
    for (const g of rowSlice) {
      groups.push({ ...g.box, x: curX, y: rowY });
      items.push(...g.children);
      curX += g.box.width + GROUP_GAP_X;
    }
    rowY += maxH + GROUP_GAP_Y;
  }

  const edges = input.graphEdges.filter((e) => visibleNodeIds.has(e.src) && visibleNodeIds.has(e.dst));

  return { groups, items, edges };
}
