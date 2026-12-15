import { parseIntentCoverageTargets } from "./domain-coverage.ts";
import type { AssetCoverageState, AssetCoverageSummary, AssetCoverageSummaryPage, TaskNode } from "./types.ts";

export const EXPLORATION_COVERAGE_PER_STATE_LIMIT = 50;
const COVERAGE_STATE_ORDER: readonly AssetCoverageState[] = [
  "in_flight",
  "blocked",
  "partial",
  "covered",
  "untested",
  "not_applicable",
];

export type ExplorationAssetCoverageStatus = "disabled" | "loading" | "ready" | "error";

export interface ExplorationAssetCoverageState {
  status: ExplorationAssetCoverageStatus;
  enabled?: boolean;
  summaries: Readonly<Record<string, AssetCoverageSummary>>;
  error: string | null;
}

export interface IntentCoverageAssetGroup {
  assetId: number;
  assetLabel: string;
  hasResolvedLabel: boolean;
  intentIds: string[];
}

export interface ExplorationAssetCoveragePageParams {
  state?: string;
  page?: number;
  pageSize?: number;
  perStateLimit?: number;
}

export function initialExplorationAssetCoverageState(enabled: boolean): ExplorationAssetCoverageState {
  return { status: enabled ? "loading" : "disabled", summaries: {}, error: null };
}

export function collectIntentCoverageAssetGroups(
  nodes: ReadonlyArray<TaskNode>,
  assetLabels?: Readonly<Record<string, string>>,
): IntentCoverageAssetGroup[] {
  const grouped = new Map<
    number,
    { assetLabel: string; hasResolvedLabel: boolean; intentIds: string[]; seen: Set<string> }
  >();
  // Include an intent in every asset group it targets so no group omits a related intent.
  for (const node of nodes) {
    if (node.type !== "intent") continue;
    const targets = parseIntentCoverageTargets(node, assetLabels);
    if (targets.length === 0) continue;
    const seenAssets = new Set<number>();
    for (const target of targets) {
      if (seenAssets.has(target.assetId)) continue;
      seenAssets.add(target.assetId);
      let entry = grouped.get(target.assetId);
      if (!entry) {
        entry = {
          assetLabel: target.assetLabel,
          hasResolvedLabel: target.hasResolvedLabel,
          intentIds: [],
          seen: new Set(),
        };
        grouped.set(target.assetId, entry);
      } else if (!entry.hasResolvedLabel && target.hasResolvedLabel) {
        entry.assetLabel = target.assetLabel;
        entry.hasResolvedLabel = true;
      }
      if (!entry.seen.has(node.id)) {
        entry.seen.add(node.id);
        entry.intentIds.push(node.id);
      }
    }
  }
  return [...grouped.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([assetId, entry]) => ({
      assetId,
      assetLabel: entry.assetLabel,
      hasResolvedLabel: entry.hasResolvedLabel,
      intentIds: entry.intentIds,
    }));
}

// Fetch exact per-asset summaries from the bounded server APIs. The first request gets the
// server-ranked head of every state; missing referenced assets are followed through explicit
// server state pages until found, exhausted, or errored. No client-side coverage rollup.
export async function fetchExplorationAssetCoverageSummaries(
  neededAssetIds: ReadonlyArray<number>,
  fetchPage: (params?: ExplorationAssetCoveragePageParams) => Promise<AssetCoverageSummaryPage>,
  limits?: { perStateLimit?: number },
): Promise<{ enabled: boolean; summaries: Record<string, AssetCoverageSummary> }> {
  const ids = [...new Set(neededAssetIds.filter((id) => Number.isSafeInteger(id) && id > 0))];
  if (ids.length === 0) return { enabled: true, summaries: {} };
  const perStateLimit = Math.min(Math.max(1, limits?.perStateLimit ?? EXPLORATION_COVERAGE_PER_STATE_LIMIT), 50);
  // State page offsets must match the per-state head window, otherwise assets get skipped.
  const pageSize = perStateLimit;
  const summaries: Record<string, AssetCoverageSummary> = {};
  const addAssets = (assets: ReadonlyArray<AssetCoverageSummary> | undefined) => {
    for (const asset of assets ?? []) summaries[String(asset.asset_id)] = asset;
  };
  const missingIds = () => ids.filter((id) => !summaries[String(id)]);

  const head = await fetchPage({ perStateLimit });
  if (!head.enabled) return { enabled: false, summaries: {} };
  addAssets(head.assets);
  if (missingIds().length === 0) return { enabled: true, summaries };

  const loadedByState: Partial<Record<AssetCoverageState, number>> = {};
  for (const asset of head.assets ?? []) {
    loadedByState[asset.state] = (loadedByState[asset.state] ?? 0) + 1;
  }
  const totalsByState = new Map<string, number>();
  for (const total of head.state_totals ?? []) totalsByState.set(total.state, total.asset_count);
  const statesToPage = COVERAGE_STATE_ORDER.filter((state) => {
    if (head.state_has_more?.[state]) return true;
    const total = totalsByState.get(state) ?? 0;
    return total > (loadedByState[state] ?? 0);
  });

  for (const state of statesToPage) {
    let page = 2;
    while (missingIds().length > 0) {
      const resp = await fetchPage({ state, page, pageSize });
      if (!resp.enabled) return { enabled: false, summaries: {} };
      addAssets(resp.assets);
      if (!resp.has_more) break;
      page += 1;
      if (page > 1000) break;
    }
    if (missingIds().length === 0) break;
  }
  return { enabled: true, summaries };
}
