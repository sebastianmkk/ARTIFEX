"use client";

import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge as RFEdge,
  type Node as RFNode,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import * as React from "react";

import {
  AlertTriangle,
  AppWindow,
  Building2,
  ChevronDown,
  Globe,
  Link2,
  Loader2,
  type LucideIcon,
  Radio,
  RefreshCw,
  Server,
  Waypoints,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import type { MessageKey } from "@/i18n/catalog";
import { translate as swt } from "@/i18n/runtime";
import {
  ASSET_COVERAGE_STATE_ORDER,
  type AssetCoverageDetail,
  type AssetCoverageRelationship,
  type AssetCoverageState,
  type AssetCoverageStateTotals,
  type AssetCoverageSummary,
  type AssetDomainEffectiveStatus,
  buildCoverageGroupLayout,
  type CoverageGroupBox,
  type CoveragePagerItem,
  DEFAULT_GROUP_PAGE_SIZE,
  formatAssetCoverageCompactSummary,
  getBlockedRetryStatus,
  MAX_CARD_DOMAIN_BADGES,
  resolveDomainRelationshipsWithRefs,
} from "@/lib/asset-coverage-graph";
import { claimApprovalKind, formatCoverageDomainLabel } from "@/lib/domain-coverage";
import type { CoverageAssetRefs, CoverageGraphEdge, CoverageGraphNode } from "@/lib/types";
import { cn } from "@/lib/utils";

type Kind = CoverageGraphNode["kind"];

type KindMeta = { label: string; icon: LucideIcon; iconBg: string };

const ASSET_KIND_META: Record<Kind, KindMeta> = {
  company: {
    get label() {
      return swt("interface.m0568");
    },
    icon: Building2,
    iconBg: "bg-slate-500",
  },
  root_domain: {
    get label() {
      return swt("interface.m0142");
    },
    icon: Globe,
    iconBg: "bg-indigo-500",
  },
  subdomain: {
    get label() {
      return swt("interface.m0143");
    },
    icon: Waypoints,
    iconBg: "bg-blue-500",
  },
  ip: { label: "IP", icon: Server, iconBg: "bg-cyan-600" },
  service: {
    get label() {
      return swt("interface.m0145");
    },
    icon: Radio,
    iconBg: "bg-amber-500",
  },
  app: {
    get label() {
      return swt("english.e066");
    },
    icon: AppWindow,
    iconBg: "bg-fuchsia-500",
  },
  endpoint: {
    get label() {
      return swt("interface.m0146");
    },
    icon: Link2,
    iconBg: "bg-rose-500",
  },
};

export type CoverageStateStyle = {
  labelKey: MessageKey;
  hex: string;
  dot: string;
  swatch: string;
  groupContainer: string;
  groupHeaderPill: string;
  cardBorder: string;
  badge: string;
  rowAccent: string;
};

export const COVERAGE_STATE_META: Record<AssetCoverageState, CoverageStateStyle> = {
  in_flight: {
    labelKey: "app.dcInFlight",
    hex: "#0ea5e9",
    dot: "bg-sky-500 dark:bg-sky-400",
    swatch: "border-[3px] border-sky-500 bg-sky-100/80 dark:border-sky-400 dark:bg-sky-950/60",
    groupContainer:
      "rounded-3xl border-[4px] border-sky-500 bg-sky-50/80 shadow-md ring-4 ring-sky-500/15 dark:border-sky-400 dark:bg-sky-950/35 dark:ring-sky-400/15",
    groupHeaderPill: "bg-sky-600 text-white dark:bg-sky-500 dark:text-neutral-950",
    cardBorder: "border-2 border-sky-500 shadow-sky-500/10 dark:border-sky-400 dark:shadow-sky-400/10",
    badge: "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:border-sky-400/40 dark:bg-sky-400/15 dark:text-sky-300",
    rowAccent: "border-l-[3px] border-l-sky-500 dark:border-l-sky-400",
  },
  blocked: {
    labelKey: "app.dcGraphLegendBlockedRetry",
    hex: "#f43f5e",
    dot: "bg-rose-500 dark:bg-rose-400",
    swatch: "border-[3px] border-rose-500 bg-rose-100/80 dark:border-rose-400 dark:bg-rose-950/60",
    groupContainer:
      "rounded-3xl border-[4px] border-rose-500 bg-rose-50/80 shadow-md ring-4 ring-rose-500/15 dark:border-rose-400 dark:bg-rose-950/35 dark:ring-rose-400/15",
    groupHeaderPill: "bg-rose-600 text-white dark:bg-rose-500 dark:text-white",
    cardBorder: "border-2 border-rose-500 shadow-rose-500/10 dark:border-rose-400 dark:shadow-rose-400/10",
    badge:
      "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:border-rose-400/40 dark:bg-rose-400/15 dark:text-rose-300",
    rowAccent: "border-l-[3px] border-l-rose-500 dark:border-l-rose-400",
  },
  partial: {
    labelKey: "app.dcPartial",
    hex: "#f59e0b",
    dot: "bg-amber-500 dark:bg-amber-400",
    swatch: "border-[3px] border-amber-500 bg-amber-100/80 dark:border-amber-400 dark:bg-amber-950/60",
    groupContainer:
      "rounded-3xl border-[4px] border-amber-500 bg-amber-50/80 shadow-md ring-4 ring-amber-500/15 dark:border-amber-400 dark:bg-amber-950/35 dark:ring-amber-400/15",
    groupHeaderPill: "bg-amber-500 text-neutral-950 dark:bg-amber-400 dark:text-neutral-950",
    cardBorder: "border-2 border-amber-500 shadow-amber-500/10 dark:border-amber-400 dark:shadow-amber-400/10",
    badge:
      "border-amber-500/40 bg-amber-500/15 text-amber-800 dark:border-amber-400/40 dark:bg-amber-400/15 dark:text-amber-300",
    rowAccent: "border-l-[3px] border-l-amber-500 dark:border-l-amber-400",
  },
  covered: {
    labelKey: "app.dcCovered",
    hex: "#10b981",
    dot: "bg-emerald-500 dark:bg-emerald-400",
    swatch: "border-[3px] border-emerald-500 bg-emerald-100/80 dark:border-emerald-400 dark:bg-emerald-950/60",
    groupContainer:
      "rounded-3xl border-[4px] border-emerald-500 bg-emerald-50/80 shadow-md ring-4 ring-emerald-500/15 dark:border-emerald-400 dark:bg-emerald-950/35 dark:ring-emerald-400/15",
    groupHeaderPill: "bg-emerald-600 text-white dark:bg-emerald-500 dark:text-neutral-950",
    cardBorder: "border-2 border-emerald-500 shadow-emerald-500/10 dark:border-emerald-400 dark:shadow-emerald-400/10",
    badge:
      "border-emerald-500/40 bg-emerald-500/15 text-emerald-700 dark:border-emerald-400/40 dark:bg-emerald-400/15 dark:text-emerald-300",
    rowAccent: "border-l-[3px] border-l-emerald-500 dark:border-l-emerald-400",
  },
  untested: {
    labelKey: "app.dcUntested",
    hex: "#64748b",
    dot: "bg-slate-400 dark:bg-slate-500",
    swatch: "border-[3px] border-slate-400 bg-slate-100 dark:border-slate-500 dark:bg-slate-900/70",
    groupContainer:
      "rounded-3xl border-[4px] border-slate-400 bg-slate-100/80 shadow-md ring-4 ring-slate-400/15 dark:border-slate-500 dark:bg-slate-900/55 dark:ring-slate-500/15",
    groupHeaderPill: "bg-slate-600 text-white dark:bg-slate-500 dark:text-white",
    cardBorder: "border-2 border-slate-400 shadow-slate-400/10 dark:border-slate-500 dark:shadow-slate-500/10",
    badge:
      "border-slate-400/40 bg-slate-500/10 text-slate-700 dark:border-slate-500/50 dark:bg-slate-500/20 dark:text-slate-300",
    rowAccent: "border-l-[3px] border-l-slate-400 dark:border-l-slate-500",
  },
  not_applicable: {
    labelKey: "app.dcNotApplicable",
    hex: "#8b5cf6",
    dot: "bg-violet-500 dark:bg-violet-400",
    swatch:
      "border-[3px] border-dashed border-violet-500 bg-violet-100/70 dark:border-violet-400 dark:bg-violet-950/60",
    groupContainer:
      "rounded-3xl border-[4px] border-dashed border-violet-500 bg-violet-50/75 shadow-md ring-4 ring-violet-500/15 dark:border-violet-400 dark:bg-violet-950/35 dark:ring-violet-400/15",
    groupHeaderPill: "bg-violet-600 text-white dark:bg-violet-500 dark:text-white",
    cardBorder:
      "border-2 border-dashed border-violet-500 shadow-violet-500/10 dark:border-violet-400 dark:shadow-violet-400/10",
    badge:
      "border-violet-500/40 bg-violet-500/15 text-violet-700 dark:border-violet-400/40 dark:bg-violet-400/15 dark:text-violet-300",
    rowAccent: "border-l-[3px] border-l-violet-500 dark:border-l-violet-400",
  },
};

export function formatAssetStateBadgeLabel(
  summary: Pick<AssetCoverageSummary, "state" | "blocked_count" | "retry_blocked_count">,
  t: (key: MessageKey, vars?: Record<string, string | number>) => string,
): string {
  if (summary.state === "blocked") {
    const retryStatus = getBlockedRetryStatus(summary.blocked_count, summary.retry_blocked_count);
    if (retryStatus === "all") return t("app.dcGraphRetryReady");
    if (retryStatus === "partial") {
      return t("app.dcGraphBlockedMixedRetry", {
        retry: summary.retry_blocked_count,
        total: summary.blocked_count,
      });
    }
    return t("app.dcBlocked");
  }
  return t(COVERAGE_STATE_META[summary.state].labelKey);
}

export function domainStatusStyle(status: AssetDomainEffectiveStatus): {
  state: AssetCoverageState;
  labelKey: MessageKey;
} {
  switch (status) {
    case "covered":
      return { state: "covered", labelKey: "app.dcCovered" };
    case "in_flight":
      return { state: "in_flight", labelKey: "app.dcInFlight" };
    case "retry_blocked":
      return { state: "blocked", labelKey: "app.dcRetryBlocked" };
    case "blocked":
      return { state: "blocked", labelKey: "app.dcBlocked" };
    case "partial":
      return { state: "partial", labelKey: "app.dcPartial" };
    case "not_applicable":
      return { state: "not_applicable", labelKey: "app.dcNotApplicable" };
    case "pending_na":
      return { state: "untested", labelKey: "app.dcPendingNA" };
    default:
      return { state: "untested", labelKey: "app.dcUntested" };
  }
}

function firstText(...values: Array<string | undefined>): string {
  for (const v of values) {
    if (v?.trim()) return v.trim();
  }
  return "";
}

function compactAssetLabel(node: CoverageGraphNode): string {
  if (node.kind === "service") {
    const base = firstText(node.domain, node.ip, node.label);
    const hostPort = node.port ? `${base}:${node.port}` : base;
    const extras: string[] = [];
    if (node.page_title) extras.push(node.page_title);
    if (node.status_code) extras.push(String(node.status_code));
    return extras.length ? `${hostPort} · ${extras.join(" · ")}` : hostPort;
  }
  if (node.kind === "endpoint" && node.url) {
    try {
      const parsed = new URL(node.url);
      return `${parsed.host}${parsed.pathname || "/"}`;
    } catch {
      return node.label;
    }
  }
  return node.label;
}

type GroupNodeData = { group: CoverageGroupBox };
type AssetNodeData = {
  node: CoverageGraphNode;
  summary: AssetCoverageSummary | null;
  coverageStatus: "ready" | "loading" | "error";
  kindLabel: string;
  iconBg: string;
  Icon: LucideIcon;
  onSelect?: (node: CoverageGraphNode) => void;
};
type PagerNodeData = {
  pager: CoveragePagerItem;
  onLoadMore?: () => void;
};

export function CoverageGroupNode({ data }: { data: GroupNodeData }) {
  "use no memo";
  const { t } = useI18n();
  const { group } = data;
  const assetCountLabel =
    group.assetCount === 1 ? t("app.dcGraphGroupAssetOne") : t("app.dcGraphGroupAssets", { count: group.assetCount });

  if (group.kind === "unknown") {
    const isErr = group.unknownStatus === "error";
    return (
      <div
        data-coverage-group="unknown"
        data-unknown-status={group.unknownStatus ?? "loading"}
        className="pointer-events-none h-full w-full select-none rounded-3xl border-[4px] border-neutral-400 border-dashed bg-neutral-100/80 p-4 shadow-md dark:border-neutral-600 dark:bg-neutral-900/55"
      >
        <div className="flex flex-nowrap items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2">
            <span className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full bg-neutral-600 px-2.5 py-1 font-bold text-white text-xs tracking-tight dark:bg-neutral-500">
              {isErr ? <AlertTriangle className="size-3" /> : <Loader2 className="size-3 animate-spin" />}
              {isErr ? t("app.dcGraphUnknown") : t("app.dcGraphLoading")}
            </span>
            <span className="shrink-0 whitespace-nowrap font-semibold text-foreground text-xs tabular-nums">
              {assetCountLabel}
            </span>
          </div>
          <span className="shrink-0 whitespace-nowrap rounded-full bg-white/85 px-2.5 py-0.5 font-medium font-mono text-[11px] text-muted-foreground tabular-nums dark:bg-neutral-900/85">
            {t("app.dcGraphUnknownShort")}
          </span>
        </div>
      </div>
    );
  }

  const state = group.state ?? "untested";
  const style = COVERAGE_STATE_META[state];
  let metric = `${group.coveredSum}/${group.denominatorSum}`;
  if (state === "not_applicable") {
    metric = t("app.dcGraphSummaryNA", { count: group.approvedNASum });
  } else if (state === "in_flight" && group.inFlightSum > 0) {
    metric = `${group.inFlightSum} ${t("app.dcInFlight")} · ${metric}`;
  } else if (state === "blocked") {
    const retryStatus = getBlockedRetryStatus(group.blockedSum, group.retryBlockedSum);
    if (retryStatus === "all") {
      metric = `${group.retryBlockedSum} ${t("app.dcGraphRetryReady")} · ${metric}`;
    } else if (retryStatus === "partial") {
      metric = `${group.retryBlockedSum}/${group.blockedSum} ${t("app.dcGraphRetryReady")} · ${metric}`;
    } else {
      metric = t("app.dcGraphSummaryCovered", { covered: group.coveredSum, denom: group.denominatorSum });
    }
  } else {
    metric = t("app.dcGraphSummaryCovered", {
      covered: group.coveredSum,
      denom: group.denominatorSum,
    });
  }

  return (
    <div
      data-coverage-group={state}
      data-group-total={String(group.assetCount)}
      data-group-loaded={String(group.loadedCount)}
      className={cn("pointer-events-none h-full w-full select-none p-4", style.groupContainer)}
    >
      <div className="flex flex-nowrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <span
            className={cn(
              "inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-1 font-bold text-xs tracking-tight shadow-xs",
              style.groupHeaderPill,
            )}
          >
            <span
              className={cn(
                "size-1.5 shrink-0 rounded-full bg-current opacity-90",
                state === "in_flight" && "animate-pulse",
              )}
            />
            {t(style.labelKey)}
          </span>
          <span className="shrink-0 whitespace-nowrap font-semibold text-foreground text-xs tabular-nums">
            {assetCountLabel}
          </span>
        </div>
        <span className="shrink-0 whitespace-nowrap rounded-full bg-white/85 px-2.5 py-0.5 font-medium font-mono text-[11px] text-muted-foreground tabular-nums dark:bg-neutral-900/85">
          {metric}
        </span>
      </div>
    </div>
  );
}

export function AssetCoverageNode({ data, selected }: { data: AssetNodeData; selected?: boolean }) {
  "use no memo";
  const { t } = useI18n();
  const { node, summary, coverageStatus, kindLabel, iconBg, Icon, onSelect } = data;
  const isContext = !node.in_scope || (coverageStatus === "ready" && !summary);
  const isUnknownInScope = node.in_scope && !summary && coverageStatus !== "ready";
  const stateStyle = summary ? COVERAGE_STATE_META[summary.state] : null;
  const label = compactAssetLabel(node) || kindLabel;

  const visibleDomains = summary ? summary.domains.slice(0, MAX_CARD_DOMAIN_BADGES) : [];
  const hiddenDomainCount = summary ? Math.max(0, summary.domains.length - visibleDomains.length) : 0;

  const relParts: string[] = [];
  if (summary) {
    if (summary.claim_record_count > 0) {
      relParts.push(
        summary.claim_record_count === 1
          ? t("app.dcGraphCardClaimOne")
          : t("app.dcGraphCardClaims", { count: summary.claim_record_count }),
      );
    }
    if (summary.intent_count > 0) {
      relParts.push(
        summary.intent_count === 1
          ? t("app.dcGraphCardIntentOne")
          : t("app.dcGraphCardIntents", { count: summary.intent_count }),
      );
    }
    if (summary.finding_domain_count > 0) {
      relParts.push(
        summary.finding_domain_count === 1
          ? t("app.dcGraphCardFindingOne")
          : t("app.dcGraphCardFindings", { count: summary.finding_domain_count }),
      );
    }
  }

  let cardDataState = "out_of_scope";
  if (summary) cardDataState = summary.state;
  else if (isUnknownInScope) cardDataState = coverageStatus === "loading" ? "loading" : "unknown";

  let cardFrameClass = cn("w-[312px]", stateStyle?.cardBorder);
  if (isContext) {
    cardFrameClass = "w-[224px] border-2 border-neutral-300 border-dashed opacity-95 dark:border-neutral-700";
  } else if (isUnknownInScope) {
    cardFrameClass = "w-[312px] border-2 border-neutral-400 border-dashed dark:border-neutral-600";
  }

  return (
    <div
      data-asset-node={String(node.asset_id ?? node.key)}
      data-coverage-state={cardDataState}
      className={cn(
        "group relative rounded-2xl bg-white shadow-sm transition-all hover:shadow-md dark:bg-neutral-900",
        cardFrameClass,
        selected && "ring-2 ring-blue-500 ring-offset-2 ring-offset-background",
      )}
    >
      <Handle
        type="target"
        position={Position.Top}
        className="!size-2 !border-2 !border-neutral-300 !bg-white dark:!border-neutral-600 dark:!bg-neutral-800 opacity-0 transition-opacity group-hover:opacity-100"
      />

      <button
        type="button"
        onClick={() => onSelect?.(node)}
        className="flex w-full cursor-pointer flex-col gap-1.5 rounded-[14px] p-3 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
      >
        <div className="flex items-start gap-2">
          <span
            className={cn(
              "mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-lg shadow-xs",
              isContext ? "bg-neutral-400 dark:bg-neutral-600" : iconBg,
            )}
          >
            <Icon className="size-3.5 text-white" />
          </span>
          <div className="min-w-0 flex-1">
            <div className="truncate font-mono font-semibold text-foreground text-xs leading-tight" title={node.label}>
              {label}
            </div>
            <div className="mt-0.5 flex items-center gap-1.5 text-[10px] text-muted-foreground">
              <span>{kindLabel}</span>
              {node.asset_id ? <span className="font-mono">#{node.asset_id}</span> : null}
            </div>
          </div>
          {summary && stateStyle && (
            <span
              data-card-state-badge="true"
              className={cn(
                "shrink-0 whitespace-nowrap rounded-full border px-2 py-0.5 font-semibold text-[10px] leading-tight",
                stateStyle.badge,
              )}
            >
              {formatAssetStateBadgeLabel(summary, t)}
            </span>
          )}
          {isUnknownInScope && (
            <span
              data-card-state-badge="true"
              className="shrink-0 whitespace-nowrap rounded-full border border-neutral-400/50 bg-neutral-500/10 px-2 py-0.5 font-semibold text-[10px] text-muted-foreground leading-tight"
            >
              {coverageStatus === "loading" ? t("app.dcGraphLoadingMore") : t("app.dcGraphUnknownShort")}
            </span>
          )}
        </div>

        {summary && (
          <div className="flex flex-col gap-0.5 border-black/[0.06] border-t pt-1.5 text-[11px] dark:border-white/10">
            <span data-coverage-summary="true" className="font-mono font-semibold text-foreground tabular-nums">
              {formatAssetCoverageCompactSummary(summary)}
            </span>
            {relParts.length > 0 && (
              <span data-card-relationships="true" className="truncate text-[10px] text-muted-foreground">
                {relParts.join(" · ")}
              </span>
            )}
          </div>
        )}

        {visibleDomains.length > 0 && (
          <div data-domain-badges="true" className="flex flex-wrap gap-1 pt-0.5">
            {visibleDomains.map((d) => {
              const ds = domainStatusStyle(d.effective_status);
              const meta = COVERAGE_STATE_META[ds.state];
              const domainLabel = d.label || formatCoverageDomainLabel(d.domain);
              const statusText = t(ds.labelKey);
              return (
                <span
                  key={d.domain}
                  data-domain-badge={d.domain}
                  data-domain-status={d.effective_status}
                  title={`${domainLabel}: ${statusText}`}
                  className={cn(
                    "inline-flex max-w-[136px] items-center gap-1 rounded-md border px-1.5 py-0.5 font-medium text-[10px] leading-tight",
                    meta.badge,
                  )}
                >
                  <span className={cn("size-1.5 shrink-0 rounded-full", meta.dot)} />
                  <span className="truncate">{domainLabel}</span>
                </span>
              );
            })}
            {hiddenDomainCount > 0 && (
              <span className="inline-flex items-center rounded-md border border-border bg-muted/70 px-1.5 py-0.5 font-medium text-[10px] text-muted-foreground tabular-nums">
                {t("app.dcGraphMoreDomains", { count: hiddenDomainCount })}
              </span>
            )}
          </div>
        )}
      </button>

      <Handle
        type="source"
        position={Position.Bottom}
        className="!size-2 !border-2 !border-neutral-300 !bg-white dark:!border-neutral-600 dark:!bg-neutral-800 opacity-0 transition-opacity group-hover:opacity-100"
      />
    </div>
  );
}

export function GroupPagerNode({ data }: { data: PagerNodeData }) {
  "use no memo";
  const { t } = useI18n();
  const { pager, onLoadMore } = data;
  const target = pager.isUnknown ? "unknown" : (pager.state ?? "unknown");

  let pagerIcon: React.ReactNode = <ChevronDown className="size-3" />;
  let pagerLabel = t("app.dcGraphLoadMore", { count: pager.nextBatchCount });
  if (pager.loading) {
    pagerIcon = <Loader2 className="size-3 animate-spin" />;
    pagerLabel = t("app.dcGraphLoadingMore");
  } else if (pager.error) {
    pagerIcon = <RefreshCw className="size-3" />;
    pagerLabel = t("app.dcGraphRetry");
  }

  return (
    <div
      data-group-pager={target}
      className="flex h-full w-full items-center justify-between gap-3 rounded-xl border border-border bg-white/90 px-3 py-2 text-xs shadow-xs dark:bg-neutral-900/90"
    >
      <div className="flex min-w-0 flex-col gap-0.5">
        <span className="truncate font-medium text-muted-foreground tabular-nums">
          {t("app.dcGraphShowingOf", { shown: pager.loadedCount, total: pager.totalCount })}
        </span>
        {pager.error && (
          <span role="alert" className="truncate text-[11px] text-destructive">
            {t("app.dcGraphLoadMoreFailed")}
          </span>
        )}
      </div>
      <Button
        type="button"
        size="sm"
        variant={pager.error ? "destructive" : "outline"}
        disabled={pager.loading}
        data-group-load-more={target}
        onClick={(evt) => {
          evt.stopPropagation();
          onLoadMore?.();
        }}
        className="h-7 shrink-0 gap-1 px-2.5 text-xs"
      >
        {pagerIcon}
        {pagerLabel}
      </Button>
    </div>
  );
}

const NODE_TYPES = {
  coverageGroup: CoverageGroupNode,
  assetCoverage: AssetCoverageNode,
  groupPager: GroupPagerNode,
};

function ViewportFitController({ taskId, nodeCount }: { taskId: string; nodeCount: number }) {
  "use no memo";
  const { fitView } = useReactFlow();
  const fittedTaskRef = React.useRef<string | null>(null);

  React.useEffect(() => {
    if (nodeCount === 0 || fittedTaskRef.current === taskId) return;
    fittedTaskRef.current = taskId;
    const raf =
      typeof requestAnimationFrame === "function"
        ? requestAnimationFrame(() => {
            void fitView({ padding: 0.1, maxZoom: 1.05 });
          })
        : null;
    if (raf === null) {
      void fitView({ padding: 0.1, maxZoom: 1.05 });
    }
    return () => {
      if (raf !== null && typeof cancelAnimationFrame === "function") cancelAnimationFrame(raf);
    };
  }, [taskId, nodeCount, fitView]);

  return null;
}

export function AssetCoverageGraph({
  taskId,
  graphNodes,
  graphEdges,
  coverageStatus,
  stateTotals,
  loadedByState,
  stateHasMore,
  loadingStates,
  stateErrors,
  totalAssets,
  inScopeCount,
  loading,
  coverageError,
  graphError,
  onRefresh,
  onRetryCoverage,
  onSelectAsset,
  onLoadMoreState,
}: {
  taskId: string;
  graphNodes: CoverageGraphNode[];
  graphEdges: CoverageGraphEdge[];
  coverageStatus: "loading" | "ready" | "error";
  stateTotals: AssetCoverageStateTotals[];
  loadedByState: Partial<Record<AssetCoverageState, AssetCoverageSummary[]>>;
  stateHasMore: Partial<Record<AssetCoverageState, boolean>>;
  loadingStates: Partial<Record<AssetCoverageState, boolean>>;
  stateErrors: Partial<Record<AssetCoverageState, string>>;
  totalAssets: number;
  inScopeCount: number;
  loading: boolean;
  coverageError: string | null;
  graphError: string | null;
  onRefresh: () => void;
  onRetryCoverage: () => void;
  onSelectAsset: (node: CoverageGraphNode) => void;
  onLoadMoreState: (state: AssetCoverageState) => void;
}) {
  "use no memo";
  const { t, locale } = useI18n();
  const [unknownLimitState, setUnknownLimitState] = React.useState<{ taskId: string; limit: number }>({
    taskId,
    limit: DEFAULT_GROUP_PAGE_SIZE,
  });
  const unknownVisibleLimit = unknownLimitState.taskId === taskId ? unknownLimitState.limit : DEFAULT_GROUP_PAGE_SIZE;

  const handleExpandUnknown = React.useCallback(() => {
    setUnknownLimitState((prev) => ({
      taskId,
      limit: (prev.taskId === taskId ? prev.limit : DEFAULT_GROUP_PAGE_SIZE) + DEFAULT_GROUP_PAGE_SIZE,
    }));
  }, [taskId]);

  const layout = React.useMemo(
    () =>
      buildCoverageGroupLayout({
        graphNodes,
        graphEdges,
        coverageStatus,
        stateTotals,
        loadedByState,
        stateHasMore,
        loadingStates,
        stateErrors,
        coverageStale: Boolean(coverageError),
        unknownVisibleLimit,
        pageSize: DEFAULT_GROUP_PAGE_SIZE,
        locale,
      }),
    [
      graphNodes,
      graphEdges,
      coverageStatus,
      stateTotals,
      loadedByState,
      stateHasMore,
      loadingStates,
      stateErrors,
      coverageError,
      unknownVisibleLimit,
      locale,
    ],
  );

  const computedNodes = React.useMemo<RFNode[]>(() => {
    const out: RFNode[] = [];
    // ReactFlow requires parent group nodes to appear before their child nodes.
    for (const group of layout.groups) {
      out.push({
        id: group.id,
        type: "coverageGroup",
        position: { x: group.x, y: group.y },
        data: { group },
        draggable: false,
        selectable: false,
        focusable: false,
        zIndex: 0,
        width: group.width,
        height: group.height,
        initialWidth: group.width,
        initialHeight: group.height,
        style: { width: group.width, height: group.height, pointerEvents: "none" },
      });
    }
    for (const item of layout.items) {
      if (item.kind === "pager") {
        const state = item.state;
        let onLoadMore: (() => void) | undefined;
        if (item.isUnknown) onLoadMore = handleExpandUnknown;
        else if (state) onLoadMore = () => onLoadMoreState(state);
        out.push({
          id: item.id,
          type: "groupPager",
          position: { x: item.x, y: item.y },
          parentId: item.parentGroupId,
          extent: "parent" as const,
          draggable: false,
          selectable: false,
          data: {
            pager: item,
            onLoadMore,
          },
          zIndex: 10,
          width: item.width,
          height: item.height,
          initialWidth: item.width,
          initialHeight: item.height,
          style: { width: item.width, height: item.height },
        });
      } else {
        const meta = ASSET_KIND_META[item.node.kind];
        out.push({
          id: item.id,
          type: "assetCoverage",
          position: { x: item.x, y: item.y },
          ...(item.parentGroupId ? { parentId: item.parentGroupId, extent: "parent" as const } : {}),
          data: {
            node: item.node,
            summary: item.summary,
            coverageStatus: item.coverageStatus,
            kindLabel: meta.label,
            iconBg: meta.iconBg,
            Icon: meta.icon,
            onSelect: onSelectAsset,
          },
          zIndex: 10,
          initialWidth: item.width,
          initialHeight: item.height,
          style: { width: item.width },
        });
      }
    }
    return out;
  }, [layout, onSelectAsset, onLoadMoreState, handleExpandUnknown]);

  const computedEdges = React.useMemo<RFEdge[]>(
    () =>
      layout.edges.map((e) => ({
        id: `${e.src}->${e.dst}`,
        source: e.dst,
        target: e.src,
        type: "default",
        style: { stroke: "#94a3b8", strokeWidth: 1.5, strokeOpacity: 0.52, strokeDasharray: "4 3" },
      })),
    [layout.edges],
  );

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<RFNode>(computedNodes);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>(computedEdges);

  React.useEffect(() => {
    setRfNodes(computedNodes);
    setRfEdges(computedEdges);
  }, [computedNodes, computedEdges, setRfNodes, setRfEdges]);

  let coveredTotal = 0;
  let denomTotal = 0;
  for (const st of stateTotals) {
    coveredTotal += st.covered_sum;
    denomTotal += st.denominator_sum;
  }

  const displayScopeCount = coverageStatus === "ready" ? totalAssets : inScopeCount;
  const hasAnyContent = computedNodes.length > 0;

  return (
    <div className="flex h-full w-full flex-col">
      <div data-coverage-legend="true" className="border-b bg-card/95 px-3 py-2.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            {displayScopeCount > 0 || hasAnyContent ? (
              <span className="text-muted-foreground">
                {swt("interface.m0584")}{" "}
                <span data-in-scope-count="true" className="font-semibold text-foreground tabular-nums">
                  {displayScopeCount}
                </span>
                {coverageStatus === "ready" && denomTotal > 0 && (
                  <>
                    {" · "}
                    <span className="font-mono font-semibold text-emerald-600 tabular-nums dark:text-emerald-400">
                      {t("app.dcGraphSummaryCovered", { covered: coveredTotal, denom: denomTotal })}
                    </span>
                  </>
                )}
                {coverageStatus === "loading" && (
                  <>
                    {" · "}
                    <span data-coverage-loading="true" className="text-muted-foreground">
                      {t("app.dcGraphLoading")}
                    </span>
                  </>
                )}
                {coverageStatus === "error" && (
                  <>
                    {" · "}
                    <span className="font-medium text-destructive">{t("app.dcGraphUnknown")}</span>
                  </>
                )}
              </span>
            ) : (
              <span className="text-muted-foreground">
                {loading || coverageStatus === "loading" ? swt("interface.m0260") : swt("interface.m0586")}
              </span>
            )}
            <span className="hidden text-muted-foreground/80 md:inline">{t("app.dcGraphHint")}</span>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-6 shrink-0"
            data-coverage-refresh="true"
            onClick={onRefresh}
            title={swt("interface.m0225")}
          >
            <RefreshCw className={cn("size-3.5", (loading || coverageStatus === "loading") && "animate-spin")} />
          </Button>
        </div>

        <div className="mt-2 flex flex-wrap items-center gap-x-3.5 gap-y-1.5">
          {ASSET_COVERAGE_STATE_ORDER.map((state) => {
            const meta = COVERAGE_STATE_META[state];
            return (
              <span key={state} className="inline-flex items-center gap-1.5 text-foreground">
                <span className={cn("h-3.5 w-5 rounded-md", meta.swatch)} />
                <span>{t(meta.labelKey)}</span>
              </span>
            );
          })}
          <span className="inline-flex items-center gap-1.5 text-muted-foreground dark:text-neutral-300">
            <span className="h-3.5 w-5 rounded-md border-2 border-neutral-400 border-dashed bg-neutral-200/70 dark:border-neutral-400 dark:bg-neutral-800/80" />
            <span>{swt("interface.m0589")}</span>
          </span>
        </div>

        {coverageError && (
          <div
            role="alert"
            data-coverage-error="true"
            className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-2.5 py-1.5 text-[11px] text-destructive"
          >
            <span className="inline-flex items-center gap-1.5">
              <AlertTriangle className="size-3.5 shrink-0" />
              <span>{t("app.dcGraphCoverageError")}</span>
            </span>
            <Button
              type="button"
              size="sm"
              variant="outline"
              data-coverage-retry="true"
              onClick={onRetryCoverage}
              className="h-6 px-2 text-[11px]"
            >
              {t("app.dcGraphRetry")}
            </Button>
          </div>
        )}

        {graphError && (
          <div
            role="alert"
            data-graph-error="true"
            className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-300"
          >
            <span className="inline-flex items-center gap-1.5">
              <AlertTriangle className="size-3.5 shrink-0" />
              <span>{t("app.dcGraphTopologyError")}</span>
            </span>
            <Button type="button" size="sm" variant="outline" onClick={onRefresh} className="h-6 px-2 text-[11px]">
              {t("app.dcGraphRetry")}
            </Button>
          </div>
        )}
      </div>

      <div className="relative min-h-0 flex-1">
        <ReactFlowProvider>
          <ReactFlow
            nodes={rfNodes}
            edges={rfEdges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            nodeTypes={NODE_TYPES}
            onNodeClick={(_evt, node) => {
              if (node.type === "assetCoverage") {
                const data = node.data as AssetNodeData;
                onSelectAsset(data.node);
              }
            }}
            nodesConnectable={false}
            elevateEdgesOnSelect={false}
            minZoom={0.05}
            maxZoom={2}
            proOptions={{ hideAttribution: true }}
            className="!bg-[#f0f2f7] dark:!bg-neutral-950"
          >
            <ViewportFitController taskId={taskId} nodeCount={rfNodes.length} />
            <Background
              variant={BackgroundVariant.Dots}
              gap={18}
              size={1}
              className="text-neutral-400/50 dark:text-neutral-700/60"
            />
            <Controls
              showInteractive={false}
              className="!rounded-lg !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground"
            />
          </ReactFlow>
        </ReactFlowProvider>

        {!hasAnyContent && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-[#f0f2f7]/80 text-muted-foreground text-sm dark:bg-neutral-950/80">
            {loading || coverageStatus === "loading" ? swt("interface.m0260") : swt("interface.m0586")}
          </div>
        )}
      </div>
    </div>
  );
}

function relationshipBadgeClass(rel: AssetCoverageRelationship): string {
  if (rel.kind === "claim") {
    return "border-slate-400/40 bg-slate-500/10 text-slate-700 dark:text-slate-300";
  }
  if (rel.role === "reserved_intent") {
    return "border-sky-500/40 bg-sky-500/15 text-sky-700 dark:text-sky-300";
  }
  if (rel.kind === "intent") {
    return "border-blue-500/40 bg-blue-500/15 text-blue-700 dark:text-blue-300";
  }
  if (rel.role === "evidence_finding") {
    return "border-rose-500/40 bg-rose-500/15 text-rose-700 dark:text-rose-300";
  }
  return "border-amber-500/40 bg-amber-500/15 text-amber-800 dark:text-amber-300";
}

export function AssetDomainBreakdown({
  enabled,
  detail,
  fallbackSummary,
  loading = false,
  error = null,
  onRetry,
  refs,
}: {
  enabled: boolean;
  detail: AssetCoverageDetail | null | undefined;
  fallbackSummary?: AssetCoverageSummary | null;
  loading?: boolean;
  error?: string | null;
  onRetry?: () => void;
  refs: CoverageAssetRefs | null | undefined;
}) {
  "use no memo";
  const { t } = useI18n();
  if (!enabled) return null;

  const summary = detail?.in_scope && detail.summary ? detail.summary : (fallbackSummary ?? null);
  const overallStyle = summary ? COVERAGE_STATE_META[summary.state] : null;

  return (
    <section data-asset-domain-breakdown="true" className="flex flex-col gap-3 border-b pb-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-medium text-muted-foreground text-xs">{t("app.dcGraphRelationshipsTitle")}</h4>
        {summary && overallStyle && (
          <div className="flex items-center gap-1.5">
            <span
              data-sheet-state-badge="true"
              className={cn("rounded-full border px-2 py-0.5 font-semibold text-[11px]", overallStyle.badge)}
            >
              {formatAssetStateBadgeLabel(summary, t)}
            </span>
            <span
              data-sheet-coverage-summary="true"
              className="font-mono font-semibold text-foreground text-xs tabular-nums"
            >
              {formatAssetCoverageCompactSummary(summary)}
            </span>
          </div>
        )}
      </div>

      {loading && !detail && (
        <div
          data-sheet-detail-loading="true"
          className="flex items-center gap-2 rounded-md border bg-muted/30 px-3 py-2 text-muted-foreground text-xs"
        >
          <Loader2 className="size-3.5 animate-spin" />
          <span>{t("app.dcGraphDetailLoading")}</span>
        </div>
      )}

      {error && !detail && (
        <div
          role="alert"
          data-sheet-detail-error="true"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-destructive text-xs"
        >
          <span>{t("app.dcGraphDetailError")}</span>
          {onRetry && (
            <Button type="button" size="sm" variant="outline" onClick={onRetry} className="h-6 px-2 text-xs">
              {t("app.dcGraphRetry")}
            </Button>
          )}
        </div>
      )}

      {detail?.enabled && !detail.in_scope && (
        <p className="rounded-md border bg-muted/40 px-2.5 py-2 text-muted-foreground text-xs">
          {t("app.dcGraphDetailOutOfScope")}
        </p>
      )}

      {detail?.enabled && detail.in_scope && summary && (
        <>
          {(summary.approved_na_count > 0 || summary.pending_na_count > 0) && (
            <p className="rounded-md border bg-muted/40 px-2.5 py-1.5 text-[11px] text-muted-foreground">
              {t("app.dcGraphDenomRule", {
                approved: summary.approved_na_count,
                pending: summary.pending_na_count,
              })}
            </p>
          )}

          <div className="flex flex-col gap-2">
            {detail.domains.map((dom) => {
              const ds = domainStatusStyle(dom.effective_status);
              const style = COVERAGE_STATE_META[ds.state];
              const rels = resolveDomainRelationshipsWithRefs(dom, refs);
              const approval = dom.claim ? claimApprovalKind(dom.claim) : "not_required";
              const retryAfter =
                dom.claim?.retry_after || dom.claim?.blocked_until || dom.retry_after || dom.blocked_until;
              const extraClaims = dom.all_claims && dom.all_claims.length > 1 ? dom.all_claims.length - 1 : 0;
              const domainLabel = dom.label || formatCoverageDomainLabel(dom.domain);

              return (
                <div
                  key={dom.domain}
                  data-asset-domain-row={dom.domain}
                  data-domain-status={dom.effective_status}
                  className={cn("flex flex-col gap-1.5 rounded-lg border bg-muted/30 p-2.5 text-xs", style.rowAccent)}
                >
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <span className="font-semibold text-foreground">{domainLabel}</span>
                    <div className="flex flex-wrap items-center gap-1">
                      <span className={cn("rounded-full border px-2 py-0.5 font-semibold text-[10px]", style.badge)}>
                        {t(ds.labelKey)}
                      </span>
                      {dom.claim?.outcome && (
                        <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                          {dom.claim.outcome}
                        </Badge>
                      )}
                      {dom.claim?.inherited && dom.claim.source_task_id && (
                        <Badge variant="secondary" className="px-1.5 py-0 text-[10px]">
                          {t("app.dcInheritedFrom", { id: dom.claim.source_task_id })}
                        </Badge>
                      )}
                      {approval === "approved" && (
                        <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                          {t("app.dcApprovalApproved")}
                          {dom.claim?.approved_by ? ` (${dom.claim.approved_by})` : ""}
                        </Badge>
                      )}
                      {approval === "pending" && (
                        <Badge variant="outline" className="px-1.5 py-0 text-[10px]">
                          {t("app.dcApprovalPending")}
                        </Badge>
                      )}
                    </div>
                  </div>

                  {(dom.claim?.method || dom.claim?.reason || dom.reason) && (
                    <p className="break-words text-[11px] text-muted-foreground leading-relaxed">
                      {dom.claim?.method || dom.claim?.reason || dom.reason}
                    </p>
                  )}

                  {retryAfter && (dom.base_status === "blocked" || dom.base_status === "retry_blocked") && (
                    <div className="font-mono text-[10px] text-muted-foreground">
                      {t("app.dcBlockedUntil")}: {retryAfter}
                    </div>
                  )}

                  {extraClaims > 0 && (
                    <div className="text-[10px] text-muted-foreground">
                      {t("app.dcGraphExtraClaims", { count: extraClaims })}
                    </div>
                  )}

                  {rels.length > 0 ? (
                    <div data-domain-relationships={dom.domain} className="flex flex-col gap-1 pt-0.5">
                      {rels.map((rel) => (
                        <div
                          key={`${rel.role}-${rel.id}`}
                          className="flex flex-col gap-0.5 rounded-md bg-background/80 px-2 py-1"
                        >
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span
                              className={cn(
                                "rounded border px-1.5 py-0 font-medium text-[10px]",
                                relationshipBadgeClass(rel),
                              )}
                            >
                              {rel.label}
                            </span>
                            {rel.inherited && rel.sourceTaskId && (
                              <span className="text-[10px] text-muted-foreground">
                                {t("app.dcInheritedFrom", { id: rel.sourceTaskId })}
                              </span>
                            )}
                          </div>
                          {rel.summary && (
                            <span className="break-words text-[11px] text-foreground">{rel.summary}</span>
                          )}
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[11px] text-muted-foreground">{t("app.dcGraphNoDomainActivity")}</p>
                  )}
                </div>
              );
            })}
          </div>
        </>
      )}
    </section>
  );
}
