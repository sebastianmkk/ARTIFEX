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
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import * as React from "react";

import {
  AppWindow,
  Building2,
  Globe,
  Link2,
  type LucideIcon,
  MoreHorizontal,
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
  type AssetCoverageRelationship,
  type AssetCoverageRollup,
  type AssetCoverageState,
  type AssetDomainEffectiveStatus,
  buildCoverageGroupLayout,
  type CoverageGroupBox,
  type LayoutRenderNode,
  MAX_CARD_DOMAIN_BADGES,
  resolveDomainRelationshipsWithRefs,
} from "@/lib/asset-coverage-graph";
import { claimApprovalKind } from "@/lib/domain-coverage";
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

function domainStatusStyle(status: AssetDomainEffectiveStatus): {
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
  rollup: AssetCoverageRollup | null;
  kindLabel: string;
  iconBg: string;
  Icon: LucideIcon;
  onSelect?: (node: CoverageGraphNode) => void;
};
type FoldNodeData = {
  fold: Extract<LayoutRenderNode, { fold: true }>;
  kindLabel: string;
  onSelect?: (foldKey: string) => void;
};

export function CoverageGroupNode({ data }: { data: GroupNodeData }) {
  "use no memo";
  const { t } = useI18n();
  const { group } = data;
  const style = COVERAGE_STATE_META[group.state];
  const assetCountLabel =
    group.assetCount === 1 ? t("app.dcGraphGroupAssetOne") : t("app.dcGraphGroupAssets", { count: group.assetCount });

  let metric = `${group.coveredSum}/${group.denominatorSum}`;
  if (group.state === "not_applicable") {
    metric = t("app.dcGraphSummaryNA", { count: group.approvedNASum });
  } else if (group.state === "in_flight" && group.inFlightSum > 0) {
    metric = `${group.inFlightSum} ${t("app.dcInFlight")} · ${metric}`;
  } else if (group.state === "blocked" && group.retryBlockedSum > 0) {
    metric = `${group.retryBlockedSum} ${t("app.dcGraphRetryReady")} · ${metric}`;
  } else {
    metric = t("app.dcGraphSummaryCovered", {
      covered: group.coveredSum,
      denom: group.denominatorSum,
    });
  }

  return (
    <div
      data-coverage-group={group.state}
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
                group.state === "in_flight" && "animate-pulse",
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
  const { node, rollup, kindLabel, iconBg, Icon, onSelect } = data;
  const isContext = !node.in_scope || !rollup;
  const stateStyle = rollup ? COVERAGE_STATE_META[rollup.state] : null;
  const label = compactAssetLabel(node) || kindLabel;

  const visibleDomains = rollup ? rollup.domains.slice(0, MAX_CARD_DOMAIN_BADGES) : [];
  const hiddenDomainCount = rollup ? Math.max(0, rollup.domains.length - visibleDomains.length) : 0;

  const relParts: string[] = [];
  if (rollup) {
    if (rollup.claimCount > 0) {
      relParts.push(
        rollup.claimCount === 1
          ? t("app.dcGraphCardClaimOne")
          : t("app.dcGraphCardClaims", { count: rollup.claimCount }),
      );
    }
    if (rollup.intentIds.length > 0) {
      relParts.push(
        rollup.intentIds.length === 1
          ? t("app.dcGraphCardIntentOne")
          : t("app.dcGraphCardIntents", { count: rollup.intentIds.length }),
      );
    }
    if (rollup.findingCount > 0) {
      relParts.push(
        rollup.findingCount === 1
          ? t("app.dcGraphCardFindingOne")
          : t("app.dcGraphCardFindings", { count: rollup.findingCount }),
      );
    }
  }

  return (
    <div
      data-asset-node={String(node.asset_id ?? node.key)}
      data-coverage-state={rollup?.state ?? "out_of_scope"}
      className={cn(
        "group relative rounded-2xl bg-white shadow-sm transition-all hover:shadow-md dark:bg-neutral-900",
        isContext
          ? "w-[224px] border-2 border-neutral-300 border-dashed opacity-95 dark:border-neutral-700"
          : cn("w-[312px]", stateStyle?.cardBorder),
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
        className="flex w-full cursor-pointer flex-col gap-2 rounded-[14px] p-3 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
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
          {rollup && stateStyle && (
            <span
              className={cn(
                "shrink-0 whitespace-nowrap rounded-full border px-2 py-0.5 font-semibold text-[10px] leading-tight",
                stateStyle.badge,
              )}
            >
              {rollup.state === "blocked" && rollup.hasRetryableBlocked
                ? t("app.dcGraphRetryReady")
                : t(stateStyle.labelKey)}
            </span>
          )}
        </div>

        {rollup && (
          <div className="flex flex-wrap items-center justify-between gap-1.5 border-black/[0.06] border-t pt-1.5 text-[11px] dark:border-white/10">
            <span data-coverage-summary="true" className="font-mono font-semibold text-foreground tabular-nums">
              {rollup.summaryText}
            </span>
            {relParts.length > 0 && (
              <span className="truncate text-[10px] text-muted-foreground">{relParts.join(" · ")}</span>
            )}
          </div>
        )}

        {visibleDomains.length > 0 && (
          <div data-domain-badges="true" className="flex flex-wrap gap-1">
            {visibleDomains.map((d) => {
              const ds = domainStatusStyle(d.effectiveStatus);
              const meta = COVERAGE_STATE_META[ds.state];
              const statusText = t(ds.labelKey);
              return (
                <span
                  key={d.domain}
                  data-domain-badge={d.domain}
                  data-domain-status={d.effectiveStatus}
                  title={`${d.domainLabel}: ${statusText}`}
                  className={cn(
                    "inline-flex max-w-[136px] items-center gap-1 rounded-md border px-1.5 py-0.5 font-medium text-[10px] leading-tight",
                    meta.badge,
                  )}
                >
                  <span className={cn("size-1.5 shrink-0 rounded-full", meta.dot)} />
                  <span className="truncate">{d.domainLabel}</span>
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

export function FoldCardNode({ data }: { data: FoldNodeData }) {
  "use no memo";
  const { fold, kindLabel, onSelect } = data;
  return (
    <div
      data-fold-node={fold.key}
      className="relative w-[224px] rounded-xl border-2 border-neutral-300 border-dashed bg-neutral-100/90 shadow-xs hover:bg-neutral-200/80 dark:border-neutral-700 dark:bg-neutral-900/80"
    >
      <Handle type="target" position={Position.Top} className="opacity-0" />
      <button
        type="button"
        onClick={() => onSelect?.(fold.key)}
        className="flex w-full cursor-pointer items-center gap-2 rounded-[10px] px-3 py-2 text-left text-neutral-600 text-xs dark:text-neutral-300"
      >
        <MoreHorizontal className="size-4 shrink-0" />
        <span className="truncate font-medium">
          {swt("interface.m0569", { p0: fold.hidden.length, p1: kindLabel })}
        </span>
      </button>
      <Handle type="source" position={Position.Bottom} className="opacity-0" />
    </div>
  );
}

const NODE_TYPES = {
  coverageGroup: CoverageGroupNode,
  assetCoverage: AssetCoverageNode,
  foldNode: FoldCardNode,
};

export function AssetCoverageGraph({
  renderNodes,
  renderEdges,
  rollups,
  inScopeCount,
  totalCount,
  loading,
  truncated,
  onRefresh,
  onSelectAsset,
  onSelectFold,
}: {
  renderNodes: LayoutRenderNode[];
  renderEdges: CoverageGraphEdge[];
  rollups: ReadonlyMap<number, AssetCoverageRollup>;
  inScopeCount: number;
  totalCount: number;
  loading: boolean;
  truncated: boolean;
  onRefresh: () => void;
  onSelectAsset: (node: CoverageGraphNode) => void;
  onSelectFold: (foldKey: string) => void;
}) {
  "use no memo";
  const { t } = useI18n();

  const layout = React.useMemo(
    () => buildCoverageGroupLayout(renderNodes, renderEdges, rollups),
    [renderNodes, renderEdges, rollups],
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
      const rn = item.renderNode;
      if (rn.fold) {
        out.push({
          id: item.id,
          type: "foldNode",
          position: { x: item.x, y: item.y },
          data: { fold: rn, kindLabel: ASSET_KIND_META[rn.kind].label, onSelect: onSelectFold },
          zIndex: 10,
          initialWidth: item.width,
          initialHeight: item.height,
          style: { width: item.width },
        });
      } else {
        const meta = ASSET_KIND_META[rn.kind];
        out.push({
          id: item.id,
          type: "assetCoverage",
          position: { x: item.x, y: item.y },
          ...(item.parentGroupId ? { parentId: item.parentGroupId, extent: "parent" as const } : {}),
          data: {
            node: rn.node,
            rollup: item.rollup,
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
  }, [layout, onSelectAsset, onSelectFold]);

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

  const layoutSig = React.useMemo(
    () =>
      `${layout.groups.map((g) => `${g.state}:${g.assetCount}`).join(",")}|${layout.items.map((it) => `${it.id}:${it.rollup?.state ?? "ctx"}:${it.rollup?.summaryText ?? ""}`).join(",")}|${layout.edges.length}`,
    [layout],
  );

  let coveredTotal = 0;
  let denomTotal = 0;
  for (const r of rollups.values()) {
    coveredTotal += r.coveredCount;
    denomTotal += r.denominator;
  }

  return (
    <div className="flex h-full w-full flex-col">
      <div data-coverage-legend="true" className="border-b bg-card/95 px-3 py-2.5 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            {totalCount > 0 ? (
              <span className="text-muted-foreground">
                {swt("interface.m0584")}{" "}
                <span className="font-semibold text-foreground tabular-nums">{inScopeCount}</span>
                {denomTotal > 0 && (
                  <>
                    {" · "}
                    <span className="font-mono font-semibold text-emerald-600 tabular-nums dark:text-emerald-400">
                      {t("app.dcGraphSummaryCovered", { covered: coveredTotal, denom: denomTotal })}
                    </span>
                  </>
                )}
              </span>
            ) : (
              <span className="text-muted-foreground">{loading ? swt("interface.m0260") : swt("interface.m0586")}</span>
            )}
            <span className="hidden text-muted-foreground/80 md:inline">{t("app.dcGraphHint")}</span>
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            className="size-6 shrink-0"
            onClick={onRefresh}
            title={swt("interface.m0225")}
          >
            <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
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

        {truncated && <p className="mt-1.5 text-[11px] text-muted-foreground">{t("app.dcGraphTruncatedNote")}</p>}
      </div>

      <div className="relative min-h-0 flex-1">
        {computedNodes.length > 0 ? (
          <ReactFlowProvider>
            <ReactFlow
              key={layoutSig}
              nodes={rfNodes}
              edges={rfEdges}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              nodeTypes={NODE_TYPES}
              onNodeClick={(_evt, node) => {
                if (node.type === "assetCoverage") {
                  const data = node.data as AssetNodeData;
                  onSelectAsset(data.node);
                } else if (node.type === "foldNode") {
                  onSelectFold(node.id);
                }
              }}
              nodesConnectable={false}
              elevateEdgesOnSelect={false}
              fitView
              fitViewOptions={{ padding: 0.1, maxZoom: 1.05 }}
              minZoom={0.2}
              maxZoom={2}
              proOptions={{ hideAttribution: true }}
              className="!bg-[#f0f2f7] dark:!bg-neutral-950"
            >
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
        ) : (
          <div className="flex h-full items-center justify-center bg-[#f0f2f7] text-muted-foreground text-sm dark:bg-neutral-950">
            {loading ? swt("interface.m0260") : swt("interface.m0586")}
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
  rollup,
  refs,
}: {
  enabled: boolean;
  rollup: AssetCoverageRollup | null | undefined;
  refs: CoverageAssetRefs | null | undefined;
}) {
  "use no memo";
  const { t } = useI18n();
  if (!enabled || !rollup) return null;

  const overallStyle = COVERAGE_STATE_META[rollup.state];

  return (
    <section data-asset-domain-breakdown="true" className="flex flex-col gap-3 border-b pb-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-medium text-muted-foreground text-xs">{t("app.dcGraphRelationshipsTitle")}</h4>
        <div className="flex items-center gap-1.5">
          <span className={cn("rounded-full border px-2 py-0.5 font-semibold text-[11px]", overallStyle.badge)}>
            {t(overallStyle.labelKey)}
          </span>
          <span className="font-mono font-semibold text-foreground text-xs tabular-nums">{rollup.summaryText}</span>
        </div>
      </div>

      {(rollup.approvedNACount > 0 || rollup.pendingNACount > 0) && (
        <p className="rounded-md border bg-muted/40 px-2.5 py-1.5 text-[11px] text-muted-foreground">
          {t("app.dcGraphDenomRule", {
            approved: rollup.approvedNACount,
            pending: rollup.pendingNACount,
          })}
        </p>
      )}

      <div className="flex flex-col gap-2">
        {rollup.domains.map((dom) => {
          const ds = domainStatusStyle(dom.effectiveStatus);
          const style = COVERAGE_STATE_META[ds.state];
          const rels = resolveDomainRelationshipsWithRefs(dom, refs);
          const approval = dom.claim ? claimApprovalKind(dom.claim) : "not_required";
          const retryAfter =
            dom.claim?.retry_after || dom.claim?.blocked_until || dom.gap?.retry_after || dom.gap?.blocked_until;

          return (
            <div
              key={dom.domain}
              data-asset-domain-row={dom.domain}
              data-domain-status={dom.effectiveStatus}
              className={cn("flex flex-col gap-1.5 rounded-lg border bg-muted/30 p-2.5 text-xs", style.rowAccent)}
            >
              <div className="flex flex-wrap items-center justify-between gap-1.5">
                <span className="font-semibold text-foreground">{dom.domainLabel}</span>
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

              {(dom.claim?.method || dom.claim?.reason || dom.gap?.reason) && (
                <p className="break-words text-[11px] text-muted-foreground leading-relaxed">
                  {dom.claim?.method || dom.claim?.reason || dom.gap?.reason}
                </p>
              )}

              {retryAfter && (dom.baseStatus === "blocked" || dom.baseStatus === "retry_blocked") && (
                <div className="font-mono text-[10px] text-muted-foreground">
                  {t("app.dcBlockedUntil")}: {retryAfter}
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
                      {rel.summary && <span className="break-words text-[11px] text-foreground">{rel.summary}</span>}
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
    </section>
  );
}
