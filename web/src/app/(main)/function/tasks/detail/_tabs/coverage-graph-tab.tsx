"use client";

import { translate as swt } from "@/i18n/runtime";
import { useI18n } from "@/i18n";
import * as React from "react";
import type { Graph as G6Graph } from "@antv/g6";
import {
  AppWindow,
  Building2,
  Globe,
  Link2,
  type LucideIcon,
  Radio,
  RefreshCw,
  Server,
  Waypoints,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  AssetCoverageGraph,
  AssetDomainBreakdown,
  COVERAGE_STATE_META,
  formatAssetStateBadgeLabel,
} from "@/components/asset-coverage-graph";
import { DomainCoveragePanel } from "./domain-coverage-panel";
import { api } from "@/lib/api";
import {
  type AssetCoverageDetail,
  type AssetCoverageState,
  type AssetCoverageStateTotals,
  type AssetCoverageSummary,
  type DomainCoverageLoadStatus,
  type RefCoverageLink,
  buildAssetRefRelationshipMap,
  DEFAULT_GROUP_PAGE_SIZE,
  emptyLoadedByState,
  formatAssetCoverageCompactSummary,
  groupAssetsByState,
  mergeLoadedStateAssets,
} from "@/lib/asset-coverage-graph";
import { isEffectiveDomainCoverage } from "@/lib/domain-coverage";
import type {
  CoverageAssetRef,
  CoverageAssetRefs,
  CoverageGraphEdge,
  CoverageGraphNode,
} from "@/lib/types";
import { cn } from "@/lib/utils";

// Default visible child count per parent and type; Show more adds another batch of this size.
const FOLD_LIMIT = 20;
const FOLD_STEP = 20;

type Kind = CoverageGraphNode["kind"];

type KindMeta = { label: string; icon: LucideIcon; iconBg: string; hex: string; size: number };

const kindMeta: Record<Kind, KindMeta> = {
  company: { get label() { return swt("interface.m0568"); }, icon: Building2, iconBg: "bg-slate-500", hex: "#64748b", size: 46 },
  root_domain: { get label() { return swt("interface.m0142"); }, icon: Globe, iconBg: "bg-indigo-500", hex: "#6366f1", size: 38 },
  subdomain: { get label() { return swt("interface.m0143"); }, icon: Waypoints, iconBg: "bg-blue-500", hex: "#3b82f6", size: 30 },
  ip: { label: "IP", icon: Server, iconBg: "bg-cyan-600", hex: "#0891b2", size: 28 },
  service: { get label() { return swt("interface.m0145"); }, icon: Radio, iconBg: "bg-amber-500", hex: "#f59e0b", size: 26 },
  app: { get label() { return swt("english.e066"); }, icon: AppWindow, iconBg: "bg-fuchsia-500", hex: "#d946ef", size: 26 },
  endpoint: { get label() { return swt("interface.m0146"); }, icon: Link2, iconBg: "bg-rose-500", hex: "#f43f5e", size: 20 },
};

// Use the platform's Lucide icons for G6 nodes. Render Lucide v1.22 SVG paths as white-stroke
// data URIs for iconSrc, legible on solid and gray backgrounds. Inline paths avoid react-dom/server
// bundling problems in React 19/Next client code.
function svgUri(inner: string, filled = false): string {
  const attrs = filled
    ? 'fill="#fff" stroke="none"'
    : 'fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"';
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" ${attrs}>${inner}</svg>`;
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

const KIND_ICON: Record<Kind, string> = {
  company: svgUri(
    '<path d="M10 12h4"/><path d="M10 8h4"/><path d="M14 21v-3a2 2 0 0 0-4 0v3"/><path d="M6 10H4a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-2"/><path d="M6 21V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v16"/>',
  ),
  root_domain: svgUri(
    '<circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/>',
  ),
  subdomain: svgUri(
    '<path d="m10.586 5.414-5.172 5.172"/><path d="m18.586 13.414-5.172 5.172"/><path d="M6 12h12"/><circle cx="12" cy="20" r="2"/><circle cx="12" cy="4" r="2"/><circle cx="20" cy="12" r="2"/><circle cx="4" cy="12" r="2"/>',
  ),
  ip: svgUri(
    '<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/>',
  ),
  service: svgUri(
    '<path d="M16.247 7.761a6 6 0 0 1 0 8.478"/><path d="M19.075 4.933a10 10 0 0 1 0 14.134"/><path d="M4.925 19.067a10 10 0 0 1 0-14.134"/><path d="M7.753 16.239a6 6 0 0 1 0-8.478"/><circle cx="12" cy="12" r="2"/>',
  ),
  app: svgUri(
    '<rect x="2" y="4" width="20" height="16" rx="2"/><path d="M10 4v4"/><path d="M2 8h20"/><path d="M6 4v4"/>',
  ),
  endpoint: svgUri(
    '<path d="M9 17H7A5 5 0 0 1 7 7h2"/><path d="M15 7h2a5 5 0 1 1 0 10h-2"/><line x1="8" x2="16" y1="12" y2="12"/>',
  ),
};

const FOLD_ICON = svgUri(
  '<circle cx="5" cy="12" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="19" cy="12" r="1.6"/>',
  true,
);

// ---------------------------------------------------------------------------
// Folding: full graph to visible nodes/edges through top-down cascading collapse.
// ---------------------------------------------------------------------------
type FoldNode = {
  fold: true;
  key: string;
  groupId: string;
  parentKey: string;
  kind: Kind;
  hidden: CoverageGraphNode[];
};
type AssetRenderNode = { fold: false; key: string; kind: Kind; node: CoverageGraphNode };
type RenderNode = AssetRenderNode | FoldNode;

function sortChildren(a: CoverageGraphNode, b: CoverageGraphNode): number {
  if (a.tested !== b.tested) return a.tested ? -1 : 1;
  return (a.label || "").localeCompare(b.label || "");
}

function computeVisible(
  nodes: CoverageGraphNode[],
  edges: CoverageGraphEdge[],
  expanded: Map<string, number>,
): { renderNodes: RenderNode[]; renderEdges: CoverageGraphEdge[] } {
  const byKey = new Map(nodes.map((n) => [n.key, n]));
  const parentOf = new Map<string, string>();
  const childrenOf = new Map<string, string[]>();
  for (const e of edges) {
    if (!byKey.has(e.src) || !byKey.has(e.dst)) continue;
    if (!parentOf.has(e.src)) parentOf.set(e.src, e.dst);
    const arr = childrenOf.get(e.dst);
    if (arr) arr.push(e.src);
    else childrenOf.set(e.dst, [e.src]);
  }

  const renderNodes: RenderNode[] = [];
  const visible = new Set<string>();
  const foldNodes: FoldNode[] = [];

  const queue: string[] = [];
  for (const n of nodes) {
    if (!parentOf.has(n.key)) {
      queue.push(n.key);
      visible.add(n.key);
    }
  }

  for (let qi = 0; qi < queue.length; qi++) {
    const parent = queue[qi];
    const kids = childrenOf.get(parent) ?? [];
    if (kids.length === 0) continue;
    const groups = new Map<Kind, CoverageGraphNode[]>();
    for (const ck of kids) {
      const cn = byKey.get(ck);
      if (!cn) continue;
      const g = groups.get(cn.kind);
      if (g) g.push(cn);
      else groups.set(cn.kind, [cn]);
    }
    for (const [kind, arr] of groups) {
      arr.sort(sortChildren);
      const groupId = `${parent}::${kind}`;
      const shown = expanded.get(groupId) ?? FOLD_LIMIT;
      const visibleChildren = arr.slice(0, shown);
      const hidden = arr.slice(shown);
      for (const c of visibleChildren) {
        if (!visible.has(c.key)) {
          visible.add(c.key);
          queue.push(c.key);
        }
      }
      if (hidden.length > 0) {
        foldNodes.push({ fold: true, key: `fold:${groupId}`, groupId, parentKey: parent, kind, hidden });
      }
    }
  }

  for (const n of nodes) {
    if (visible.has(n.key)) renderNodes.push({ fold: false, key: n.key, kind: n.kind, node: n });
  }
  const renderEdges: CoverageGraphEdge[] = edges.filter((e) => visible.has(e.src) && visible.has(e.dst));
  for (const f of foldNodes) {
    renderNodes.push(f);
    renderEdges.push({ src: f.key, dst: f.parentKey });
  }
  return { renderNodes, renderEdges };
}

// ---------------------------------------------------------------------------
// G6 mapping places custom fields at node top level, matching v5 force examples where callbacks read d.field.
// ---------------------------------------------------------------------------
type G6NodeDatum = {
  id: string;
  kind: Kind;
  fold: boolean;
  tested: boolean;
  inScope: boolean;
  lbl: string;
  size: number;
};

function trunc(s: string, n = 26): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

// Graph labels: services show port, title, and status instead of full URLs; endpoints show paths only.
// Other types use labels supplied by the backend.
function graphLabel(n: CoverageGraphNode): string {
  if (n.kind === "service") {
    const parts: string[] = [];
    if (n.port) parts.push(`:${n.port}`);
    if (n.page_title) parts.push(n.page_title);
    if (n.status_code) parts.push(String(n.status_code));
    return parts.length ? parts.join(" · ") : n.domain || n.ip || n.label;
  }
  if (n.kind === "endpoint" && n.url) {
    try {
      return new URL(n.url).pathname || "/";
    } catch {
      /* Invalid URL; use the complete label. */
    }
  }
  return n.label;
}

function toG6Nodes(renderNodes: RenderNode[]): G6NodeDatum[] {
  return renderNodes.map((rn) => {
    if (rn.fold) {
      return {
        id: rn.key,
        kind: rn.kind,
        fold: true,
        tested: false,
        inScope: false,
        lbl: swt("interface.m0569", { p0: rn.hidden.length, p1: kindMeta[rn.kind].label }),
        size: 24,
      };
    }
    return {
      id: rn.key,
      kind: rn.kind,
      fold: false,
      tested: rn.node.tested,
      inScope: rn.node.in_scope,
      lbl: trunc(graphLabel(rn.node) || kindMeta[rn.kind].label),
      size: kindMeta[rn.kind].size,
    };
  });
}

// G6 types put custom fields under data, but official force examples and runtime read top-level fields.
// Accept unknown to satisfy G6 callbacks, then nd() restores our top-level node shape.
const nd = (d: unknown) => d as G6NodeDatum;

// Tested nodes are solid; in-scope untested nodes gray; out-of-scope/collapsed nodes lighter with dashed outlines.
function nodeFill(d: G6NodeDatum): string {
  if (d.fold) return "#f1f5f9";
  if (!d.inScope) return "#e2e8f0";
  if (d.tested) return kindMeta[d.kind].hex;
  return "#94a3b8";
}
function nodeStroke(d: G6NodeDatum): string {
  if (d.fold || !d.inScope) return "#94a3b8";
  if (d.tested) return "#0f766e";
  return "#64748b";
}

// ---------------------------------------------------------------------------
// Drawer: asset details for asset nodes, or hidden items and Show more for collapsed nodes.
// ---------------------------------------------------------------------------
function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();

  if (children === undefined || children === null || children === "") return null;
  return (
    <div className="flex items-start gap-3 py-1 text-sm">
      <span className="text-muted-foreground w-16 shrink-0">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

function RefList({
  title,
  items,
  linksById,
  showCoverageLinks = false,
}: {
  title: string;
  items: CoverageAssetRef[];
  linksById?: Readonly<Record<number, RefCoverageLink[]>>;
  showCoverageLinks?: boolean;
}) {
  "use no memo";
  const { t: swt } = useI18n();

  if (items.length === 0) return null;
  if (!showCoverageLinks) {
    return (
      <div>
        <h4 className="text-muted-foreground mb-1 text-xs font-medium">
          {title}（{items.length}）
        </h4>
        <div className="flex flex-col gap-1">
          {items.map((r) => (
            <div
              key={`${r.kind}-${r.id}`}
              className="flex flex-wrap items-start gap-2 rounded-md bg-muted/50 px-2 py-1.5 text-xs"
            >
              <span className="shrink-0 font-mono text-muted-foreground">#{r.id}</span>
              {r.state && <span className="shrink-0 text-muted-foreground">{r.state}</span>}
              <span className="min-w-32 flex-1 break-words text-foreground">{r.summary || "—"}</span>
              {r.inherited && r.source_task_id && (
                <Badge variant="outline" className="shrink-0">
                  {swt("interface.m0570")}{r.source_task_id} {swt("interface.m0357")}
                </Badge>
              )}
            </div>
          ))}
        </div>
      </div>
    );
  }
  return (
    <div>
      <h4 className="text-muted-foreground mb-1 text-xs font-medium">
        {title} ({items.length})
      </h4>
      <div className="flex flex-col gap-1">
        {items.map((r) => {
          const links = linksById?.[r.id] ?? [];
          return (
            <div
              key={`${r.kind}-${r.id}`}
              className="flex flex-col gap-1 rounded-md bg-muted/50 px-2 py-1.5 text-xs"
            >
              <div className="flex flex-wrap items-start gap-2">
                <span className="shrink-0 font-mono text-muted-foreground">#{r.id}</span>
                {r.state && <span className="shrink-0 text-muted-foreground">{r.state}</span>}
                <span className="min-w-32 flex-1 break-words text-foreground">{r.summary || "—"}</span>
                {r.inherited && r.source_task_id && (
                  <Badge variant="outline" className="shrink-0">
                    {swt("interface.m0570")}{r.source_task_id} {swt("interface.m0357")}
                  </Badge>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-1">
                {links.length > 0 ? (
                  links.map((lk) => (
                    <Badge
                      key={`${lk.relation}-${lk.domain}-${lk.claimId ?? 0}`}
                      variant="secondary"
                      className="px-1.5 py-0 text-[10px]"
                    >
                      {lk.label}
                    </Badge>
                  ))
                ) : (
                  <span className="text-muted-foreground text-[10px]">
                    {swt("app.dcGraphRefAnchored")}
                  </span>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function AssetSheet({
  node,
  taskId,
  domainCoverageEnabled = false,
  cardSummary = null,
  onOpenChange,
}: {
  node: CoverageGraphNode | null;
  taskId: string;
  domainCoverageEnabled?: boolean;
  cardSummary?: AssetCoverageSummary | null;
  onOpenChange: (open: boolean) => void;
}) {
  "use no memo";
  const { t: swt } = useI18n();

  const meta = node ? kindMeta[node.kind] : null;
  const Icon = meta?.icon;
  const raw = node ? JSON.stringify(node, null, 2) : "";
  const [refs, setRefs] = React.useState<CoverageAssetRefs | null>(null);
  const [detail, setDetail] = React.useState<AssetCoverageDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [detailError, setDetailError] = React.useState<string | null>(null);
  const [detailRetryTick, setDetailRetryTick] = React.useState(0);

  const assetId = node?.asset_id ?? 0;
  const showDomainDetail = Boolean(domainCoverageEnabled && node?.in_scope && assetId > 0);

  React.useEffect(() => {
    setRefs(null);
    if (!assetId) return;
    let cancelled = false;
    api
      .taskAssetRefs(taskId, assetId)
      .then((r) => {
        if (!cancelled) setRefs(r);
      })
      .catch(() => {
        /* No references or an error; hide this section. */
      });
    return () => {
      cancelled = true;
    };
  }, [assetId, taskId]);

  React.useEffect(() => {
    setDetail(null);
    setDetailError(null);
    if (!showDomainDetail || !assetId) {
      setDetailLoading(false);
      return;
    }
    let cancelled = false;
    setDetailLoading(true);
    api
      .taskCoverageAssetDetail(taskId, assetId)
      .then((d) => {
        if (!cancelled) setDetail(d);
      })
      .catch((err) => {
        if (!cancelled) {
          setDetailError(err instanceof Error && err.message ? err.message : "failed");
        }
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [assetId, taskId, showDomainDetail, detailRetryTick]);

  const domainActiveForSheet = showDomainDetail && detail?.enabled !== false;
  const effectiveSummary =
    domainActiveForSheet ? (detail?.in_scope && detail.summary ? detail.summary : cardSummary) : null;
  const refLinks = React.useMemo(
    () => (domainActiveForSheet ? buildAssetRefRelationshipMap(detail, refs) : null),
    [domainActiveForSheet, detail, refs],
  );
  const stateStyle = effectiveSummary ? COVERAGE_STATE_META[effectiveSummary.state] : null;
  const hasRefs = Boolean(refs && (refs.intents.length > 0 || refs.facts.length > 0 || refs.findings.length > 0));

  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        className={cn(
          "flex w-full flex-col gap-0 p-0",
          domainActiveForSheet ? "data-[side=right]:sm:max-w-lg" : "data-[side=right]:sm:max-w-md",
        )}
      >
        {node && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
                  <Icon className="size-4 text-white" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <SheetTitle className="leading-tight">{meta.label}</SheetTitle>
                    {effectiveSummary && stateStyle && (
                      <span
                        data-sheet-header-badge="true"
                        className={cn(
                          "rounded-full border px-2 py-0.5 text-[10px] font-semibold",
                          stateStyle.badge,
                        )}
                      >
                        {formatAssetStateBadgeLabel(effectiveSummary, swt)} ·{" "}
                        {formatAssetCoverageCompactSummary(effectiveSummary)}
                      </span>
                    )}
                  </div>
                  <span className="text-muted-foreground block truncate font-mono text-xs" title={node.label}>
                    {node.label}
                  </span>
                </div>
              </div>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                {domainActiveForSheet && (
                  <AssetDomainBreakdown
                    enabled={domainActiveForSheet}
                    detail={detail}
                    fallbackSummary={cardSummary}
                    loading={detailLoading}
                    error={detailError}
                    onRetry={() => setDetailRetryTick((n) => n + 1)}
                    refs={refs}
                  />
                )}
                {domainActiveForSheet && hasRefs && refs && (
                  <section
                    data-asset-linked-refs="true"
                    className="flex flex-col gap-3 border-b pb-4"
                  >
                    <RefList
                      title={swt("interface.m0577")}
                      items={refs.intents}
                      linksById={refLinks?.intentLinks}
                      showCoverageLinks
                    />
                    <RefList
                      title={swt("interface.m0578")}
                      items={refs.facts}
                      linksById={refLinks?.factLinks}
                      showCoverageLinks
                    />
                    <RefList
                      title={swt("interface.m0579")}
                      items={refs.findings}
                      linksById={refLinks?.findingLinks}
                      showCoverageLinks
                    />
                  </section>
                )}
                <section>
                  <h4 className="text-muted-foreground mb-1 text-xs font-medium">{swt("interface.m0571")}</h4>
                  <DetailRow label={swt("interface.m0546")}>{meta.label}</DetailRow>
                  <DetailRow label={swt("interface.m0572")}>
                    {node.in_scope ? (
                      node.tested ? (
                        <span className="text-emerald-600 dark:text-emerald-400">{swt("interface.m0573")}</span>
                      ) : (
                        <span className="text-neutral-500">{swt("interface.m0574")}</span>
                      )
                    ) : (
                      <span className="text-neutral-400">{swt("interface.m0575")}</span>
                    )}
                  </DetailRow>
                  <DetailRow label={swt("interface.m0232")}>{node.domain}</DetailRow>
                  <DetailRow label={swt("interface.m0142")}>{node.root_domain}</DetailRow>
                  <DetailRow label="IP">{node.ip}</DetailRow>
                  <DetailRow label={swt("interface.m0244")}>{node.port ? node.port : undefined}</DetailRow>
                  <DetailRow label="URL">
                    {node.url ? <span className="font-mono text-xs break-all">{node.url}</span> : undefined}
                  </DetailRow>
                  <DetailRow label={swt("interface.m0246")}>{node.page_title}</DetailRow>
                  <DetailRow label={swt("interface.m0245")}>{node.status_code ? node.status_code : undefined}</DetailRow>
                  <DetailRow label="App">{node.app_name}</DetailRow>
                  <DetailRow label={swt("interface.m0576")}>
                    {node.asset_id ? <span className="font-mono text-xs">{node.asset_id}</span> : undefined}
                  </DetailRow>
                </section>
                {!domainActiveForSheet && hasRefs && refs && (
                  <section className="flex flex-col gap-3 border-t pt-3">
                    <RefList title={swt("interface.m0577")} items={refs.intents} />
                    <RefList title={swt("interface.m0578")} items={refs.facts} />
                    <RefList title={swt("interface.m0579")} items={refs.findings} />
                  </section>
                )}
                <section className="border-t pt-3">
                  <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">{swt("interface.m0580")}</h4>
                  <pre className="bg-muted/50 text-foreground max-w-full overflow-hidden rounded-md border p-3 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap">
                    {raw}
                  </pre>
                </section>
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function FoldSheet({
  fold,
  onOpenChange,
  onShowMore,
  onPick,
}: {
  fold: FoldNode | null;
  onOpenChange: (open: boolean) => void;
  onShowMore: (groupId: string) => void;
  onPick: (n: CoverageGraphNode) => void;
}) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();

  const meta = fold ? kindMeta[fold.kind] : null;
  const Icon = meta?.icon;
  return (
    <Sheet open={fold !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {fold && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <SheetTitle className="text-base">
                {swt("interface.m0581")}{" "}{meta.label}（{fold.hidden.length}）
              </SheetTitle>
              <p className="text-muted-foreground text-xs">{swt("interface.m0582")}</p>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex flex-col gap-1 p-3">
                {fold.hidden.map((n) => (
                  <button
                    key={n.key}
                    type="button"
                    onClick={() => onPick(n)}
                    className="hover:bg-accent flex items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm"
                  >
                    <span
                      className={cn(
                        "flex size-5 shrink-0 items-center justify-center rounded",
                        n.tested ? meta.iconBg : "bg-neutral-400 dark:bg-neutral-600",
                      )}
                    >
                      <Icon className="size-3 text-white" />
                    </span>
                    <span className="min-w-0 flex-1 truncate font-mono text-xs" title={n.label}>
                      {n.label}
                    </span>
                    {n.tested && <span className="size-1.5 shrink-0 rounded-full bg-emerald-500" />}
                  </button>
                ))}
              </div>
            </ScrollArea>
            <div className="border-t p-3">
              <Button className="w-full" variant="outline" onClick={() => onShowMore(fold.groupId)}>
                {swt("interface.m0583")}{FOLD_STEP}）
              </Button>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

// ---------------------------------------------------------------------------
type DomainCoverageGraphState = {
  status: DomainCoverageLoadStatus;
  totalAssets: number;
  stateTotals: AssetCoverageStateTotals[];
  loadedByState: Record<AssetCoverageState, AssetCoverageSummary[]>;
  statePages: Record<AssetCoverageState, number>;
  stateHasMore: Partial<Record<AssetCoverageState, boolean>>;
  loadingStates: Partial<Record<AssetCoverageState, boolean>>;
  stateErrors: Partial<Record<AssetCoverageState, string>>;
  error: string | null;
};

function initialStatePages(): Record<AssetCoverageState, number> {
  return {
    in_flight: 1,
    blocked: 1,
    partial: 1,
    covered: 1,
    untested: 1,
    not_applicable: 1,
  };
}

function initialCoverageState(effectiveDomain: boolean): DomainCoverageGraphState {
  return {
    status: effectiveDomain ? "loading" : "disabled",
    totalAssets: 0,
    stateTotals: [],
    loadedByState: emptyLoadedByState(),
    statePages: initialStatePages(),
    stateHasMore: {},
    loadingStates: {},
    stateErrors: {},
    error: null,
  };
}

function GraphInner({
  taskId,
  coverageEnabled = true,
  domainCoverageEnabled = false,
}: {
  taskId: string;
  coverageEnabled?: boolean;
  domainCoverageEnabled?: boolean;
}) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();
  const effectiveDomain = isEffectiveDomainCoverage(coverageEnabled, domainCoverageEnabled);

  const [data, setData] = React.useState<{
    nodes: CoverageGraphNode[];
    edges: CoverageGraphEdge[];
  } | null>(null);
  const [graphLoading, setGraphLoading] = React.useState(true);
  const [graphError, setGraphError] = React.useState<string | null>(null);
  const [coverageState, setCoverageState] = React.useState<DomainCoverageGraphState>(() =>
    initialCoverageState(effectiveDomain),
  );
  const [expanded, setExpanded] = React.useState<Map<string, number>>(new Map());
  const [selectedAsset, setSelectedAsset] = React.useState<CoverageGraphNode | null>(null);
  const [selectedFoldId, setSelectedFoldId] = React.useState<string | null>(null);

  const graphSeqRef = React.useRef(0);
  const covSeqRef = React.useRef(0);
  const statePagesRef = React.useRef<Record<AssetCoverageState, number>>(initialStatePages());
  const loadingStatesRef = React.useRef<Partial<Record<AssetCoverageState, boolean>>>({});
  const containerRef = React.useRef<HTMLDivElement>(null);
  const graphRef = React.useRef<G6Graph | null>(null);
  const renderMapRef = React.useRef<Map<string, RenderNode>>(new Map());
  const gDataRef = React.useRef<{ nodes: G6NodeDatum[]; edges: { source: string; target: string }[] }>({
    nodes: [],
    edges: [],
  });

  const showDomainSurface = effectiveDomain && coverageState.status !== "disabled";

  const fetchGraphTopology = React.useCallback(() => {
    const seq = ++graphSeqRef.current;
    setGraphLoading(true);
    setGraphError(null);
    api
      .taskCoverageGraph(taskId)
      .then((g) => {
        if (seq !== graphSeqRef.current) return;
        const nodes = coverageEnabled ? (g.nodes ?? []) : (g.nodes ?? []).map((n) => ({ ...n, tested: false }));
        setData({ nodes, edges: g.edges ?? [] });
        setGraphError(null);
      })
      .catch((err) => {
        if (seq !== graphSeqRef.current) return;
        setGraphError(err instanceof Error && err.message ? err.message : "failed");
      })
      .finally(() => {
        if (seq === graphSeqRef.current) setGraphLoading(false);
      });
  }, [taskId, coverageEnabled]);

  const fetchCoverageAssets = React.useCallback(() => {
    const seq = ++covSeqRef.current;
    loadingStatesRef.current = {};
    if (!effectiveDomain) {
      statePagesRef.current = initialStatePages();
      setCoverageState(initialCoverageState(false));
      return;
    }
    setCoverageState((prev) => ({
      ...prev,
      status: prev.status === "ready" ? "ready" : "loading",
      loadingStates: {},
      stateErrors: {},
      error: null,
    }));
    api
      .taskCoverageAssets(taskId, { perStateLimit: DEFAULT_GROUP_PAGE_SIZE })
      .then((resp) => {
        if (seq !== covSeqRef.current) return;
        if (!resp.enabled) {
          statePagesRef.current = initialStatePages();
          setCoverageState(initialCoverageState(false));
          return;
        }
        const pages = initialStatePages();
        statePagesRef.current = pages;
        setCoverageState({
          status: "ready",
          totalAssets: resp.total_assets,
          stateTotals: resp.state_totals ?? [],
          loadedByState: groupAssetsByState(resp.assets ?? []),
          statePages: pages,
          stateHasMore: resp.state_has_more ?? {},
          loadingStates: {},
          stateErrors: {},
          error: null,
        });
      })
      .catch((err) => {
        if (seq !== covSeqRef.current) return;
        const message = err instanceof Error && err.message ? err.message : "failed";
        setCoverageState((prev) => ({
          ...prev,
          status: prev.status === "ready" ? "ready" : "error",
          error: message,
        }));
      });
  }, [taskId, effectiveDomain]);

  const loadMoreForState = React.useCallback(
    (state: AssetCoverageState) => {
      if (!effectiveDomain || loadingStatesRef.current[state]) return;
      const baseSeq = covSeqRef.current;
      const nextPage = (statePagesRef.current[state] ?? 1) + 1;
      loadingStatesRef.current = { ...loadingStatesRef.current, [state]: true };
      setCoverageState((prev) => ({
        ...prev,
        loadingStates: { ...prev.loadingStates, [state]: true },
        stateErrors: { ...prev.stateErrors, [state]: undefined },
      }));
      api
        .taskCoverageAssets(taskId, { state, page: nextPage, pageSize: DEFAULT_GROUP_PAGE_SIZE })
        .then((resp) => {
          if (baseSeq !== covSeqRef.current) return;
          if (!resp.enabled) {
            setCoverageState(initialCoverageState(false));
            return;
          }
          statePagesRef.current = { ...statePagesRef.current, [state]: nextPage };
          setCoverageState((prev) => ({
            ...prev,
            totalAssets: resp.total_assets,
            stateTotals: resp.state_totals ?? prev.stateTotals,
            loadedByState: {
              ...prev.loadedByState,
              [state]: mergeLoadedStateAssets(prev.loadedByState[state] ?? [], resp.assets ?? []),
            },
            statePages: { ...prev.statePages, [state]: nextPage },
            stateHasMore: { ...prev.stateHasMore, [state]: resp.has_more },
            loadingStates: { ...prev.loadingStates, [state]: false },
            stateErrors: { ...prev.stateErrors, [state]: undefined },
          }));
        })
        .catch((err) => {
          if (baseSeq !== covSeqRef.current) return;
          const message = err instanceof Error && err.message ? err.message : "failed";
          setCoverageState((prev) => ({
            ...prev,
            loadingStates: { ...prev.loadingStates, [state]: false },
            stateErrors: { ...prev.stateErrors, [state]: message },
          }));
        })
        .finally(() => {
          if (baseSeq === covSeqRef.current) {
            loadingStatesRef.current = { ...loadingStatesRef.current, [state]: false };
          }
        });
    },
    [taskId, effectiveDomain],
  );

  const fetchAll = React.useCallback(() => {
    fetchGraphTopology();
    if (effectiveDomain) fetchCoverageAssets();
  }, [fetchGraphTopology, fetchCoverageAssets, effectiveDomain]);

  React.useEffect(() => {
    setData(null);
    setSelectedAsset(null);
    setSelectedFoldId(null);
    statePagesRef.current = initialStatePages();
    loadingStatesRef.current = {};
    setCoverageState(initialCoverageState(effectiveDomain));
    fetchGraphTopology();
    if (effectiveDomain) fetchCoverageAssets();
  }, [taskId, effectiveDomain, fetchGraphTopology, fetchCoverageAssets]);

  const { renderNodes, renderEdges } = React.useMemo(
    () =>
      !showDomainSurface && data
        ? computeVisible(data.nodes, data.edges, expanded)
        : { renderNodes: [] as RenderNode[], renderEdges: [] as CoverageGraphEdge[] },
    [swLocale, showDomainSurface, data, expanded],
  );

  const sig = React.useMemo(
    () =>
      `${renderNodes.map((n) => `${n.key}:${n.fold ? "f" : n.node.tested ? "t" : "u"}`).sort().join(",")}|${renderEdges.length}`,
    [swLocale, renderNodes, renderEdges],
  );

  gDataRef.current = {
    nodes: toG6Nodes(renderNodes),
    edges: renderEdges.map((e) => ({ source: e.src, target: e.dst })),
  };
  const rmap = new Map<string, RenderNode>();
  for (const rn of renderNodes) rmap.set(rn.key, rn);
  renderMapRef.current = rmap;

  const applyData = React.useCallback(() => {
    const graph = graphRef.current;
    if (!graph || graph.destroyed) return;
    graph.setData(gDataRef.current);
    void graph.render().catch((err) => {
      if (!graph.destroyed) console.error("[coverage-graph] render:", err);
    });
  }, []);

  // Only mount G6 in classic (domain coverage off) mode.
  React.useEffect(() => {
    if (showDomainSurface) return;
    let destroyed = false;
    let graph: G6Graph | null = null;
    void (async () => {
      const { Graph } = await import("@antv/g6");
      if (destroyed || !containerRef.current) return;
      graph = new Graph({
        container: containerRef.current,
        autoResize: true,
        autoFit: "view",
        background: "#f0f2f7",
        node: {
          style: {
            size: (d: unknown) => nd(d).size,
            fill: (d: unknown) => nodeFill(nd(d)),
            stroke: (d: unknown) => nodeStroke(nd(d)),
            lineWidth: (d: unknown) => (nd(d).fold || !nd(d).inScope ? 1 : 1.5),
            lineDash: (d: unknown) => (nd(d).fold || !nd(d).inScope ? [3, 3] : [0]),
            iconSrc: (d: unknown) => (nd(d).fold ? FOLD_ICON : KIND_ICON[nd(d).kind]),
            iconWidth: (d: unknown) => Math.max(12, nd(d).size * 0.55),
            iconHeight: (d: unknown) => Math.max(12, nd(d).size * 0.55),
            labelText: (d: unknown) => nd(d).lbl,
            labelFontSize: 10,
            labelPlacement: "bottom",
            labelFill: "#475569",
            labelBackground: true,
            labelBackgroundFill: "rgba(255,255,255,0.75)",
            labelBackgroundRadius: 3,
            labelPadding: [1, 3],
          },
        },
        edge: {
          style: { stroke: "#cbd5e1", lineWidth: 1, endArrow: false },
        },
        layout: {
          type: "d3-force",
          collide: { radius: (d: unknown) => (nd(d).size ? nd(d).size : 20) + 8 },
          link: {
            distance: (edge: unknown) => {
              const s = (edge as { source: string | { id?: string } }).source;
              const srcId = typeof s === "string" ? s : (s?.id ?? "");
              const src = renderMapRef.current.get(srcId);
              const k = src && !src.fold ? src.kind : "endpoint";
              return k === "company" || k === "root_domain" ? 120 : 60;
            },
          },
          manyBody: {
            strength: (d: unknown) => (nd(d).kind === "endpoint" || nd(d).fold ? -60 : -200),
          },
        },
        behaviors: ["drag-element-force", "drag-canvas", "zoom-canvas"],
      });
      graph.on("node:click", (evt: unknown) => {
        const id = (evt as { target?: { id?: string } }).target?.id;
        if (!id) return;
        const rn = renderMapRef.current.get(id);
        if (!rn) return;
        if (rn.fold) setSelectedFoldId(rn.key);
        else setSelectedAsset(rn.node);
      });
      graphRef.current = graph;
      applyData();
    })();
    return () => {
      destroyed = true;
      try {
        graph?.stopLayout();
      } catch {
        /* Teardown race guard. */
      }
      graph?.destroy();
      graphRef.current = null;
    };
  }, [applyData, showDomainSurface]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: sig intentionally triggers relayout
  React.useEffect(() => {
    if (!showDomainSurface) applyData();
  }, [sig, applyData, showDomainSurface]);

  const showMore = React.useCallback((groupId: string) => {
    setExpanded((prev) => {
      const m = new Map(prev);
      m.set(groupId, (m.get(groupId) ?? FOLD_LIMIT) + FOLD_STEP);
      return m;
    });
  }, []);

  const selectedFold =
    selectedFoldId != null
      ? ((renderNodes.find((n) => n.fold && n.key === selectedFoldId) as FoldNode | undefined) ?? null)
      : null;
  React.useEffect(() => {
    if (selectedFoldId != null && !selectedFold) setSelectedFoldId(null);
  }, [selectedFoldId, selectedFold]);

  const total = data?.nodes.length ?? 0;
  const tested = data?.nodes.filter((n) => n.in_scope && n.tested).length ?? 0;
  const inScope = data?.nodes.filter((n) => n.in_scope).length ?? 0;

  const selectedCardSummary = React.useMemo(() => {
    if (!showDomainSurface || !selectedAsset?.asset_id) return null;
    for (const list of Object.values(coverageState.loadedByState)) {
      const found = list.find((item) => item.asset_id === selectedAsset.asset_id);
      if (found) return found;
    }
    return null;
  }, [showDomainSurface, selectedAsset, coverageState.loadedByState]);

  const graphStatus: "loading" | "ready" | "error" =
    coverageState.status === "ready" ? "ready" : coverageState.status === "error" ? "error" : "loading";

  return (
    <div className="relative h-full w-full">
      {showDomainSurface ? (
        <AssetCoverageGraph
          taskId={taskId}
          graphNodes={data?.nodes ?? []}
          graphEdges={data?.edges ?? []}
          coverageStatus={graphStatus}
          stateTotals={coverageState.stateTotals}
          loadedByState={coverageState.loadedByState}
          stateHasMore={coverageState.stateHasMore}
          loadingStates={coverageState.loadingStates}
          stateErrors={coverageState.stateErrors}
          totalAssets={coverageState.totalAssets}
          inScopeCount={inScope}
          loading={graphLoading}
          coverageError={coverageState.error}
          graphError={graphError}
          onRefresh={fetchAll}
          onRetryCoverage={fetchCoverageAssets}
          onSelectAsset={setSelectedAsset}
          onLoadMoreState={loadMoreForState}
        />
      ) : (
        <>
          <div ref={containerRef} className="h-full w-full" />

          <div className="bg-card/95 pointer-events-auto absolute top-3 left-3 flex max-w-[340px] flex-col gap-2.5 rounded-lg border p-3 text-xs shadow-sm backdrop-blur">
            <div className="flex items-center justify-between gap-3">
              {total > 0 ? (
                <span className="text-muted-foreground">
                  {swt("interface.m0584")}<span className="text-foreground font-semibold tabular-nums">{inScope}</span>
                  {coverageEnabled && (
                    <>
                      {" "}
                      {swt("interface.m0585")}{" "}
                      <span className="font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">{tested}</span>
                    </>
                  )}
                </span>
              ) : (
                <span className="text-muted-foreground">{graphLoading ? swt("interface.m0260") : swt("interface.m0586")}</span>
              )}
              <Button variant="ghost" size="icon" className="size-6" onClick={fetchAll} title={swt("interface.m0225")}>
                <RefreshCw className={cn("size-3.5", graphLoading && "animate-spin")} />
              </Button>
            </div>
            <div className="flex flex-wrap gap-x-3 gap-y-1.5">
              {(Object.keys(kindMeta) as Kind[]).map((k) => {
                const m = kindMeta[k];
                const Icon = m.icon;
                return (
                  <span key={k} className="text-foreground inline-flex items-center gap-1.5">
                    <span className={cn("flex size-4 items-center justify-center rounded", m.iconBg)}>
                      <Icon className="size-2.5 text-white" />
                    </span>
                    {m.label}
                  </span>
                );
              })}
            </div>
            <div className="border-border/60 text-muted-foreground flex flex-wrap gap-x-3 gap-y-1.5 border-t pt-2">
              {coverageEnabled && (
                <>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="size-3 rounded-full bg-emerald-500" /> {swt("interface.m0587")}</span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="size-3 rounded-full bg-neutral-400" /> {swt("interface.m0588")}</span>
                </>
              )}
              <span className="inline-flex items-center gap-1.5">
                <span className="size-3 rounded-full border border-dashed border-neutral-400 bg-neutral-200" /> {swt("interface.m0589")}</span>
            </div>
            <p className="text-muted-foreground/80 border-border/60 border-t pt-2 leading-relaxed">
              {swt("interface.m0590")}</p>
          </div>
        </>
      )}

      <AssetSheet
        node={selectedAsset}
        taskId={taskId}
        domainCoverageEnabled={showDomainSurface}
        cardSummary={selectedCardSummary}
        onOpenChange={(o) => !o && setSelectedAsset(null)}
      />
      <FoldSheet
        fold={selectedFold}
        onOpenChange={(o) => !o && setSelectedFoldId(null)}
        onShowMore={showMore}
        onPick={(n) => {
          setSelectedFoldId(null);
          setSelectedAsset(n);
        }}
      />
    </div>
  );
}

export function CoverageGraphTab({
  taskId,
  coverageEnabled = true,
  domainCoverageEnabled = false,
}: {
  taskId: string;
  coverageEnabled?: boolean;
  domainCoverageEnabled?: boolean;
}) {
  "use no memo";
  const effectiveDomain = isEffectiveDomainCoverage(coverageEnabled, domainCoverageEnabled);

  return (
    <div className="flex flex-col">
      {effectiveDomain && <DomainCoveragePanel taskId={taskId} />}
      <Card>
        <CardContent className="p-0">
          <div className="h-[72vh] w-full overflow-hidden rounded-xl">
            <GraphInner
              taskId={taskId}
              coverageEnabled={coverageEnabled}
              domainCoverageEnabled={effectiveDomain}
            />
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
