"use client";
import { useI18n } from "@/i18n";
import { getIntlLocale, translate as swt } from "@/i18n/runtime";

("use no memo");

import * as React from "react";

import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  EdgeText,
  type EdgeProps,
  Handle,
  MarkerType,
  MiniMap,
  type NodeProps,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge as RFEdge,
  getBezierPath,
  type Node as RFNode,
  useEdgesState,
  useNodesState,
  useViewport,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import {
  AlertTriangle,
  Bug,
  Compass,
  Flag,
  FlaskConical,
  Layers,
  Lightbulb,
  Loader2,
  type LucideIcon,
  RefreshCw,
  Target,
} from "lucide-react";

import { COVERAGE_STATE_META, domainStatusStyle, formatAssetStateBadgeLabel } from "@/components/asset-coverage-graph";
import { ExplorationAssetDetailSheet } from "@/components/exploration-asset-sheet";
import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import type { MessageKey } from "@/i18n/catalog";
import { ASSET_COVERAGE_STATE_ORDER, formatAssetCoverageCompactSummary } from "@/lib/asset-coverage-graph";
import { parseIntentCoverageTargets } from "@/lib/domain-coverage";
import {
  collectCoverageGroupInstances,
  collectIntentCoverageAssetGroups,
  coverageAliasNodeId,
  expandCoverageAliasEdges,
  type ExplorationAssetCoverageState,
  type IntentCoverageAssetGroup,
} from "@/lib/exploration-coverage-groups";
import {
  explorationEdgeAriaLabel,
  explorationEdgeBaseStyle,
  explorationEdgeHighlightStyle,
} from "@/lib/exploration-edge-highlight";
import { routeExplorationEdge, type FlowRect } from "@/lib/exploration-edge-routing";
import { type Tone, toneClasses } from "@/lib/status";
import type { AssetCoverageSummary, Edge, ExploreKind, TaskNode } from "@/lib/types";
import { cn } from "@/lib/utils";

export const relLabel: Record<string, string> = {
  get spawns() {
    return swt("interface.m0529");
  },
  get derived_from() {
    return swt("interface.m0530");
  },
  get yields() {
    return swt("interface.m0531");
  },
  get proves() {
    return swt("interface.m0532");
  },
};

export const relColor: Record<string, string> = {
  spawns: "#10b981",
  derived_from: "#6366f1",
  yields: "#f59e0b",
  proves: "#ef4444",
};

const AUTO_COVERAGE_GROUPS_MAX_NODES = 120;

type TypeMeta = {
  label: string;
  icon: LucideIcon;
  iconBg: string;
  chip: string;
  hex: string;
};

const typeMeta: Record<ExploreKind, TypeMeta> = {
  task: {
    get label() {
      return swt("interface.m0522");
    },
    icon: Flag,
    iconBg: "bg-slate-500",
    chip: "bg-slate-500/15 text-slate-600 dark:text-slate-300",
    hex: "#64748b",
  },
  begin: {
    get label() {
      return swt("interface.m0521");
    },
    icon: Flag,
    iconBg: "bg-slate-500",
    chip: "bg-slate-500/15 text-slate-600 dark:text-slate-300",
    hex: "#64748b",
  },
  goal: {
    get label() {
      return swt("interface.m0523");
    },
    icon: Target,
    iconBg: "bg-emerald-500",
    chip: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
    hex: "#10b981",
  },
  hint: {
    get label() {
      return swt("interface.m0527");
    },
    icon: Lightbulb,
    iconBg: "bg-violet-500",
    chip: "bg-violet-500/15 text-violet-600 dark:text-violet-400",
    hex: "#8b5cf6",
  },
  intent: {
    get label() {
      return swt("interface.m0524");
    },
    icon: Compass,
    iconBg: "bg-blue-500",
    chip: "bg-blue-500/15 text-blue-600 dark:text-blue-400",
    hex: "#3b82f6",
  },
  fact: {
    get label() {
      return swt("interface.m0525");
    },
    icon: FlaskConical,
    iconBg: "bg-amber-500",
    chip: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
    hex: "#f59e0b",
  },
  finding: {
    get label() {
      return swt("interface.m0526");
    },
    icon: Bug,
    iconBg: "bg-rose-500",
    chip: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
    hex: "#f43f5e",
  },
  digest: {
    get label() {
      return swt("interface.m0528");
    },
    icon: Layers,
    iconBg: "bg-teal-500",
    chip: "bg-teal-500/15 text-teal-600 dark:text-teal-400",
    hex: "#14b8a6",
  },
};

// Task root is an origin fact (kind='fact', state='origin'), displayed as Start.
function viewKind(n: TaskNode): ExploreKind {
  return n.type === "fact" && n.state === "origin" ? "begin" : n.type;
}

function prioTone(p: number): Tone {
  return p >= 8 ? "red" : p >= 5 ? "amber" : "slate";
}

const summaryFields: Record<ExploreKind, string[]> = {
  task: ["summary", "description"],
  begin: ["summary", "description"],
  goal: ["text"],
  hint: [],
  intent: ["summary"],
  fact: ["summary"],
  finding: ["name", "summary"],
  digest: ["body"],
};

function nodeSummary(n: TaskNode): string {
  const raw = n.payload ?? "";
  const fields = summaryFields[viewKind(n)] ?? [];
  if (fields.length && raw.trim()) {
    try {
      const obj: unknown = JSON.parse(raw);
      if (obj && typeof obj === "object") {
        for (const f of fields) {
          const v = (obj as Record<string, unknown>)[f];
          if (typeof v === "string" && v.trim()) return v;
        }
      }
    } catch {
      /* Display non-JSON content unchanged. */
    }
  }
  return raw;
}

// digestMemberIds reads the fact/intent ids a digest folds from its payload
// (member_ids.{facts,intents}); ids are numbers in JSON, node ids are strings.
function digestMemberIds(n: TaskNode): string[] {
  if (n.type !== "digest" || !n.payload) return [];
  try {
    const p = JSON.parse(n.payload) as {
      member_ids?: { facts?: Array<string | number>; intents?: Array<string | number> };
    };
    return [...(p.member_ids?.facts ?? []), ...(p.member_ids?.intents ?? [])].map(String);
  } catch {
    return [];
  }
}

// collapseDigestGraph contracts each active digest's covered members into the
// digest super-node: the members are dropped from the rendered set and every
// edge touching a member is rewired onto its digest (member→member internal
// edges collapse to a self-loop and are dropped; the resulting edges are
// deduped by src+rel+dst). covers edges are structural and never drawn.
// Superseded digests (no covers edges) are dropped entirely. A graph with no
// active digest passes through unchanged. The full node list is kept by the
// caller so the detail drawer can still resolve a folded member by id.
function collapseDigestGraph(nodes: TaskNode[], edges: Edge[]): { viewNodes: TaskNode[]; viewEdges: Edge[] } {
  const activeDigests = new Set(nodes.filter((n) => n.type === "digest" && n.state === "active").map((n) => n.id));
  const memberToDigest = new Map<string, string>();
  for (const e of edges) {
    if (e.rel === "covers" && activeDigests.has(e.src)) memberToDigest.set(e.dst, e.src);
  }
  const viewNodes = nodes.filter((n) => (n.type === "digest" ? n.state === "active" : !memberToDigest.has(n.id)));
  const remap = (id: string) => memberToDigest.get(id) ?? id;
  const seen = new Set<string>();
  const rewired: Edge[] = [];
  // src+dst of every rewired yields edge, so the inverse derived_from can be dropped.
  const produced = new Set<string>();
  for (const e of edges) {
    if (e.rel === "covers") continue;
    const src = remap(e.src);
    const dst = remap(e.dst);
    if (src === dst) continue;
    const key = `${src}\x00${e.rel}\x00${dst}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (e.rel === "yields") produced.add(`${src} ${dst}`);
    rewired.push(src === e.src && dst === e.dst ? e : { ...e, src, dst });
  }
  // yields(A→B) and derived_from(B→A) are inverse relations: a finding is
  // yielded by one intent but derived_from other intents, so the raw graph has
  // no 2-cycle. Folding those distinct intents into one digest collapses both
  // onto the digest↔member pair, leaving a redundant reverse edge the layered
  // layout draws as an overlapping back-edge. Drop each derived_from whose
  // reverse yields exists, keeping the production direction (→member).
  const viewEdges = rewired.filter((e) => !(e.rel === "derived_from" && produced.has(`${e.dst} ${e.src}`)));
  return { viewNodes, viewEdges };
}

const COL_W = 360;
const ROW_H = 140;
const NODE_W = 240;

type ExploreNodeData = { node: TaskNode; assetLabels?: Readonly<Record<string, string>> };
type ExploreRFNode = RFNode<ExploreNodeData, "explore">;

function pushMap(m: Map<string, string[]>, k: string, v: string) {
  const a = m.get(k);
  if (a) a.push(v);
  else m.set(k, [v]);
}

// A tagged intent grows its card by a header plus ~37px per rendered coverage target row.
function nodeRowHeight(node: TaskNode | undefined): number {
  const count = node ? parseIntentCoverageTargets(node).length : 0;
  return count === 0 ? ROW_H : ROW_H + 40 + count * 40;
}

// Rendered card height (without the layout row gutter) used as an edge-routing obstacle.
function nodeObstacleHeight(node: TaskNode | undefined): number {
  const count = node ? parseIntentCoverageTargets(node).length : 0;
  return 150 + count * 40;
}

function nodesOverlap(
  aPos: { x: number; y: number },
  aHeight: number,
  bPos: { x: number; y: number },
  bHeight: number,
): boolean {
  return Math.abs(aPos.x - bPos.x) < NODE_W && aPos.y < bPos.y + bHeight && bPos.y < aPos.y + aHeight;
}

// computeLayout auto-layers nodes by longest path along edges (cycle-safe DFS
// break + barycenter ordering), so origin → … → finding reads left-to-right.
export function computeLayout(nodes: TaskNode[], edges: Edge[]): Map<string, { x: number; y: number }> {
  const order = nodes.map((n) => n.id);
  const idset = new Set(order);
  const valid = edges.filter((e) => idset.has(e.src) && idset.has(e.dst));
  const key = (s: string, d: string) => `${s}->${d}`;

  const out = new Map<string, string[]>();
  for (const e of valid) pushMap(out, e.src, e.dst);

  const seen = new Map<string, 0 | 1 | 2>();
  const back = new Set<string>();
  for (const root of order) {
    if ((seen.get(root) ?? 0) !== 0) continue;
    const stack: Array<{ u: string; i: number }> = [{ u: root, i: 0 }];
    seen.set(root, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const nbrs = out.get(top.u) ?? [];
      if (top.i >= nbrs.length) {
        seen.set(top.u, 2);
        stack.pop();
        continue;
      }
      const v = nbrs[top.i++];
      const s = seen.get(v) ?? 0;
      if (s === 1) back.add(key(top.u, v));
      else if (s === 0) {
        seen.set(v, 1);
        stack.push({ u: v, i: 0 });
      }
    }
  }

  const dagSucc = new Map<string, string[]>();
  const indeg = new Map<string, number>(order.map((id) => [id, 0]));
  for (const e of valid) {
    if (back.has(key(e.src, e.dst))) continue;
    pushMap(dagSucc, e.src, e.dst);
    indeg.set(e.dst, (indeg.get(e.dst) ?? 0) + 1);
  }
  const layer = new Map<string, number>(order.map((id) => [id, 0]));
  const queue = order.filter((id) => (indeg.get(id) ?? 0) === 0);
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi];
    for (const v of dagSucc.get(u) ?? []) {
      layer.set(v, Math.max(layer.get(v) ?? 0, (layer.get(u) ?? 0) + 1));
      const d = (indeg.get(v) ?? 0) - 1;
      indeg.set(v, d);
      if (d === 0) queue.push(v);
    }
  }

  const maxLayer = Math.max(0, ...layer.values());
  const columns: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const id of order) columns[layer.get(id) ?? 0].push(id);

  const colIndexOf = new Map<string, number>();
  columns.forEach((ids, c) => ids.forEach((id) => colIndexOf.set(id, c)));
  const neighbors = new Map<string, string[]>();
  for (const e of valid) {
    const cs = colIndexOf.get(e.src);
    const cd = colIndexOf.get(e.dst);
    if (cs === undefined || cd === undefined || Math.abs(cs - cd) !== 1) continue;
    pushMap(neighbors, e.src, e.dst);
    pushMap(neighbors, e.dst, e.src);
  }
  const sweep = (dir: 1 | -1) => {
    const start = dir === 1 ? 1 : columns.length - 2;
    const end = dir === 1 ? columns.length : -1;
    for (let c = start; c !== end; c += dir) {
      const ref = c - dir;
      const refIndex = new Map(columns[ref].map((id, i) => [id, i]));
      const scored = columns[c].map((id, i) => {
        const ns = (neighbors.get(id) ?? [])
          .map((nid) => refIndex.get(nid))
          .filter((v): v is number => v !== undefined);
        const bary = ns.length ? ns.reduce((a, b) => a + b, 0) / ns.length : i;
        return { id, bary, i };
      });
      scored.sort((a, b) => a.bary - b.bary || a.i - b.i);
      columns[c] = scored.map((s) => s.id);
    }
  };
  for (let iter = 0; iter < 4; iter++) {
    sweep(1);
    sweep(-1);
  }

  // Tagged intents render a coverage block, so each row's height depends on its card.
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const heights = new Map(order.map((id) => [id, nodeRowHeight(byId.get(id))]));
  const colHeights = columns.map((ids) => ids.reduce((sum, id) => sum + (heights.get(id) ?? ROW_H), 0));
  const maxColHeight = Math.max(ROW_H, ...colHeights);
  const pos = new Map<string, { x: number; y: number }>();
  columns.forEach((ids, c) => {
    let y = (maxColHeight - colHeights[c]) / 2;
    for (const id of ids) {
      pos.set(id, { x: c * COL_W, y });
      y += heights.get(id) ?? ROW_H;
    }
  });
  return pos;
}

const GROUP_HEADER_H = 92;
const GROUP_PAD_X = 24;
const GROUP_PAD_BOTTOM = 20;
const GROUP_CARD_GAP_X = 20;
const GROUP_CARD_GAP_Y = 20;
const GROUP_UNIT_GAP_Y = 32;
const GROUP_COL_GAP_X = 120;
const GROUP_MIN_W = 420;
const MAX_GROUP_DOMAIN_BADGES = 3;

export interface CoverageGroupBoxLayout {
  id: string;
  assetId: number;
  intentIds: string[];
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface CoverageGroupedLayout {
  positions: Map<string, { x: number; y: number }>;
  boxes: CoverageGroupBoxLayout[];
}

export function coverageGroupNodeId(assetId: number): string {
  return `coverage-group:${assetId}`;
}

export { coverageAliasNodeId };

// Layout normal exploration nodes and asset-group containers as separate column units so
// large group borders never overlap ordinary exploration nodes or each other.
export function computeCoverageGroupLayout(
  nodes: TaskNode[],
  edges: Edge[],
  groups: ReadonlyArray<IntentCoverageAssetGroup>,
): CoverageGroupedLayout {
  const base = computeLayout(nodes, edges);
  if (groups.length === 0) return { positions: base, boxes: [] };
  const nodeById = new Map(nodes.map((n) => [n.id, n]));
  const instances = collectCoverageGroupInstances(groups);

  type MeasuredGroup = {
    group: IntentCoverageAssetGroup;
    layer: number;
    orderY: number;
    width: number;
    height: number;
    memberOffsets: Map<string, { x: number; y: number }>;
  };
  const measured: MeasuredGroup[] = [];

  for (const group of groups) {
    const memberEntries = (instances.byAsset.get(group.assetId) ?? [])
      .map((inst) => ({ instanceId: inst.id, node: nodeById.get(inst.nodeId) }))
      .filter((entry): entry is { instanceId: string; node: TaskNode } => Boolean(entry.node));
    if (memberEntries.length === 0) continue;
    const members = memberEntries.map((entry) => entry.node);
    const layerCounts = new Map<number, number>();
    let minY = Number.POSITIVE_INFINITY;
    for (const member of members) {
      const pos = base.get(member.id);
      const layer = Math.round((pos?.x ?? 0) / COL_W);
      layerCounts.set(layer, (layerCounts.get(layer) ?? 0) + 1);
      minY = Math.min(minY, pos?.y ?? 0);
    }
    const layer = [...layerCounts.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0])[0]?.[0] ?? 0;

    const cols = members.length <= 2 ? 1 : 2;
    const gridW = cols * NODE_W + (cols - 1) * GROUP_CARD_GAP_X;
    const width = Math.max(GROUP_MIN_W, gridW + GROUP_PAD_X * 2);
    const contentPadX = Math.floor((width - gridW) / 2);
    const heights = members.map((m) => nodeRowHeight(m));
    const rowCount = Math.ceil(members.length / cols);
    const rowHeights = Array.from({ length: rowCount }, () => 0);
    members.forEach((_m, idx) => {
      const row = Math.floor(idx / cols);
      rowHeights[row] = Math.max(rowHeights[row], heights[idx]);
    });
    const memberOffsets = new Map<string, { x: number; y: number }>();
    let curY = GROUP_HEADER_H;
    for (let row = 0; row < rowCount; row++) {
      for (let col = 0; col < cols; col++) {
        const idx = row * cols + col;
        if (idx >= members.length) continue;
        memberOffsets.set(memberEntries[idx].instanceId, {
          x: contentPadX + col * (NODE_W + GROUP_CARD_GAP_X),
          y: curY,
        });
      }
      curY += rowHeights[row] + (row < rowCount - 1 ? GROUP_CARD_GAP_Y : 0);
    }
    measured.push({
      group,
      layer,
      orderY: minY,
      width,
      height: curY + GROUP_PAD_BOTTOM,
      memberOffsets,
    });
  }

  if (measured.length === 0) return { positions: base, boxes: [] };

  type Unit = {
    id: string;
    kind: "node" | "group";
    layer: number;
    width: number;
    height: number;
    orderY: number;
    node?: TaskNode;
    group?: MeasuredGroup;
  };
  const columns = new Map<number, Unit[]>();
  const pushUnit = (unit: Unit) => {
    const arr = columns.get(unit.layer);
    if (arr) arr.push(unit);
    else columns.set(unit.layer, [unit]);
  };
  for (const node of nodes) {
    if (instances.groupedNodeIds.has(node.id)) continue;
    const pos = base.get(node.id) ?? { x: 0, y: 0 };
    pushUnit({
      id: node.id,
      kind: "node",
      layer: Math.round(pos.x / COL_W),
      width: NODE_W,
      height: nodeRowHeight(node),
      orderY: pos.y,
      node,
    });
  }
  for (const g of measured) {
    pushUnit({
      id: coverageGroupNodeId(g.group.assetId),
      kind: "group",
      layer: g.layer,
      width: g.width,
      height: g.height,
      orderY: g.orderY,
      group: g,
    });
  }

  const maxLayer = Math.max(0, ...columns.keys());
  const columnWidths = new Map<number, number>();
  const columnHeights = new Map<number, number>();
  for (let layer = 0; layer <= maxLayer; layer++) {
    const units = (columns.get(layer) ?? []).sort((a, b) => a.orderY - b.orderY || a.id.localeCompare(b.id));
    columns.set(layer, units);
    const widest = Math.max(COL_W, ...units.map((u) => u.width + GROUP_COL_GAP_X));
    columnWidths.set(layer, widest);
    const height = units.reduce((sum, u) => sum + u.height, 0) + Math.max(0, units.length - 1) * GROUP_UNIT_GAP_Y;
    columnHeights.set(layer, height);
  }
  const maxColHeight = Math.max(ROW_H, ...columnHeights.values());
  const colX = new Map<number, number>();
  let curX = 0;
  for (let layer = 0; layer <= maxLayer; layer++) {
    colX.set(layer, curX);
    curX += columnWidths.get(layer) ?? COL_W;
  }

  const positions = new Map<string, { x: number; y: number }>();
  const boxes: CoverageGroupBoxLayout[] = [];
  for (let layer = 0; layer <= maxLayer; layer++) {
    const units = columns.get(layer) ?? [];
    const x = colX.get(layer) ?? 0;
    let y = (maxColHeight - (columnHeights.get(layer) ?? 0)) / 2;
    for (const unit of units) {
      if (unit.kind === "node" && unit.node) {
        positions.set(unit.node.id, { x, y });
      } else if (unit.kind === "group" && unit.group) {
        boxes.push({
          id: unit.id,
          assetId: unit.group.group.assetId,
          intentIds: unit.group.group.intentIds,
          x,
          y,
          width: unit.width,
          height: unit.height,
        });
        for (const [memberId, offset] of unit.group.memberOffsets) {
          positions.set(memberId, { x: x + offset.x, y: y + offset.y });
        }
      }
      y += unit.height + GROUP_UNIT_GAP_Y;
    }
  }
  return { positions, boxes };
}

// Dify-style node card.
export function ExploreNode({ data, selected }: NodeProps<ExploreRFNode>) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();

  const n = data.node;
  const kind = viewKind(n);
  const meta = typeMeta[kind] ?? typeMeta.intent;
  const Icon = meta.icon;
  const showState = n.type === "goal" || n.type === "intent";
  const showPriority = (n.type === "goal" || n.type === "intent") && n.priority > 0;
  const isLive = !n.inherited && n.type === "intent" && n.state === "running";
  const coverageTargets = parseIntentCoverageTargets(n, data.assetLabels);

  return (
    <div
      className={cn(
        "w-[240px] cursor-pointer rounded-2xl border-2 transition-colors",
        selected ? "border-blue-500" : isLive ? "border-blue-400/70" : "border-transparent",
      )}
    >
      <div className="group relative rounded-[14px] border border-black/[0.06] bg-white shadow-sm transition-shadow hover:shadow-lg dark:border-white/10 dark:bg-neutral-900">
        <Handle
          type="target"
          position={Position.Left}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />
        <div className="flex items-center gap-2 px-3 pt-3 pb-1.5">
          <span className={cn("flex size-6 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}>
            <Icon className="size-3.5 text-white" />
          </span>
          <span className="grow truncate text-[13px] font-semibold text-neutral-700 dark:text-neutral-100">
            {meta.label}
          </span>
          {isLive && (
            <span className="relative flex size-2 shrink-0">
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-blue-400 opacity-70" />
              <span className="relative inline-flex size-2 rounded-full bg-blue-500" />
            </span>
          )}
          {showPriority && (
            <span
              className={cn(
                "shrink-0 rounded-md px-1.5 py-0.5 text-[10px] font-semibold tabular-nums",
                toneClasses[prioTone(n.priority)],
              )}
            >
              P{n.priority}
            </span>
          )}
        </div>
        <div className="line-clamp-3 px-3 pb-2 text-[13px] leading-snug text-neutral-500 dark:text-neutral-400">
          {nodeSummary(n) || meta.label}
        </div>
        {coverageTargets.length > 0 && (
          <div
            data-coverage-targets="node"
            className="mx-3 mb-2 rounded-lg border border-black/[0.08] bg-neutral-50/80 px-2 py-1.5 dark:border-white/10 dark:bg-neutral-800/60"
          >
            <div className="mb-1 flex items-center justify-between gap-2">
              <span className="truncate font-medium text-[10px] text-neutral-500 dark:text-neutral-400">
                {swt("app.dcCoverageTargets")}
              </span>
              <span className="shrink-0 font-medium text-[10px] text-neutral-500 tabular-nums dark:text-neutral-400">
                {coverageTargets.length}
              </span>
            </div>
            <ul className="divide-y divide-black/[0.06] dark:divide-white/10">
              {coverageTargets.map((target) => (
                <li
                  key={`${target.assetId}:${target.domain}`}
                  className="flex min-w-0 flex-col gap-0.5 py-1 first:pt-0 last:pb-0"
                  title={`${target.assetLabel} · ${target.domainLabel}`}
                >
                  <span className="truncate font-mono text-[10px] text-neutral-700 leading-snug dark:text-neutral-200">
                    {target.assetLabel}
                  </span>
                  <span className="truncate text-[10px] text-neutral-500 leading-tight dark:text-neutral-400">
                    {target.domainLabel}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
        <div className="flex items-center justify-between gap-2 px-3 pb-2.5">
          {n.inherited && n.source_task_id ? (
            <Badge
              variant="outline"
              className="max-w-32 truncate"
              title={swt("interface.m2198", { p0: n.source_task_id })}
            >
              {swt("interface.m0570")}
              {n.source_task_id}
            </Badge>
          ) : showState ? (
            <StatusBadge
              domain={n.type === "goal" ? "goal" : "intent"}
              value={n.state}
              dot
              className="px-1.5 py-0 text-[10px]"
            />
          ) : (
            <span className="text-[10px] text-neutral-400 dark:text-neutral-500">{meta.label}</span>
          )}
          <span className="shrink-0 font-mono text-[10px] text-neutral-400 dark:text-neutral-500">#{n.id}</span>
        </div>
        <Handle
          type="source"
          position={Position.Right}
          className="!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
        />
      </div>
    </div>
  );
}

type CoverageGroupNodeData = {
  group: IntentCoverageAssetGroup;
  summary: AssetCoverageSummary | null;
  status: "ready" | "loading" | "error" | "unknown";
  onSelect?: (group: IntentCoverageAssetGroup) => void;
  onRetry?: () => void;
};
type CoverageGroupRFNode = RFNode<CoverageGroupNodeData, "coverageGroup">;

function explorationGroupStatus(
  summary: AssetCoverageSummary | null,
  state: ExplorationAssetCoverageState,
): CoverageGroupNodeData["status"] {
  if (summary) return "ready";
  if (state.status === "error") return "error";
  if (state.status === "ready" || state.status === "disabled") return "unknown";
  return "loading";
}

type CoverageStateStyleMap = (typeof COVERAGE_STATE_META)[keyof typeof COVERAGE_STATE_META];

function coverageGroupContainerClass(isError: boolean, stateStyle: CoverageStateStyleMap | null): string {
  if (isError) {
    return "rounded-3xl border-[4px] border-rose-500 bg-rose-50/75 shadow-md ring-4 ring-rose-500/15 dark:border-rose-400 dark:bg-rose-950/35 dark:ring-rose-400/15";
  }
  if (stateStyle) return stateStyle.groupContainer;
  return "rounded-3xl border-[4px] border-dashed border-neutral-400 bg-neutral-100/75 shadow-md ring-4 ring-neutral-400/15 dark:border-neutral-600 dark:bg-neutral-900/55 dark:ring-neutral-600/15";
}

function coverageGroupPillClass(isError: boolean, stateStyle: CoverageStateStyleMap | null): string {
  if (stateStyle) return stateStyle.groupHeaderPill;
  if (isError) return "bg-rose-600 text-white dark:bg-rose-500 dark:text-white";
  return "bg-neutral-600 text-white dark:bg-neutral-500 dark:text-white";
}

function coverageGroupStateLabel(
  summary: AssetCoverageSummary | null,
  status: CoverageGroupNodeData["status"],
  t: (key: MessageKey, vars?: Record<string, string | number>) => string,
): string {
  if (summary) return formatAssetStateBadgeLabel(summary, t);
  if (status === "loading") return t("app.dcGraphLoading");
  if (status === "error") return t("app.dcGraphUnknown");
  return t("app.dcGraphUnknownShort");
}

export function CoverageAssetGroupNode({ data }: { data: CoverageGroupNodeData }) {
  "use no memo";
  const { t } = useI18n();
  const { group, summary, status, onSelect, onRetry } = data;
  const state = summary?.state;
  const stateStyle = state ? COVERAGE_STATE_META[state] : null;
  const isLoading = status === "loading";
  const isError = status === "error";
  const containerClass = coverageGroupContainerClass(isError, stateStyle);
  const headerPillClass = coverageGroupPillClass(isError, stateStyle);
  const stateLabel = coverageGroupStateLabel(summary, status, t);
  const summaryLabel = summary ? formatAssetCoverageCompactSummary(summary) : "—";
  const label = summary?.asset_label || group.assetLabel;
  const domains = summary?.domains ?? [];
  const shownDomains = domains.slice(0, MAX_GROUP_DOMAIN_BADGES);
  const hiddenDomainCount = Math.max(0, domains.length - shownDomains.length);

  return (
    <div
      data-exploration-coverage-group={String(group.assetId)}
      data-coverage-state={state ?? status}
      data-group-intent-count={String(group.intentIds.length)}
      className={cn("flex h-full w-full select-none flex-col p-3", containerClass)}
    >
      <div className="flex h-16 w-full shrink-0 items-start gap-2 rounded-2xl bg-white/80 p-2 shadow-xs dark:bg-neutral-900/80">
        <button
          type="button"
          data-coverage-group-open={String(group.assetId)}
          onClick={(evt) => {
            evt.stopPropagation();
            onSelect?.(group);
          }}
          className="flex min-w-0 flex-1 cursor-pointer flex-col justify-center gap-1 rounded-xl text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          <span className="flex w-full items-center gap-2">
            <span
              className="flex size-5 shrink-0 items-center justify-center rounded-md text-white"
              style={stateStyle ? { backgroundColor: stateStyle.hex } : undefined}
            >
              <Layers className="size-3" />
            </span>
            <span className="min-w-0 flex-1 truncate font-mono font-semibold text-[12px] text-foreground" title={label}>
              {label}
            </span>
            <span
              data-group-state-badge="true"
              className={cn(
                "inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 font-semibold text-[10px] leading-tight shadow-xs",
                headerPillClass,
              )}
            >
              {isLoading && <Loader2 className="size-2.5 animate-spin" />}
              {stateLabel}
            </span>
            <span
              data-group-summary="true"
              className="shrink-0 whitespace-nowrap rounded-full bg-black/5 px-2 py-0.5 font-mono font-semibold text-[10px] text-muted-foreground tabular-nums dark:bg-white/10"
            >
              {summaryLabel}
            </span>
          </span>
          <span className="flex w-full items-center gap-1 overflow-hidden">
            <span className="shrink-0 whitespace-nowrap font-medium text-[10px] text-muted-foreground">
              {group.intentIds.length === 1
                ? t("app.dcExplorationGroupIntentOne")
                : t("app.dcExplorationGroupIntents", { count: group.intentIds.length })}
            </span>
            {shownDomains.map((d) => {
              const ds = domainStatusStyle(d.effective_status);
              const meta = COVERAGE_STATE_META[ds.state];
              const domainLabel = d.label || d.domain;
              return (
                <span
                  key={d.domain}
                  data-group-domain={d.domain}
                  data-domain-status={d.effective_status}
                  title={`${domainLabel}: ${t(ds.labelKey)}`}
                  className={cn(
                    "inline-flex max-w-28 shrink-0 items-center gap-1 rounded-md border px-1.5 py-0.5 font-medium text-[10px] leading-tight",
                    meta.badge,
                  )}
                >
                  <span className={cn("size-1.5 shrink-0 rounded-full", meta.dot)} />
                  <span className="truncate">{domainLabel}</span>
                </span>
              );
            })}
            {hiddenDomainCount > 0 && (
              <span className="shrink-0 rounded-md border border-border bg-muted/70 px-1.5 py-0.5 font-medium text-[10px] text-muted-foreground tabular-nums">
                +{hiddenDomainCount}
              </span>
            )}
          </span>
        </button>
        {isError && onRetry && (
          <button
            type="button"
            data-coverage-group-retry={String(group.assetId)}
            onClick={(evt) => {
              evt.stopPropagation();
              onRetry();
            }}
            className="inline-flex shrink-0 items-center gap-1 rounded-md border border-rose-500/40 bg-white/90 px-2 py-1 text-[10px] text-rose-700 hover:bg-white dark:bg-neutral-900/90 dark:text-rose-300"
          >
            <RefreshCw className="size-3" />
            {t("app.dcGraphRetry")}
          </button>
        )}
      </div>
    </div>
  );
}

const nodeTypes = { explore: ExploreNode, coverageGroup: CoverageAssetGroupNode };

type ExplorationEdgeData = {
  mode: "routed" | "bezier";
  relation?: string;
  groupBoxes?: ReadonlyArray<FlowRect>;
  nodeBoxes?: ReadonlyArray<FlowRect>;
  headerHeight?: number;
};
const EMPTY_FLOW_RECTS: ReadonlyArray<FlowRect> = [];

// Orthogonal route around group containers and cards, drawn above container fills but
// below the cards so every line visibly attaches to its source/target handle. Hover and
// keyboard focus reveal a glowing overlay path plus a relationship tooltip via CSS.
export function ExplorationEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  style,
  markerEnd,
  label,
  labelStyle,
  data,
}: EdgeProps) {
  "use no memo";
  const edgeData = data as ExplorationEdgeData | undefined;
  const { zoom } = useViewport();
  const safeZoom = Number.isFinite(zoom) && zoom > 0 ? zoom : 1;
  const routed = edgeData?.mode === "routed";
  const groupBoxes = edgeData?.groupBoxes ?? EMPTY_FLOW_RECTS;
  const nodeBoxes = edgeData?.nodeBoxes ?? EMPTY_FLOW_RECTS;
  const headerHeight = edgeData?.headerHeight ?? GROUP_HEADER_H;
  const geometry = React.useMemo(() => {
    if (!routed) {
      const [path, labelX, labelY] = getBezierPath({
        sourceX,
        sourceY,
        sourcePosition,
        targetX,
        targetY,
        targetPosition,
      });
      return { path, label: { x: labelX, y: labelY } };
    }
    return routeExplorationEdge(
      { x: sourceX, y: sourceY },
      { x: targetX, y: targetY },
      { groupBoxes, nodeBoxes, headerHeight },
    );
  }, [
    routed,
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
    groupBoxes,
    nodeBoxes,
    headerHeight,
  ]);
  const labelText = typeof label === "string" || typeof label === "number" ? String(label) : null;
  const strokeColor = typeof style?.stroke === "string" ? style.stroke : "#94a3b8";
  const highlightStyle = explorationEdgeHighlightStyle(strokeColor, safeZoom);
  const [hovered, setHovered] = React.useState(false);
  const [focused, setFocused] = React.useState(false);
  const edgeGroupRef = React.useRef<SVGGElement | null>(null);
  React.useEffect(() => {
    const edgeRoot = edgeGroupRef.current?.closest(".react-flow__edge");
    if (!edgeRoot) return;
    const onFocus = () => setFocused(true);
    const onBlur = () => setFocused(false);
    edgeRoot.addEventListener("focus", onFocus);
    edgeRoot.addEventListener("blur", onBlur);
    return () => {
      edgeRoot.removeEventListener("focus", onFocus);
      edgeRoot.removeEventListener("blur", onBlur);
    };
  }, []);
  const tooltipActive = hovered || focused;
  const tooltipTransform = `translate(${geometry.label.x}px, ${geometry.label.y}px) scale(${1 / safeZoom}) translate(-50%, -100%) translateY(-12px)`;
  return (
    <g
      ref={edgeGroupRef}
      className="exploration-edge"
      data-exploration-edge={id}
      data-exploration-edge-mode={edgeData?.mode ?? ""}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
    >
      {labelText !== null && <title>{labelText}</title>}
      <BaseEdge id={id} path={geometry.path} style={style} markerEnd={markerEnd} interactionWidth={18} />
      <path
        className="exploration-edge-highlight"
        d={geometry.path}
        fill="none"
        markerEnd={markerEnd}
        pointerEvents="none"
        style={highlightStyle}
      />
      {labelText !== null && (
        <>
          <EdgeText
            x={geometry.label.x}
            y={geometry.label.y}
            label={labelText}
            labelStyle={labelStyle}
            labelShowBg={false}
          />
          <EdgeLabelRenderer>
            <div
              className="exploration-edge-tooltip"
              data-exploration-edge-tooltip={labelText}
              data-edge-tooltip-for={id}
              data-edge-tooltip-active={tooltipActive ? "true" : "false"}
              aria-hidden="true"
              style={{
                opacity: tooltipActive ? 1 : 0,
                borderColor: strokeColor,
                transform: tooltipTransform,
              }}
            >
              <span className="exploration-edge-tooltip-dot" style={{ backgroundColor: strokeColor }} />
              <span>{labelText}</span>
            </div>
          </EdgeLabelRenderer>
        </>
      )}
    </g>
  );
}

const edgeTypes = { exploration: ExplorationEdge };

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();

  return (
    <div className="flex items-start gap-3 py-1.5 text-sm">
      <span className="text-muted-foreground w-14 shrink-0">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words">{children}</span>
    </div>
  );
}

export function NodeDetailSheet({
  node,
  nodesById,
  assetLabels,
  onSelect,
  onOpenChange,
}: {
  node: TaskNode | null;
  nodesById: Map<string, TaskNode>;
  assetLabels?: Readonly<Record<string, string>>;
  onSelect: (n: TaskNode) => void;
  onOpenChange: (open: boolean) => void;
}) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();

  const [copied, setCopied] = React.useState(false);
  const meta = node ? (typeMeta[viewKind(node)] ?? typeMeta.intent) : null;
  const Icon = meta?.icon;
  const raw = node ? JSON.stringify(node, null, 2) : "";
  const memberIds = node ? digestMemberIds(node) : [];
  const members = memberIds.map((id) => nodesById.get(id)).filter((m): m is TaskNode => !!m);
  const coverageTargets = node ? parseIntentCoverageTargets(node, assetLabels) : [];

  const copy = () => {
    void navigator.clipboard?.writeText(raw).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  };

  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
        {node && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span
                  className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm", meta.iconBg)}
                >
                  <Icon className="size-4 text-white" />
                </span>
                <div className="min-w-0">
                  <SheetTitle className="leading-tight">{meta.label}</SheetTitle>
                  <span className="text-muted-foreground font-mono text-xs">{node.id}</span>
                </div>
                {node.inherited && node.source_task_id && (
                  <Badge variant="outline" className="ml-auto shrink-0">
                    {swt("interface.m0356")}
                    {node.source_task_id} {swt("interface.m0357")}
                  </Badge>
                )}
              </div>
            </SheetHeader>

            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                <section>
                  <h4 className="text-muted-foreground mb-1 text-xs font-medium">{swt("interface.m0571")}</h4>
                  <DetailRow label={swt("interface.m0546")}>{meta.label}</DetailRow>
                  <DetailRow label={swt("interface.m0191")}>
                    {node.type === "goal" || node.type === "intent" ? (
                      <StatusBadge
                        domain={node.type === "goal" ? "goal" : "intent"}
                        value={node.state}
                        dot
                        className="px-1.5 py-0 text-[10px]"
                      />
                    ) : (
                      <span className="font-mono text-xs">{node.state}</span>
                    )}
                  </DetailRow>
                  <DetailRow label={swt("interface.m1243")}>
                    <span className="tabular-nums">{node.priority}</span>
                  </DetailRow>
                  <DetailRow label={swt("interface.m0512")}>
                    <span className="font-mono text-xs">{node.origin}</span>
                  </DetailRow>
                  {node.inherited && node.source_task_id && (
                    <DetailRow label={swt("interface.m2199")}>
                      <span className="font-mono text-xs">
                        #{node.source_task_id} {swt("interface.m2200")}
                      </span>
                    </DetailRow>
                  )}
                  <DetailRow label={swt("interface.m0291")}>
                    {new Date(node.ts).toLocaleString(getIntlLocale())}
                  </DetailRow>
                </section>

                {coverageTargets.length > 0 && (
                  <section data-coverage-targets="detail" className="border-t pt-3">
                    <div className="mb-1.5 flex items-center justify-between">
                      <h4 className="font-medium text-muted-foreground text-xs">{swt("app.dcCoverageTargets")}</h4>
                      <span className="font-medium text-[10px] text-muted-foreground tabular-nums">
                        {coverageTargets.length}
                      </span>
                    </div>
                    <div className="rounded-lg border bg-muted/30 p-2.5">
                      <ul className="flex flex-col divide-y divide-border/60">
                        {coverageTargets.map((target) => (
                          <li
                            key={`${target.assetId}:${target.domain}`}
                            className="flex flex-wrap items-start justify-between gap-x-2 gap-y-1 py-1.5 text-xs first:pt-0 last:pb-0"
                          >
                            <span className="min-w-0 flex-1">
                              <span className="block break-all font-mono text-foreground text-xs">
                                {target.assetLabel}
                              </span>
                              {target.hasResolvedLabel && (
                                <span className="block font-mono text-[10px] text-muted-foreground">
                                  #{target.assetId}
                                </span>
                              )}
                            </span>
                            <Badge variant="outline" className="shrink-0">
                              {target.domainLabel}
                            </Badge>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </section>
                )}

                {node.type === "digest" && (
                  <>
                    {nodeSummary(node) && (
                      <section className="border-t pt-3">
                        <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">{swt("interface.m2201")}</h4>
                        <p className="text-foreground text-sm leading-relaxed break-words whitespace-pre-wrap">
                          {nodeSummary(node)}
                        </p>
                      </section>
                    )}
                    <section className="border-t pt-3">
                      <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">
                        {swt("interface.m2202")}
                        {memberIds.length}）
                      </h4>
                      <div className="flex flex-col gap-1.5">
                        {members.map((m) => {
                          const mMeta = typeMeta[viewKind(m)] ?? typeMeta.intent;
                          const MIcon = mMeta.icon;
                          return (
                            <button
                              key={m.id}
                              type="button"
                              onClick={() => onSelect(m)}
                              className="hover:bg-accent flex items-start gap-2 rounded-md border p-2 text-left transition-colors"
                            >
                              <span
                                className={cn(
                                  "mt-0.5 flex size-5 shrink-0 items-center justify-center rounded",
                                  mMeta.iconBg,
                                )}
                              >
                                <MIcon className="size-3 text-white" />
                              </span>
                              <span className="min-w-0 flex-1">
                                <span className="text-foreground line-clamp-2 text-xs leading-snug">
                                  {nodeSummary(m) || mMeta.label}
                                </span>
                                <span className="text-muted-foreground block font-mono text-[10px]">
                                  {mMeta.label} · #{m.id}
                                </span>
                              </span>
                            </button>
                          );
                        })}
                        {members.length < memberIds.length && (
                          <span className="text-muted-foreground text-[10px]">
                            {swt("interface.m2203")} {memberIds.length - members.length} {swt("interface.m2204")}
                          </span>
                        )}
                      </div>
                    </section>
                  </>
                )}

                <section className="border-t pt-3">
                  <div className="mb-1.5 flex items-center justify-between">
                    <h4 className="text-muted-foreground text-xs font-medium">{swt("interface.m0580")}</h4>
                    <button
                      type="button"
                      onClick={copy}
                      className="text-muted-foreground hover:text-foreground text-xs transition-colors"
                    >
                      {copied ? swt("interface.m0424") : swt("interface.m0680")}
                    </button>
                  </div>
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

type GraphRFNode = ExploreRFNode | CoverageGroupRFNode;

const DISABLED_COVERAGE_STATE: ExplorationAssetCoverageState = {
  status: "disabled",
  summaries: {},
  error: null,
};
const LOADING_COVERAGE_STATE: ExplorationAssetCoverageState = {
  status: "loading",
  summaries: {},
  error: null,
};

// ExplorationGraphInner renders the given nodes/edges as a React Flow canvas.
// Positions are auto-laid-out and preserved across prop updates (so a polling
// caller's graph doesn't jump); click a node to open its detail drawer.
function ExplorationGraphInner({
  taskId,
  nodes,
  edges,
  assetLabels,
  emptyHint = swt("interface.m2205"),
  domainCoverageEnabled = false,
  assetCoverage,
  onRetryAssetCoverage,
}: {
  taskId?: string;
  nodes: TaskNode[];
  edges: Edge[];
  assetLabels?: Readonly<Record<string, string>>;
  emptyHint?: string;
  domainCoverageEnabled?: boolean;
  assetCoverage?: ExplorationAssetCoverageState;
  onRetryAssetCoverage?: () => void;
}) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();

  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<GraphRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);
  const [selected, setSelected] = React.useState<TaskNode | null>(null);
  const [selectedGroup, setSelectedGroup] = React.useState<IntentCoverageAssetGroup | null>(null);
  // Full node index (incl. folded members) so the digest drawer can resolve
  // covered members even though they are not rendered on the canvas.
  const nodesById = React.useMemo(() => new Map(nodes.map((n) => [n.id, n])), [swLocale, nodes]);
  // Collapsed view: folded members removed, their edges rewired onto the digest.
  const { viewNodes, viewEdges } = React.useMemo(() => collapseDigestGraph(nodes, edges), [swLocale, nodes, edges]);
  const isEmpty = viewNodes.length === 0;
  const coverageState = assetCoverage ?? (domainCoverageEnabled ? LOADING_COVERAGE_STATE : DISABLED_COVERAGE_STATE);
  const groupsEnabled = Boolean(domainCoverageEnabled && coverageState.status !== "disabled");
  const [showCoverageGroups, setShowCoverageGroups] = React.useState<boolean | null>(null);
  const allCoverageGroups = React.useMemo(
    () => (groupsEnabled ? collectIntentCoverageAssetGroups(viewNodes, assetLabels) : []),
    [groupsEnabled, viewNodes, assetLabels],
  );
  // Large live graphs are dominated by coverage-group containers and alias
  // copies. Keep them opt-in once the task graph grows beyond a handful of
  // columns; small graphs retain the full coverage layout by default.
  const coverageVisible =
    showCoverageGroups ?? viewNodes.length <= AUTO_COVERAGE_GROUPS_MAX_NODES;
  const coverageGroups = React.useMemo(
    () => (groupsEnabled && coverageVisible ? allCoverageGroups : []),
    [groupsEnabled, coverageVisible, allCoverageGroups],
  );
  const coverageLayout = React.useMemo(
    () => (coverageGroups.length > 0 ? computeCoverageGroupLayout(viewNodes, viewEdges, coverageGroups) : null),
    [coverageGroups, viewNodes, viewEdges],
  );
  const groupLayoutRef = React.useRef("");

  React.useEffect(() => {
    setSelectedGroup((cur) => (cur && coverageGroups.some((g) => g.assetId === cur.assetId) ? cur : null));
  }, [coverageGroups]);

  React.useEffect(() => {
    setSelectedGroup(null);
    setShowCoverageGroups(null);
  }, [taskId]);

  React.useEffect(() => {
    setSelected((cur) => (cur ? (nodesById.get(cur.id) ?? cur) : cur));
    const liveTargets = new Set(
      viewNodes.filter((n) => !n.inherited && n.type === "intent" && n.state === "running").map((n) => n.id),
    );
    const layout = coverageLayout ? coverageLayout.positions : computeLayout(viewNodes, viewEdges);
    const groupSig = coverageGroups.map((g) => `${g.assetId}:${g.intentIds.join(",")}`).join("|");
    const groupLayoutChanged = groupLayoutRef.current !== groupSig;
    groupLayoutRef.current = groupSig;
    const groupNodes: CoverageGroupRFNode[] = coverageLayout
      ? coverageLayout.boxes.flatMap((box) => {
          const group = coverageGroups.find((g) => g.assetId === box.assetId);
          if (!group) return [];
          const summary = coverageState.summaries[String(box.assetId)] ?? null;
          return [
            {
              id: coverageGroupNodeId(box.assetId),
              type: "coverageGroup" as const,
              position: { x: box.x, y: box.y },
              data: {
                group,
                summary,
                status: explorationGroupStatus(summary, coverageState),
                onSelect: (g: IntentCoverageAssetGroup) => {
                  setSelected(null);
                  setSelectedGroup(g);
                },
                onRetry: onRetryAssetCoverage,
              },
              draggable: false,
              selectable: false,
              focusable: false,
              zIndex: 0,
              width: box.width,
              height: box.height,
              initialWidth: box.width,
              initialHeight: box.height,
              style: { width: box.width, height: box.height },
            },
          ];
        })
      : [];
    const coverageInstances = coverageLayout ? collectCoverageGroupInstances(coverageGroups) : null;
    let routedEdgeData: Omit<ExplorationEdgeData, "mode"> | null = null;
    if (coverageLayout) {
      const nodeBoxes: FlowRect[] = [];
      for (const n of viewNodes) {
        const pos = layout.get(n.id);
        if (pos) nodeBoxes.push({ x: pos.x, y: pos.y, width: NODE_W, height: nodeObstacleHeight(n) });
      }
      for (const alias of coverageInstances?.aliases ?? []) {
        const n = nodesById.get(alias.nodeId) ?? viewNodes.find((v) => v.id === alias.nodeId);
        const pos = layout.get(alias.id);
        if (n && pos) nodeBoxes.push({ x: pos.x, y: pos.y, width: NODE_W, height: nodeObstacleHeight(n) });
      }
      routedEdgeData = {
        groupBoxes: coverageLayout.boxes.map((box) => ({
          x: box.x,
          y: box.y,
          width: box.width,
          height: box.height,
        })),
        nodeBoxes,
        headerHeight: GROUP_HEADER_H,
      };
    }
    setRfNodes((prev) => {
      const prevById = new Map(prev.map((p) => [p.id, p]));
      const heightChanged = viewNodes.some((n) => {
        const prior = prevById.get(n.id);
        return prior !== undefined && nodeRowHeight((prior.data as ExploreNodeData).node) !== nodeRowHeight(n);
      });
      const forceLayout = heightChanged || groupLayoutChanged;
      const candidate: ExploreRFNode[] = viewNodes.map((n) => {
        const prior = prevById.get(n.id) as ExploreRFNode | undefined;
        const fallback = layout.get(n.id) ?? { x: 0, y: 0 };
        const position = forceLayout ? fallback : (prior?.position ?? fallback);
        return {
          ...prior,
          id: n.id,
          type: "explore" as const,
          position,
          data: { node: n, assetLabels },
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
          ...(coverageLayout ? { zIndex: 10 } : {}),
        };
      });
      if (coverageInstances) {
        for (const alias of coverageInstances.aliases) {
          const n = nodesById.get(alias.nodeId) ?? viewNodes.find((v) => v.id === alias.nodeId);
          if (!n) continue;
          const prior = prevById.get(alias.id) as ExploreRFNode | undefined;
          const fallback = layout.get(alias.id) ?? { x: 0, y: 0 };
          candidate.push({
            ...prior,
            id: alias.id,
            type: "explore" as const,
            position: forceLayout ? fallback : (prior?.position ?? fallback),
            data: { node: n, assetLabels },
            sourcePosition: Position.Right,
            targetPosition: Position.Left,
            zIndex: 10,
            draggable: false,
          });
        }
      }
      if (coverageLayout) {
        const all: GraphRFNode[] = [...groupNodes, ...candidate];
        if (forceLayout) return all;
        const newCollision = candidate.some(
          (a) =>
            !prevById.has(a.id) &&
            candidate.some(
              (b) =>
                a.id !== b.id &&
                nodesOverlap(a.position, nodeRowHeight(a.data.node), b.position, nodeRowHeight(b.data.node)),
            ),
        );
        if (!newCollision) return all;
        return [
          ...groupNodes,
          ...candidate.map((n) => ({
            ...n,
            position: layout.get(n.id) ?? { x: 0, y: 0 },
          })),
        ];
      }
      if (forceLayout) return candidate;
      const newCollision = candidate.some(
        (a) =>
          !prevById.has(a.id) &&
          candidate.some(
            (b) =>
              a.id !== b.id &&
              nodesOverlap(a.position, nodeRowHeight(a.data.node), b.position, nodeRowHeight(b.data.node)),
          ),
      );
      if (!newCollision) return candidate;
      return candidate.map((n) => ({
        ...n,
        position: layout.get(n.id) ?? { x: 0, y: 0 },
      }));
    });
    const aliasBase = new Map<string, string>();
    for (const alias of coverageInstances?.aliases ?? []) aliasBase.set(alias.id, alias.nodeId);
    const edgeSource = coverageLayout ? expandCoverageAliasEdges(viewEdges, coverageGroups) : viewEdges;
    setRfEdges(
      edgeSource.map((e, i) => {
        const color = relColor[e.rel] ?? "#94a3b8";
        const animated = liveTargets.has(aliasBase.get(e.dst) ?? e.dst);
        const labelText = relLabel[e.rel] ?? e.rel;
        const routedData = coverageLayout && routedEdgeData ? { ...routedEdgeData, mode: "routed" as const } : null;
        const data: ExplorationEdgeData = routedData
          ? { ...routedData, relation: e.rel }
          : { mode: "bezier", relation: e.rel };
        return {
          id: `e${i}-${e.src}-${e.dst}`,
          source: e.src,
          target: e.dst,
          type: "exploration",
          label: labelText,
          ariaLabel: explorationEdgeAriaLabel(labelText, e.src, e.dst),
          animated,
          labelShowBg: false,
          labelStyle: { fontSize: 10, fontWeight: 600, fill: color },
          style: explorationEdgeBaseStyle(color, animated),
          markerEnd: { type: MarkerType.ArrowClosed, color, width: 14, height: 14 },
          data,
          ...(routedData ? { zIndex: 5 } : {}),
        } satisfies RFEdge;
      }),
    );
  }, [
    viewNodes,
    viewEdges,
    nodesById,
    assetLabels,
    coverageGroups,
    coverageLayout,
    coverageState,
    onRetryAssetCoverage,
    setRfNodes,
    setRfEdges,
  ]);

  const selectedGroupSummary = selectedGroup ? (coverageState.summaries[String(selectedGroup.assetId)] ?? null) : null;

  return (
    <>
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={(_, node) => {
          if (node.type === "coverageGroup") {
            const data = node.data as CoverageGroupNodeData;
            setSelected(null);
            setSelectedGroup(data.group);
            return;
          }
          setSelectedGroup(null);
          setSelected((node.data as ExploreNodeData).node);
        }}
        nodeTypes={nodeTypes}
        edgeTypes={edgeTypes}
        fitView
        fitViewOptions={{ padding: 0.2 }}
        proOptions={{ hideAttribution: true }}
        onlyRenderVisibleElements
        minZoom={0.1}
        className="!bg-[#f0f2f7] dark:!bg-neutral-950"
      >
        <Background
          variant={BackgroundVariant.Dots}
          gap={16}
          size={1}
          className="text-neutral-400/50 dark:text-neutral-700/60"
        />
        <Controls
          showInteractive={false}
          className="!rounded-lg !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground"
        />
        <MiniMap
          pannable
          zoomable
          className="!bg-card !rounded-lg !border !shadow-sm"
          maskColor="rgb(148 163 184 / 0.18)"
          nodeColor={(node) => {
            if (node.type === "coverageGroup") {
              const data = node.data as CoverageGroupNodeData | undefined;
              return data?.summary ? COVERAGE_STATE_META[data.summary.state].hex : "#94a3b8";
            }
            const data = node.data as ExploreNodeData | undefined;
            const k = data?.node ? viewKind(data.node) : "intent";
            return typeMeta[k]?.hex ?? "#94a3b8";
          }}
          nodeStrokeWidth={0}
          nodeBorderRadius={4}
        />
        <Panel position="top-left">
          <div className="bg-card/95 flex max-w-[360px] flex-col gap-2.5 rounded-lg border p-3 text-xs shadow-sm backdrop-blur">
            {isEmpty && <span className="text-muted-foreground">{emptyHint}</span>}
            <div className="flex flex-wrap gap-x-3 gap-y-1.5">
              {(["begin", "goal", "intent", "fact", "finding", "hint", "digest"] as ExploreKind[]).map((k) => {
                const m = typeMeta[k];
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
              {Object.entries(relLabel).map(([k, v]) => (
                <span key={k} className="inline-flex items-center gap-1.5">
                  <span className="h-0.5 w-4 rounded-full" style={{ backgroundColor: relColor[k] }} />
                  {v}
                </span>
              ))}
            </div>
            {domainCoverageEnabled && allCoverageGroups.length > 0 && (
              <div
                data-exploration-coverage-legend="true"
                className="border-border/60 flex flex-col gap-1.5 border-t pt-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <button
                    type="button"
                    data-coverage-groups-toggle="true"
                    aria-expanded={coverageVisible}
                    onClick={(evt) => {
                      evt.stopPropagation();
                      setShowCoverageGroups(
                        (cur) => !(cur ?? viewNodes.length <= AUTO_COVERAGE_GROUPS_MAX_NODES),
                      );
                    }}
                    className="text-foreground hover:text-blue-600 inline-flex items-center gap-1.5 font-medium"
                  >
                    <span>{swt("app.dcExplorationGroups")}</span>
                    <span className="text-muted-foreground font-mono text-[10px]">
                      {coverageVisible ? "−" : "+"}
                    </span>
                    <span className="text-muted-foreground text-[10px] font-normal">
                      {allCoverageGroups.length === 1
                        ? swt("app.dcGraphGroupAssetOne")
                        : swt("app.dcGraphGroupAssets", { count: allCoverageGroups.length })}
                    </span>
                  </button>
                  {coverageState.status === "loading" && (
                    <span
                      data-coverage-groups-loading="true"
                      className="inline-flex items-center gap-1 text-muted-foreground"
                    >
                      <Loader2 className="size-3 animate-spin" />
                      {swt("app.dcGraphLoading")}
                    </span>
                  )}
                  {coverageState.status === "error" && (
                    <span data-coverage-groups-error="true" className="inline-flex items-center gap-1 text-destructive">
                      <AlertTriangle className="size-3" />
                      {swt("app.dcGraphCoverageError")}
                      {onRetryAssetCoverage && (
                        <button
                          type="button"
                          data-coverage-groups-retry="true"
                          onClick={(evt) => {
                            evt.stopPropagation();
                            onRetryAssetCoverage();
                          }}
                          className="hover:bg-accent ml-1 rounded border px-1.5 py-0 font-medium text-[10px]"
                        >
                          {swt("app.dcGraphRetry")}
                        </button>
                      )}
                    </span>
                  )}
                </div>
                <div className="text-muted-foreground flex flex-wrap gap-x-3 gap-y-1">
                  {ASSET_COVERAGE_STATE_ORDER.map((state) => {
                    const meta = COVERAGE_STATE_META[state];
                    return (
                      <span key={state} className="inline-flex items-center gap-1.5">
                        <span className={cn("h-3 w-4 rounded-sm", meta.swatch)} />
                        {swt(meta.labelKey)}
                      </span>
                    );
                  })}
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-3 w-4 rounded-sm border-2 border-neutral-400 border-dashed bg-neutral-200/70 dark:border-neutral-500 dark:bg-neutral-800/80" />
                    {swt("app.dcGraphUnknownShort")}
                  </span>
                </div>
              </div>
            )}
          </div>
        </Panel>
      </ReactFlow>
      <NodeDetailSheet
        node={selected}
        nodesById={nodesById}
        assetLabels={assetLabels}
        onSelect={setSelected}
        onOpenChange={(o) => !o && setSelected(null)}
      />
      <ExplorationAssetDetailSheet
        taskId={taskId ?? ""}
        group={selectedGroup}
        fallbackSummary={selectedGroupSummary}
        domainCoverageEnabled={domainCoverageEnabled}
        onOpenChange={(o) => !o && setSelectedGroup(null)}
      />
    </>
  );
}

// ExplorationGraph is the shared exploration/attack-path canvas used by the task graph
// tab (full graph, polled) and the finding lineage view (origin→finding subgraph).
export function ExplorationGraph({
  taskId,
  nodes,
  edges,
  className,
  assetLabels,
  emptyHint,
  domainCoverageEnabled = false,
  assetCoverage,
  onRetryAssetCoverage,
}: {
  taskId?: string;
  nodes: TaskNode[];
  edges: Edge[];
  className?: string;
  assetLabels?: Readonly<Record<string, string>>;
  emptyHint?: string;
  domainCoverageEnabled?: boolean;
  assetCoverage?: ExplorationAssetCoverageState;
  onRetryAssetCoverage?: () => void;
}) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();

  return (
    <div className={cn("w-full overflow-hidden rounded-xl", className)}>
      <ReactFlowProvider>
        <ExplorationGraphInner
          taskId={taskId}
          nodes={nodes}
          edges={edges}
          assetLabels={assetLabels}
          emptyHint={emptyHint}
          domainCoverageEnabled={domainCoverageEnabled}
          assetCoverage={assetCoverage}
          onRetryAssetCoverage={onRetryAssetCoverage}
        />
      </ReactFlowProvider>
    </div>
  );
}
