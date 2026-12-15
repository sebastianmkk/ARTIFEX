"use client";

import * as React from "react";

import {
  AssetDomainBreakdown,
  COVERAGE_STATE_META,
  formatAssetStateBadgeLabel,
} from "@/components/asset-coverage-graph";
import { Badge } from "@/components/ui/badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { useI18n } from "@/i18n";
import { api } from "@/lib/api";
import {
  type AssetCoverageDetail,
  type AssetCoverageSummary,
  buildAssetRefRelationshipMap,
  formatAssetCoverageCompactSummary,
  type RefCoverageLink,
} from "@/lib/asset-coverage-graph";
import type { IntentCoverageAssetGroup } from "@/lib/exploration-coverage-groups";
import type { CoverageAssetRef, CoverageAssetRefs } from "@/lib/types";

function AssetRefList({
  title,
  items,
  linksById,
}: {
  title: string;
  items: CoverageAssetRef[];
  linksById?: Readonly<Record<number, RefCoverageLink[]>>;
}) {
  const { t: swt } = useI18n();
  if (items.length === 0) return null;
  return (
    <div>
      <h4 className="mb-1 font-medium text-muted-foreground text-xs">
        {title} ({items.length})
      </h4>
      <div className="flex flex-col gap-1">
        {items.map((r) => {
          const links = linksById?.[r.id] ?? [];
          return (
            <div key={`${r.kind}-${r.id}`} className="flex flex-col gap-1 rounded-md bg-muted/50 px-2 py-1.5 text-xs">
              <div className="flex flex-wrap items-start gap-2">
                <span className="shrink-0 font-mono text-muted-foreground">#{r.id}</span>
                {r.state && <span className="shrink-0 text-muted-foreground">{r.state}</span>}
                <span className="min-w-32 flex-1 break-words text-foreground">{r.summary || "—"}</span>
                {r.inherited && r.source_task_id && (
                  <Badge variant="outline" className="shrink-0">
                    {swt("interface.m0570")}
                    {r.source_task_id} {swt("interface.m0357")}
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
                  <span className="text-[10px] text-muted-foreground">{swt("app.dcGraphRefAnchored")}</span>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function ExplorationAssetDetailSheet({
  taskId,
  group,
  fallbackSummary,
  domainCoverageEnabled,
  onOpenChange,
}: {
  taskId: string;
  group: IntentCoverageAssetGroup | null;
  fallbackSummary: AssetCoverageSummary | null;
  domainCoverageEnabled: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  "use no memo";
  const { t } = useI18n();
  const assetId = group?.assetId ?? 0;
  const open = Boolean(group && domainCoverageEnabled);
  const [refs, setRefs] = React.useState<CoverageAssetRefs | null>(null);
  const [detail, setDetail] = React.useState<AssetCoverageDetail | null>(null);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [detailError, setDetailError] = React.useState<string | null>(null);
  const [detailRetryTick, setDetailRetryTick] = React.useState(0);

  React.useEffect(() => {
    setRefs(null);
    if (!open || !assetId || !taskId) return;
    let cancelled = false;
    api
      .taskAssetRefs(taskId, assetId)
      .then((r) => {
        if (!cancelled) setRefs(r);
      })
      .catch(() => {
        /* Reference metadata is supplementary; keep the coverage detail visible. */
      });
    return () => {
      cancelled = true;
    };
  }, [assetId, taskId, open]);

  React.useEffect(() => {
    setDetail(null);
    setDetailError(null);
    if (!open || !assetId || !taskId) {
      setDetailLoading(false);
      return;
    }
    const retryVersion = detailRetryTick;
    let cancelled = false;
    setDetailLoading(true);
    api
      .taskCoverageAssetDetail(taskId, assetId)
      .then((d) => {
        if (!cancelled && retryVersion === detailRetryTick) setDetail(d);
      })
      .catch((err) => {
        if (!cancelled) setDetailError(err instanceof Error && err.message ? err.message : "failed");
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [assetId, taskId, open, detailRetryTick]);

  const active = open && detail?.enabled !== false;
  const detailSummary = detail?.in_scope ? (detail.summary ?? null) : null;
  const effectiveSummary = active ? (detailSummary ?? fallbackSummary ?? null) : null;
  const stateStyle = effectiveSummary ? COVERAGE_STATE_META[effectiveSummary.state] : null;
  const refLinks = React.useMemo(
    () => (active ? buildAssetRefRelationshipMap(detail, refs) : null),
    [active, detail, refs],
  );
  const hasRefs = Boolean(refs && (refs.intents.length > 0 || refs.facts.length > 0 || refs.findings.length > 0));
  const label = effectiveSummary?.asset_label || group?.assetLabel || `#${assetId}`;

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        side="right"
        data-exploration-asset-sheet="true"
        className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg"
      >
        {group && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <SheetTitle className="leading-tight">{t("app.dcAssetCoverageDetail")}</SheetTitle>
                    {effectiveSummary && stateStyle && (
                      <span
                        data-sheet-header-badge="true"
                        className={`rounded-full border px-2 py-0.5 font-semibold text-[10px] ${stateStyle.badge}`}
                      >
                        {formatAssetStateBadgeLabel(effectiveSummary, t)} ·{" "}
                        {formatAssetCoverageCompactSummary(effectiveSummary)}
                      </span>
                    )}
                  </div>
                  <span className="mt-0.5 block truncate font-mono text-muted-foreground text-xs" title={label}>
                    {label}
                  </span>
                </div>
              </div>
            </SheetHeader>
            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                <AssetDomainBreakdown
                  enabled={active}
                  detail={detail}
                  fallbackSummary={fallbackSummary}
                  loading={detailLoading}
                  error={detailError}
                  onRetry={() => setDetailRetryTick((n) => n + 1)}
                  refs={refs}
                />
                {active && detail?.in_scope && hasRefs && refs && (
                  <section data-asset-linked-refs="true" className="flex flex-col gap-3 border-t pt-3">
                    <AssetRefList title={t("interface.m0577")} items={refs.intents} linksById={refLinks?.intentLinks} />
                    <AssetRefList title={t("interface.m0578")} items={refs.facts} linksById={refLinks?.factLinks} />
                    <AssetRefList
                      title={t("interface.m0579")}
                      items={refs.findings}
                      linksById={refLinks?.findingLinks}
                    />
                  </section>
                )}
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}
