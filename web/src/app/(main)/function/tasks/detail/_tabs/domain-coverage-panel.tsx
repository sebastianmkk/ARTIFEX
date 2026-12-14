"use client";

import * as React from "react";
import { RefreshCw } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Sheet, SheetContent, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { useI18n } from "@/i18n";
import { api } from "@/lib/api";
import {
  canApproveCoverageClaim,
  claimApprovalKind,
  DEFAULT_UI_COVERAGE_PAGE_SIZE,
  domainCoverageBannerState,
  effectiveDomainDenominator,
  formatCoveragePct,
  isValidCoverageApprovalReason,
} from "@/lib/domain-coverage";
import type {
  CoverageClaimPage,
  CoverageClaimRecord,
  CoverageGap,
  CoverageGapPage,
  TaskCoverageResponse,
} from "@/lib/types";
import { cn } from "@/lib/utils";

const ASSET_TYPES = ["endpoint", "service", "app", "subdomain", "ip", "root_domain"] as const;

function statusBadgeVariant(status: string): "default" | "secondary" | "destructive" | "outline" {
  switch (status) {
    case "covered":
      return "default";
    case "blocked":
      return "destructive";
    case "partial":
      return "secondary";
    default:
      return "outline";
  }
}

export function DomainCoveragePanel({ taskId }: { taskId: string }) {
  "use no memo";
  const { t } = useI18n();

  const [coverage, setCoverage] = React.useState<TaskCoverageResponse | null>(null);
  const [tab, setTab] = React.useState<"gaps" | "claims">("gaps");
  const [domainFilter, setDomainFilter] = React.useState<string>("");
  const [typeFilter, setTypeFilter] = React.useState<string>("");
  const [gapStatus, setGapStatus] = React.useState<string>("untested");
  const [claimStatus, setClaimStatus] = React.useState<string>("");
  const [approvalFilter, setApprovalFilter] = React.useState<string>("");

  const [gapPage, setGapPage] = React.useState<number>(1);
  const [gapCursors, setGapCursors] = React.useState<string[]>([""]);
  const [gapsData, setGapsData] = React.useState<CoverageGapPage | null>(null);

  const [claimPage, setClaimPage] = React.useState<number>(1);
  const [claimsData, setClaimsData] = React.useState<CoverageClaimPage | null>(null);

  const [loading, setLoading] = React.useState<boolean>(true);
  const [selectedGap, setSelectedGap] = React.useState<CoverageGap | null>(null);
  const [selectedClaim, setSelectedClaim] = React.useState<CoverageClaimRecord | null>(null);
  const [approvalNote, setApprovalNote] = React.useState<string>("");
  const [approvingClaimId, setApprovingClaimId] = React.useState<number | null>(null);
  const [approveError, setApproveError] = React.useState<string>("");

  const loadSummary = React.useCallback(async () => {
    try {
      const resp = await api.taskCoverage(taskId);
      setCoverage(resp);
    } catch {
      /* Retain previous snapshot on transient failure. */
    }
  }, [taskId]);

  const loadGaps = React.useCallback(async () => {
    setLoading(true);
    try {
      const cursor = gapCursors[gapPage - 1] ?? "";
      const resp = await api.taskCoverageGaps(taskId, {
        domain: domainFilter || undefined,
        type: typeFilter || undefined,
        status: gapStatus || "untested",
        page: cursor ? undefined : gapPage,
        pageSize: DEFAULT_UI_COVERAGE_PAGE_SIZE,
        cursor: cursor || undefined,
      });
      setGapsData(resp);
    } catch {
      /* Keep last visible page. */
    } finally {
      setLoading(false);
    }
  }, [taskId, domainFilter, typeFilter, gapStatus, gapPage, gapCursors]);

  const loadClaims = React.useCallback(async () => {
    setLoading(true);
    try {
      const resp = await api.taskCoverageClaims(taskId, {
        domain: domainFilter || undefined,
        status: claimStatus || undefined,
        approvalState: approvalFilter || undefined,
        page: claimPage,
        pageSize: DEFAULT_UI_COVERAGE_PAGE_SIZE,
      });
      setClaimsData(resp);
    } catch {
      /* Keep last visible page. */
    } finally {
      setLoading(false);
    }
  }, [taskId, domainFilter, claimStatus, approvalFilter, claimPage]);

  React.useEffect(() => {
    void loadSummary();
  }, [loadSummary]);

  React.useEffect(() => {
    if (tab === "gaps") {
      void loadGaps();
    } else {
      void loadClaims();
    }
  }, [tab, loadGaps, loadClaims]);

  const resetGapPagination = React.useCallback(() => {
    setGapPage(1);
    setGapCursors([""]);
  }, []);

  const refreshAll = React.useCallback(() => {
    void loadSummary();
    if (tab === "gaps") void loadGaps();
    else void loadClaims();
  }, [tab, loadSummary, loadGaps, loadClaims]);

  const openClaimDetail = React.useCallback((claim: CoverageClaimRecord) => {
    setSelectedClaim(claim);
    setApprovalNote("");
    setApproveError("");
  }, []);

  const handleApproveClaim = React.useCallback(async () => {
    if (!selectedClaim || !canApproveCoverageClaim(selectedClaim)) return;
    if (!isValidCoverageApprovalReason(approvalNote)) {
      setApproveError(t("app.dcApprovalReasonRequired"));
      return;
    }
    setApprovingClaimId(selectedClaim.id);
    setApproveError("");
    try {
      const updated = await api.approveTaskCoverageClaim(taskId, selectedClaim.id, approvalNote);
      setSelectedClaim(updated);
      setApprovalNote("");
      void loadSummary();
      void loadClaims();
      void loadGaps();
    } catch (err) {
      setApproveError(err instanceof Error && err.message ? err.message : t("app.dcApproveFailed"));
    } finally {
      setApprovingClaimId(null);
    }
  }, [selectedClaim, taskId, approvalNote, loadSummary, loadClaims, loadGaps, t]);

  const dom = coverage?.domain_coverage;
  if (!dom || !dom.enabled) {
    return null;
  }

  const denom = effectiveDomainDenominator(dom);
  const banner = domainCoverageBannerState(dom);

  return (
    <Card className="mb-4">
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="text-base">{t("app.dcTitle")}</CardTitle>
            <p className="text-muted-foreground text-xs">{t("app.dcReadOnlyHint")}</p>
          </div>
          <Button type="button" variant="outline" size="sm" onClick={refreshAll}>
            <RefreshCw className={cn("mr-1.5 size-3.5", loading && "animate-spin")} />
            {t("common.refresh")}
          </Button>
        </div>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {/* Asset coverage and domain coverage displayed as separate metrics. */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="rounded-lg border p-3">
            <div className="text-muted-foreground text-xs font-medium">{t("app.dcAssetMetric")}</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-2xl font-semibold tabular-nums">{formatCoveragePct(coverage?.pct)}</span>
              <span className="text-muted-foreground text-xs tabular-nums">
                {coverage?.tested ?? 0} / {coverage?.denominator ?? 0}
              </span>
            </div>
            {coverage?.pct != null && <Progress className="mt-2 h-1.5" value={Math.round(coverage.pct * 100)} />}
          </div>
          <div className="rounded-lg border p-3">
            <div className="text-muted-foreground text-xs font-medium">{t("app.dcDomainMetric")}</div>
            <div className="mt-1 flex items-baseline gap-2">
              <span className="text-2xl font-semibold tabular-nums">{formatCoveragePct(dom.pct)}</span>
              <span className="text-muted-foreground text-xs tabular-nums">
                {dom.covered} / {denom}
              </span>
            </div>
            {dom.pct != null && <Progress className="mt-2 h-1.5" value={Math.round(dom.pct * 100)} />}
            <div className="mt-2 flex flex-wrap gap-1.5 text-xs">
              <Badge variant="outline">
                {t("app.dcUntested")}: {dom.untested}
              </Badge>
              <Badge variant="secondary">
                {t("app.dcPartial")}: {dom.partial}
              </Badge>
              <Badge variant={dom.blocked > 0 ? "destructive" : "outline"}>
                {t("app.dcBlocked")}: {dom.blocked}
              </Badge>
              <Badge variant="outline">
                {t("app.dcNotApplicable")}: {dom.not_applicable}
              </Badge>
              {dom.pending_not_applicable > 0 && (
                <Badge variant="outline">
                  {t("app.dcPendingNA")}: {dom.pending_not_applicable}
                </Badge>
              )}
              {dom.in_flight > 0 && (
                <Badge variant="secondary">
                  {t("app.dcInFlight")}: {dom.in_flight}
                </Badge>
              )}
              {dom.retry_blocked > 0 && (
                <Badge variant="outline">
                  {t("app.dcRetryBlocked")}: {dom.retry_blocked}
                </Badge>
              )}
            </div>
          </div>
        </div>

        {banner !== "none" && (
          <div className="bg-muted/50 text-muted-foreground rounded-md border px-3 py-2 text-xs">
            {banner === "no_unreserved_gaps" && t("app.dcNoUnreservedGaps")}
            {banner === "all_covered" && t("app.dcAllCovered")}
            {banner === "no_applicable_pairs" && t("app.dcNoApplicablePairs")}
          </div>
        )}

        {/* Nine per-domain rows */}
        <div className="overflow-x-auto rounded-lg border">
          <table className="w-full text-left text-xs">
            <thead className="bg-muted/50 text-muted-foreground border-b">
              <tr>
                <th className="px-2.5 py-2 font-medium">{t("app.dcFilterDomain")}</th>
                <th className="px-2 py-2 text-right font-medium">{t("app.dcApplicable")}</th>
                <th className="px-2 py-2 text-right font-medium">{t("app.dcCovered")}</th>
                <th className="px-2 py-2 text-right font-medium">{t("app.dcPartial")}</th>
                <th className="px-2 py-2 text-right font-medium">{t("app.dcUntested")}</th>
                <th className="px-2 py-2 text-right font-medium">{t("app.dcBlocked")}</th>
                <th className="px-2 py-2 text-right font-medium">{t("app.dcNotApplicable")}</th>
              </tr>
            </thead>
            <tbody>
              {(dom.by_domain ?? []).map((row) => {
                const active = domainFilter === row.domain;
                return (
                  <tr
                    key={row.domain}
                    className={cn(
                      "border-b last:border-b-0 transition-colors",
                      active ? "bg-accent/70" : "hover:bg-muted/40",
                    )}
                  >
                    <td className="px-2.5 py-1.5">
                      <button
                        type="button"
                        onClick={() => {
                          setDomainFilter(active ? "" : row.domain);
                          resetGapPagination();
                          setClaimPage(1);
                        }}
                        className="font-medium underline-offset-2 hover:underline focus-visible:outline-none focus-visible:ring-2"
                      >
                        {row.label}
                      </button>
                    </td>
                    <td className="px-2 py-1.5 text-right tabular-nums">{row.applicable}</td>
                    <td className="px-2 py-1.5 text-right font-medium tabular-nums text-emerald-600 dark:text-emerald-400">
                      {row.covered}
                    </td>
                    <td className="px-2 py-1.5 text-right tabular-nums">{row.partial}</td>
                    <td className="px-2 py-1.5 text-right tabular-nums">{row.untested}</td>
                    <td className="px-2 py-1.5 text-right tabular-nums text-amber-600 dark:text-amber-400">
                      {row.blocked}
                    </td>
                    <td className="px-2 py-1.5 text-right tabular-nums">
                      {row.not_applicable}
                      {(row.pending_not_applicable ?? 0) > 0 && (
                        <span className="text-muted-foreground ml-1">(+{row.pending_not_applicable})</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Sub-tab switch + filters */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Button
              type="button"
              size="sm"
              variant={tab === "gaps" ? "default" : "outline"}
              onClick={() => setTab("gaps")}
            >
              {t("app.dcTabGaps")}
            </Button>
            <Button
              type="button"
              size="sm"
              variant={tab === "claims" ? "default" : "outline"}
              onClick={() => setTab("claims")}
            >
              {t("app.dcTabClaims")}
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <select
              aria-label={t("app.dcFilterDomain")}
              className="bg-background rounded-md border px-2 py-1"
              value={domainFilter}
              onChange={(e) => {
                setDomainFilter(e.target.value);
                resetGapPagination();
                setClaimPage(1);
              }}
            >
              <option value="">{`${t("app.dcFilterDomain")}: ${t("app.dcFilterAll")}`}</option>
              {(dom.by_domain ?? []).map((d) => (
                <option key={d.domain} value={d.domain}>
                  {d.label}
                </option>
              ))}
            </select>

            {tab === "gaps" ? (
              <>
                <select
                  aria-label={t("app.dcFilterStatus")}
                  className="bg-background rounded-md border px-2 py-1"
                  value={gapStatus}
                  onChange={(e) => {
                    setGapStatus(e.target.value);
                    resetGapPagination();
                  }}
                >
                  <option value="untested">{t("app.dcUntested")}</option>
                  <option value="partial">{t("app.dcPartial")}</option>
                  <option value="blocked">{t("app.dcBlocked")}</option>
                  <option value="retry_blocked">{t("app.dcRetryBlocked")}</option>
                  <option value="all_open">{t("app.dcFilterAllOpen")}</option>
                </select>
                <select
                  aria-label={t("app.dcFilterType")}
                  className="bg-background rounded-md border px-2 py-1"
                  value={typeFilter}
                  onChange={(e) => {
                    setTypeFilter(e.target.value);
                    resetGapPagination();
                  }}
                >
                  <option value="">{`${t("app.dcFilterType")}: ${t("app.dcFilterAll")}`}</option>
                  {ASSET_TYPES.map((typ) => (
                    <option key={typ} value={typ}>
                      {typ}
                    </option>
                  ))}
                </select>
              </>
            ) : (
              <>
                <select
                  aria-label={t("app.dcFilterStatus")}
                  className="bg-background rounded-md border px-2 py-1"
                  value={claimStatus}
                  onChange={(e) => {
                    setClaimStatus(e.target.value);
                    setClaimPage(1);
                  }}
                >
                  <option value="">{`${t("app.dcFilterStatus")}: ${t("app.dcFilterAll")}`}</option>
                  <option value="covered">{t("app.dcCovered")}</option>
                  <option value="partial">{t("app.dcPartial")}</option>
                  <option value="not_applicable">{t("app.dcNotApplicable")}</option>
                  <option value="blocked">{t("app.dcBlocked")}</option>
                </select>
                <select
                  aria-label={t("app.dcFilterApproval")}
                  className="bg-background rounded-md border px-2 py-1"
                  value={approvalFilter}
                  onChange={(e) => {
                    setApprovalFilter(e.target.value);
                    setClaimPage(1);
                  }}
                >
                  <option value="">{`${t("app.dcFilterApproval")}: ${t("app.dcFilterAll")}`}</option>
                  <option value="approved">{t("app.dcApprovalApproved")}</option>
                  <option value="pending">{t("app.dcApprovalPending")}</option>
                </select>
              </>
            )}
          </div>
        </div>

        {/* Gaps Table */}
        {tab === "gaps" && (
          <div className="flex flex-col gap-2">
            {gapsData && gapsData.gaps.length > 0 ? (
              <div className="overflow-x-auto rounded-lg border">
                <table className="w-full text-left text-xs">
                  <thead className="bg-muted/50 text-muted-foreground border-b">
                    <tr>
                      <th className="px-2.5 py-2 font-medium">{t("app.dcColPair")}</th>
                      <th className="px-2 py-2 font-medium">{t("app.dcFilterType")}</th>
                      <th className="px-2 py-2 font-medium">{t("app.dcColStatus")}</th>
                      <th className="px-2 py-2 font-medium">{t("app.dcInFlightIntent")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {gapsData.gaps.map((g) => (
                      <tr
                        key={`${g.asset_id}-${g.domain}`}
                        className="hover:bg-muted/40 border-b last:border-b-0"
                      >
                        <td className="px-2.5 py-1.5">
                          <button
                            type="button"
                            onClick={() => setSelectedGap(g)}
                            className="flex flex-col text-left focus-visible:outline-none focus-visible:ring-2"
                          >
                            <span className="font-mono font-medium break-all">{g.label || `#${g.asset_id}`}</span>
                            <span className="text-muted-foreground">{g.domain}</span>
                          </button>
                        </td>
                        <td className="px-2 py-1.5">
                          <Badge variant="outline">{g.type}</Badge>
                        </td>
                        <td className="px-2 py-1.5">
                          <div className="flex flex-wrap items-center gap-1">
                            <Badge variant={statusBadgeVariant(g.status)}>{g.status}</Badge>
                            {g.pending_na_approval && <Badge variant="outline">{t("app.dcApprovalPending")}</Badge>}
                          </div>
                        </td>
                        <td className="px-2 py-1.5">
                          {g.in_flight && g.reserved_intent_id ? (
                            <Badge variant="secondary">
                              #{g.reserved_intent_id} {g.reserved_intent_state}
                            </Badge>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-muted-foreground rounded-md border px-3 py-4 text-center text-xs">
                {t("app.dcEmptyGaps")}
              </p>
            )}

            {gapsData && (
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="text-muted-foreground tabular-nums">
                  {t("app.dcPageSummary", {
                    page: gapPage,
                    shown: gapsData.gaps.length,
                    total: gapsData.total,
                  })}
                </span>
                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={gapPage <= 1 || loading}
                    onClick={() => setGapPage((p) => Math.max(1, p - 1))}
                  >
                    {t("app.dcPrev")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={!gapsData.has_more || loading}
                    onClick={() => {
                      const next = gapsData.next_cursor ?? "";
                      setGapCursors((prev) => {
                        const copy = [...prev];
                        copy[gapPage] = next;
                        return copy;
                      });
                      setGapPage((p) => p + 1);
                    }}
                  >
                    {t("app.dcNext")}
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}

        {/* Read-only Claims Table */}
        {tab === "claims" && (
          <div className="flex flex-col gap-2">
            {claimsData && claimsData.claims.length > 0 ? (
              <div className="overflow-x-auto rounded-lg border">
                <table className="w-full text-left text-xs">
                  <thead className="bg-muted/50 text-muted-foreground border-b">
                    <tr>
                      <th className="px-2.5 py-2 font-medium">{t("app.dcColPair")}</th>
                      <th className="px-2 py-2 font-medium">{t("app.dcColStatus")}</th>
                      <th className="px-2 py-2 font-medium">{t("app.dcColOutcome")}</th>
                      <th className="px-2 py-2 font-medium">{t("app.dcColMethodReason")}</th>
                      <th className="px-2 py-2 font-medium">{t("app.dcColSource")}</th>
                      <th className="px-2 py-2 font-medium">{t("app.dcColApproval")}</th>
                      <th className="px-2 py-2 font-medium">{t("app.dcColEvidence")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {claimsData.claims.map((c) => {
                      const appr = claimApprovalKind(c);
                      return (
                        <tr key={c.id} className="hover:bg-muted/40 border-b last:border-b-0">
                          <td className="px-2.5 py-1.5">
                            <div className="font-mono font-medium break-all">{c.asset_label || `#${c.asset_id}`}</div>
                            <div className="text-muted-foreground">{c.domain}</div>
                          </td>
                          <td className="px-2 py-1.5">
                            <Badge variant={statusBadgeVariant(c.status)}>{c.status}</Badge>
                          </td>
                          <td className="px-2 py-1.5">{c.outcome || "—"}</td>
                          <td className="max-w-[260px] px-2 py-1.5">
                            <div className="line-clamp-2 break-words">{c.method || c.reason || "—"}</div>
                          </td>
                          <td className="px-2 py-1.5">
                            <div className="flex flex-col gap-0.5">
                              <span>{c.source}</span>
                              <span className="text-muted-foreground">
                                {c.inherited && c.source_task_id
                                  ? t("app.dcInheritedFrom", { id: c.source_task_id })
                                  : t("app.dcLocalTask")}
                              </span>
                              {c.intent_id && <span className="font-mono text-muted-foreground">#{c.intent_id}</span>}
                            </div>
                          </td>
                          <td className="px-2 py-1.5">
                            {appr === "approved" && (
                              <Badge variant="default">
                                {t("app.dcApprovalApproved")}
                                {c.approved_by ? ` (${c.approved_by})` : ""}
                              </Badge>
                            )}
                            {appr === "pending" && (
                              <div className="flex flex-wrap items-center gap-1.5">
                                <Badge variant="secondary">{t("app.dcApprovalPending")}</Badge>
                                {canApproveCoverageClaim(c) && (
                                  <Button
                                    type="button"
                                    size="sm"
                                    variant="default"
                                    className="h-6 px-2 text-xs"
                                    onClick={() => openClaimDetail(c)}
                                  >
                                    {t("app.dcReviewApprove")}
                                  </Button>
                                )}
                              </div>
                            )}
                            {appr === "not_required" && (
                              <span className="text-muted-foreground">{t("app.dcApprovalNotRequired")}</span>
                            )}
                          </td>
                          <td className="px-2 py-1.5">
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              className="h-6 px-2 text-xs"
                              onClick={() => openClaimDetail(c)}
                            >
                              {c.evidence_node_id ? `#${c.evidence_node_id} ${t("app.dcViewEvidence")}` : t("app.dcViewEvidence")}
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-muted-foreground rounded-md border px-3 py-4 text-center text-xs">
                {t("app.dcEmptyClaims")}
              </p>
            )}

            {claimsData && (
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="text-muted-foreground tabular-nums">
                  {t("app.dcPageSummary", {
                    page: claimPage,
                    shown: claimsData.claims.length,
                    total: claimsData.total,
                  })}
                </span>
                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={claimPage <= 1 || loading}
                    onClick={() => setClaimPage((p) => Math.max(1, p - 1))}
                  >
                    {t("app.dcPrev")}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={!claimsData.has_more || loading}
                    onClick={() => setClaimPage((p) => p + 1)}
                  >
                    {t("app.dcNext")}
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
      </CardContent>

      {/* Gap detail sheet (read-only) */}
      <Sheet open={selectedGap !== null} onOpenChange={(o) => !o && setSelectedGap(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-md">
          {selectedGap && (
            <>
              <SheetHeader className="border-b p-4">
                <SheetTitle>{t("app.dcGapDetailTitle")}</SheetTitle>
                <span className="text-muted-foreground font-mono text-xs break-all">
                  {selectedGap.label || `#${selectedGap.asset_id}`} · {selectedGap.domain}
                </span>
              </SheetHeader>
              <ScrollArea className="min-h-0 flex-1">
                <div className="flex flex-col gap-3 p-4 text-sm">
                  <div>
                    <div className="text-muted-foreground text-xs">{t("app.dcFilterType")}</div>
                    <div className="font-mono">{selectedGap.type} (#{selectedGap.asset_id})</div>
                  </div>
                  <div>
                    <div className="text-muted-foreground text-xs">{t("app.dcColStatus")}</div>
                    <Badge variant={statusBadgeVariant(selectedGap.status)}>{selectedGap.status}</Badge>
                  </div>
                  {selectedGap.reason && (
                    <div>
                      <div className="text-muted-foreground text-xs">{t("app.dcReason")}</div>
                      <p className="break-words text-xs">{selectedGap.reason}</p>
                    </div>
                  )}
                  {selectedGap.blocked_until && (
                    <div>
                      <div className="text-muted-foreground text-xs">{t("app.dcBlockedUntil")}</div>
                      <div className="font-mono text-xs">{selectedGap.blocked_until}</div>
                    </div>
                  )}
                  <div className="border-t pt-3">
                    <div className="text-muted-foreground mb-1 text-xs">{t("app.dcInFlightIntent")}</div>
                    {selectedGap.in_flight && selectedGap.reserved_intent_id ? (
                      <div className="bg-muted/50 rounded-md p-2.5 text-xs">
                        <div className="font-mono font-medium">
                          #{selectedGap.reserved_intent_id} ({selectedGap.reserved_intent_state})
                        </div>
                        {selectedGap.reserved_intent_summary && (
                          <p className="mt-1 break-words">{selectedGap.reserved_intent_summary}</p>
                        )}
                      </div>
                    ) : (
                      <p className="text-muted-foreground text-xs">{t("app.dcNoInFlightIntent")}</p>
                    )}
                  </div>
                </div>
              </ScrollArea>
            </>
          )}
        </SheetContent>
      </Sheet>

      {/* Claim evidence inspection sheet (read-only) */}
      <Sheet open={selectedClaim !== null} onOpenChange={(o) => !o && setSelectedClaim(null)}>
        <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
          {selectedClaim && (
            <>
              <SheetHeader className="border-b p-4">
                <SheetTitle>{t("app.dcClaimDetailTitle")}</SheetTitle>
                <span className="text-muted-foreground font-mono text-xs break-all">
                  {selectedClaim.asset_label || `#${selectedClaim.asset_id}`} · {selectedClaim.domain}
                </span>
              </SheetHeader>
              <ScrollArea className="min-h-0 flex-1">
                <div className="flex flex-col gap-3 p-4 text-xs">
                  <div className="flex flex-wrap gap-2">
                    <Badge variant={statusBadgeVariant(selectedClaim.status)}>{selectedClaim.status}</Badge>
                    {selectedClaim.outcome && <Badge variant="outline">{selectedClaim.outcome}</Badge>}
                    <Badge variant="outline">{selectedClaim.source}</Badge>
                    {selectedClaim.inherited && selectedClaim.source_task_id && (
                      <Badge variant="secondary">
                        {t("app.dcInheritedFrom", { id: selectedClaim.source_task_id })}
                      </Badge>
                    )}
                  </div>
                  {selectedClaim.method && (
                    <div>
                      <div className="text-muted-foreground font-medium">{t("app.dcMethod")}</div>
                      <p className="mt-0.5 break-words">{selectedClaim.method}</p>
                    </div>
                  )}
                  {selectedClaim.reason && (
                    <div>
                      <div className="text-muted-foreground font-medium">{t("app.dcReason")}</div>
                      <p className="mt-0.5 break-words">{selectedClaim.reason}</p>
                    </div>
                  )}
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <div className="text-muted-foreground font-medium">{t("app.dcEvidenceNode")}</div>
                      <div className="font-mono">
                        {selectedClaim.evidence_node_id
                          ? `#${selectedClaim.evidence_node_id} (${selectedClaim.evidence_kind || "node"})`
                          : "—"}
                      </div>
                    </div>
                    <div>
                      <div className="text-muted-foreground font-medium">{t("app.dcIntentLabel")}</div>
                      <div className="font-mono">
                        {selectedClaim.intent_id ? `#${selectedClaim.intent_id}` : "—"}
                      </div>
                    </div>
                    <div>
                      <div className="text-muted-foreground font-medium">{t("app.dcConfidence")}</div>
                      <div>{selectedClaim.evidence_confidence || "—"}</div>
                    </div>
                    <div>
                      <div className="text-muted-foreground font-medium">{t("app.dcAttempts")}</div>
                      <div className="tabular-nums">{selectedClaim.attempt_count}</div>
                    </div>
                  </div>
                  {selectedClaim.intent_summary && (
                    <div>
                      <div className="text-muted-foreground font-medium">{t("app.dcIntentLabel")}</div>
                      <p className="mt-0.5 break-words">{selectedClaim.intent_summary}</p>
                    </div>
                  )}
                  {selectedClaim.evidence_summary && (
                    <div>
                      <div className="text-muted-foreground font-medium">{t("app.dcColEvidence")}</div>
                      <p className="mt-0.5 font-medium break-words">{selectedClaim.evidence_summary}</p>
                    </div>
                  )}
                  {selectedClaim.evidence_text && (
                    <pre className="bg-muted/50 max-h-60 overflow-auto rounded-md border p-2.5 font-mono text-xs break-all whitespace-pre-wrap">
                      {selectedClaim.evidence_text}
                    </pre>
                  )}
                  {selectedClaim.status === "not_applicable" && (
                    <div className="flex flex-col gap-2">
                      <div>
                        <div className="text-muted-foreground font-medium">{t("app.dcApprovedBy")}</div>
                        <div>
                          {selectedClaim.approved_by
                            ? `${selectedClaim.approved_by} (${selectedClaim.approved_at || ""})`
                            : t("app.dcApprovalPending")}
                        </div>
                      </div>
                      {canApproveCoverageClaim(selectedClaim) && (
                        <div className="bg-muted/40 flex flex-col gap-2 rounded-md border p-3">
                          <label htmlFor="dc-approval-note" className="text-muted-foreground font-medium">
                            {t("app.dcApprovalNoteLabel")}
                          </label>
                          <textarea
                            id="dc-approval-note"
                            rows={2}
                            required
                            value={approvalNote}
                            onChange={(e) => {
                              setApprovalNote(e.target.value);
                              setApproveError("");
                            }}
                            placeholder={t("app.dcApprovalNotePlaceholder")}
                            className="bg-background rounded-md border px-2.5 py-1.5 text-xs focus-visible:outline-none focus-visible:ring-2"
                          />
                          {approveError && <p className="text-destructive text-xs break-words">{approveError}</p>}
                          <div className="flex justify-end">
                            <Button
                              type="button"
                              size="sm"
                              disabled={
                                approvingClaimId === selectedClaim.id || !isValidCoverageApprovalReason(approvalNote)
                              }
                              onClick={() => void handleApproveClaim()}
                            >
                              {approvingClaimId === selectedClaim.id ? t("app.dcApprovingNA") : t("app.dcApproveNA")}
                            </Button>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                  {selectedClaim.blocked_until && (
                    <div>
                      <div className="text-muted-foreground font-medium">{t("app.dcBlockedUntil")}</div>
                      <div className="font-mono">{selectedClaim.blocked_until}</div>
                    </div>
                  )}
                  {selectedClaim.evidence_history && selectedClaim.evidence_history.length > 0 && (
                    <div className="border-t pt-3">
                      <div className="text-muted-foreground mb-1.5 font-medium">
                        {t("app.dcHistory")} ({selectedClaim.evidence_history.length})
                      </div>
                      <div className="flex flex-col gap-1.5">
                        {selectedClaim.evidence_history.map((h, idx) => (
                          <div key={`${h.recorded_at}-${idx}`} className="bg-muted/40 rounded border p-2">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-medium">
                                {h.status}
                                {h.outcome ? ` / ${h.outcome}` : ""}
                                {h.action ? ` · ${h.action}` : ""}
                              </span>
                              <span className="text-muted-foreground font-mono">{h.recorded_at}</span>
                            </div>
                            {(h.method || h.reason) && <p className="mt-0.5 break-words">{h.method || h.reason}</p>}
                            {(h.approved_by || h.revoked_by) && (
                              <div className="text-muted-foreground mt-1 flex flex-col gap-0.5">
                                {h.approved_by && (
                                  <span>
                                    {t("app.dcApprovedBy")}: {h.approved_by}
                                    {h.approved_at ? ` (${h.approved_at})` : ""}
                                  </span>
                                )}
                                {h.revoked_by && (
                                  <span>
                                    {t("app.dcRevokedBy")}: {h.revoked_by}
                                    {h.revoked_at ? ` (${h.revoked_at})` : ""}
                                    {h.revoke_reason ? ` · ${h.revoke_reason}` : ""}
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </ScrollArea>
            </>
          )}
        </SheetContent>
      </Sheet>
    </Card>
  );
}
