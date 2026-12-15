"use client";
import * as React from "react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { Card, CardContent } from "@/components/ui/card";
import { useI18n } from "@/i18n";
import { api } from "@/lib/api";
import {
  buildIntentAssetLabelMap,
  collectCoverageTargetAssetIds,
  isEffectiveDomainCoverage,
} from "@/lib/domain-coverage";
import {
  type ExplorationAssetCoverageState,
  fetchExplorationAssetCoverageSummaries,
  initialExplorationAssetCoverageState,
} from "@/lib/exploration-coverage-groups";
import type { Edge, TaskNode } from "@/lib/types";

export function GraphTab({
  taskId,
  coverageEnabled = true,
  domainCoverageEnabled = false,
}: {
  taskId: string;
  coverageEnabled?: boolean;
  domainCoverageEnabled?: boolean;
}) {
  "use no memo";
  const { locale: swLocale } = useI18n();
  const effectiveDomain = isEffectiveDomainCoverage(coverageEnabled, domainCoverageEnabled);

  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [assetLabels, setAssetLabels] = React.useState<Record<string, string>>({});
  const [coverageState, setCoverageState] = React.useState<ExplorationAssetCoverageState>(() =>
    initialExplorationAssetCoverageState(effectiveDomain),
  );
  // Compare only render-relevant fields with the prior graph signature before setState,
  // so unchanged 20-second polling does not rebuild the graph or interrupt dragging.
  const sigRef = React.useRef("");
  // Asset labels are fetched once per distinct set of tagged asset ids.
  const fetchedAssetSigRef = React.useRef("");
  const assetLabelsSigRef = React.useRef("");
  const graphReqSeqRef = React.useRef(0);
  const assetReqSeqRef = React.useRef(0);
  const coverageFetchedSigRef = React.useRef("");
  const coverageInflightSigRef = React.useRef("");
  const coverageCacheRef = React.useRef<{ sig: string; state: ExplorationAssetCoverageState } | null>(null);
  const coverageReqSeqRef = React.useRef(0);
  const coverageNeedIdsRef = React.useRef<number[]>([]);
  const coverageRetryRef = React.useRef<(() => void) | null>(null);

  React.useEffect(() => {
    let cancelled = false;
    sigRef.current = ""; // Task changes force the next refresh.
    fetchedAssetSigRef.current = "";
    assetLabelsSigRef.current = "";
    graphReqSeqRef.current += 1;
    assetReqSeqRef.current += 1;
    coverageFetchedSigRef.current = "";
    coverageInflightSigRef.current = "";
    coverageCacheRef.current = null;
    coverageReqSeqRef.current += 1;
    coverageNeedIdsRef.current = [];
    coverageRetryRef.current = null;
    setAssetLabels({});
    setCoverageState(() => initialExplorationAssetCoverageState(effectiveDomain));

    const loadCoverage = (neededIds: string[]) => {
      if (!effectiveDomain) return;
      const numericIds = neededIds.map((id) => Number(id)).filter((id) => Number.isSafeInteger(id) && id > 0);
      coverageNeedIdsRef.current = numericIds;
      if (numericIds.length === 0) {
        coverageReqSeqRef.current += 1;
        coverageInflightSigRef.current = "";
        coverageFetchedSigRef.current = "";
        setCoverageState((prev) =>
          prev.status === "ready" && Object.keys(prev.summaries).length === 0 && !prev.error
            ? prev
            : { status: "ready", summaries: {}, error: null },
        );
        return;
      }
      const neededSig = neededIds.join(",");
      if (coverageInflightSigRef.current === neededSig) return;
      const cached = coverageCacheRef.current;
      if (coverageFetchedSigRef.current === neededSig && cached?.sig === neededSig) {
        coverageReqSeqRef.current += 1;
        coverageInflightSigRef.current = "";
        setCoverageState((prev) => (prev === cached.state ? prev : cached.state));
        return;
      }
      const seq = ++coverageReqSeqRef.current;
      coverageInflightSigRef.current = neededSig;
      setCoverageState((prev) => ({
        status: "loading",
        enabled: prev.enabled,
        summaries: prev.summaries,
        error: null,
      }));
      void fetchExplorationAssetCoverageSummaries(numericIds, (params) => api.taskCoverageAssets(taskId, params))
        .then((res) => {
          if (cancelled || seq !== coverageReqSeqRef.current) return;
          coverageInflightSigRef.current = "";
          if (!res.enabled) {
            const state: ExplorationAssetCoverageState = { status: "disabled", summaries: {}, error: null };
            coverageFetchedSigRef.current = neededSig;
            coverageCacheRef.current = { sig: neededSig, state };
            setCoverageState(state);
            return;
          }
          const state: ExplorationAssetCoverageState = {
            status: "ready",
            enabled: true,
            summaries: res.summaries,
            error: null,
          };
          coverageFetchedSigRef.current = neededSig;
          coverageCacheRef.current = { sig: neededSig, state };
          setCoverageState(state);
        })
        .catch((err) => {
          if (cancelled || seq !== coverageReqSeqRef.current) return;
          coverageInflightSigRef.current = "";
          const message = err instanceof Error && err.message ? err.message : "failed";
          setCoverageState((prev) => ({ ...prev, status: "error", error: message }));
        });
    };
    coverageRetryRef.current = () => {
      coverageFetchedSigRef.current = "";
      coverageInflightSigRef.current = "";
      loadCoverage(coverageNeedIdsRef.current.map(String));
    };

    const load = () => {
      const graphSeq = ++graphReqSeqRef.current;
      api
        .explorationGraph(taskId)
        .then((g) => {
          if (cancelled || graphSeq !== graphReqSeqRef.current) return;
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          const sig = JSON.stringify([
            ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload, n.coverage_targets]),
            es.map((e) => [e.src, e.dst, e.rel]),
          ]);
          if (sig !== sigRef.current) {
            sigRef.current = sig;
            setNodes(ns);
            setEdges(es);
          }
          const neededIds = collectCoverageTargetAssetIds(ns);
          loadCoverage(neededIds);
          if (neededIds.length === 0) {
            assetReqSeqRef.current += 1;
            fetchedAssetSigRef.current = "";
            if (assetLabelsSigRef.current !== "") {
              assetLabelsSigRef.current = "";
              setAssetLabels({});
            }
            return;
          }
          const neededSig = neededIds.join(",");
          if (fetchedAssetSigRef.current === neededSig) {
            assetReqSeqRef.current += 1;
            return;
          }
          const assetSeq = ++assetReqSeqRef.current;
          void api
            .taskIntentAssets(taskId)
            .then((assets) => {
              if (cancelled || assetSeq !== assetReqSeqRef.current) return;
              fetchedAssetSigRef.current = neededSig;
              const nextMap = buildIntentAssetLabelMap(assets);
              const nextSig = JSON.stringify(nextMap);
              if (nextSig === assetLabelsSigRef.current) return;
              assetLabelsSigRef.current = nextSig;
              setAssetLabels(nextMap);
            })
            .catch(() => {
              /* keep "#id" labels when asset lookup fails */
            });
        })
        .catch(() => {
          /* keep last good data */
        });
    };
    load();
    const timer = setInterval(load, 20000);
    return () => {
      cancelled = true;
      graphReqSeqRef.current += 1;
      assetReqSeqRef.current += 1;
      coverageReqSeqRef.current += 1;
      coverageInflightSigRef.current = "";
      coverageRetryRef.current = null;
      clearInterval(timer);
    };
  }, [taskId, effectiveDomain]);

  const handleRetryCoverage = React.useCallback(() => coverageRetryRef.current?.(), []);

  return (
    <Card>
      <CardContent className="p-0">
        <ExplorationGraph
          taskId={taskId}
          nodes={nodes}
          edges={edges}
          assetLabels={assetLabels}
          className="h-[72vh]"
          domainCoverageEnabled={effectiveDomain}
          assetCoverage={effectiveDomain ? coverageState : undefined}
          onRetryAssetCoverage={effectiveDomain ? handleRetryCoverage : undefined}
        />
      </CardContent>
    </Card>
  );
}
