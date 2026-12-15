"use client";
import { useI18n } from "@/i18n";

import * as React from "react";

import { Card, CardContent } from "@/components/ui/card";
import { ExplorationGraph } from "@/components/exploration-graph";
import { api } from "@/lib/api";
import { buildIntentAssetLabelMap, collectCoverageTargetAssetIds } from "@/lib/domain-coverage";
import type { Edge, TaskNode } from "@/lib/types";

export function GraphTab({ taskId }: { taskId: string }) {
  "use no memo";
  const { locale: swLocale } = useI18n();

  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [assetLabels, setAssetLabels] = React.useState<Record<string, string>>({});
  // Compare only render-relevant fields with the prior graph signature before setState,
  // so unchanged 20-second polling does not rebuild the graph or interrupt dragging.
  const sigRef = React.useRef("");
  // Asset labels are fetched once per distinct set of tagged asset ids.
  const fetchedAssetSigRef = React.useRef("");
  const assetLabelsSigRef = React.useRef("");
  const graphReqSeqRef = React.useRef(0);
  const assetReqSeqRef = React.useRef(0);

  React.useEffect(() => {
    let cancelled = false;
    sigRef.current = ""; // Task changes force the next refresh.
    fetchedAssetSigRef.current = "";
    assetLabelsSigRef.current = "";
    graphReqSeqRef.current += 1;
    assetReqSeqRef.current += 1;
    setAssetLabels({});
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
      clearInterval(timer);
    };
  }, [taskId]);

  return (
    <Card>
      <CardContent className="p-0">
        <ExplorationGraph nodes={nodes} edges={edges} assetLabels={assetLabels} className="h-[72vh]" />
      </CardContent>
    </Card>
  );
}
