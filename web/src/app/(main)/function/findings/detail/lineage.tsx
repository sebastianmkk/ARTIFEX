"use client";

import { translate as swt } from "@/i18n/runtime";
import { useI18n } from "@/i18n";
import * as React from "react";

import { ExplorationGraph } from "@/components/exploration-graph";
import { api } from "@/lib/api";
import { buildIntentAssetLabelMap, collectCoverageTargetAssetIds } from "@/lib/domain-coverage";
import type { Edge, TaskNode } from "@/lib/types";

// FindingLineageView renders the exploration sub-graph from the task's initial
// node down to this finding's node, using the same exploration-path canvas as the task graph,
// scoped to just this finding's lineage.
export function FindingLineageView({ findingId, taskId }: { findingId: string; taskId?: string }) {
  "use no memo";
  const { t: swt, locale: swLocale } = useI18n();

  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [assetLabels, setAssetLabels] = React.useState<Record<string, string>>({});
  const [loaded, setLoaded] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    setAssetLabels({});
    api
      .findingLineage(findingId)
      .then((g) => {
        if (!alive) return;
        const ns = g.nodes ?? [];
        setNodes(ns);
        setEdges(g.edges ?? []);
        if (!taskId || collectCoverageTargetAssetIds(ns).length === 0) return;
        void api
          .taskIntentAssets(taskId)
          .then((assets) => {
            if (alive) setAssetLabels(buildIntentAssetLabelMap(assets));
          })
          .catch(() => {
            /* fall back to "#id" labels */
          });
      })
      .catch(() => {})
      .finally(() => {
        if (alive) setLoaded(true);
      });
    return () => {
      alive = false;
    };
  }, [findingId, taskId]);

  if (loaded && nodes.length === 0) {
    return (
      <p className="text-muted-foreground p-6 text-sm">
        {swt("interface.m0349")}</p>
    );
  }

  return (
    <ExplorationGraph
      nodes={nodes}
      edges={edges}
      assetLabels={assetLabels}
      className="h-[68vh]"
      emptyHint={loaded ? swt("interface.m0350") : swt("interface.m0260")}
    />
  );
}
