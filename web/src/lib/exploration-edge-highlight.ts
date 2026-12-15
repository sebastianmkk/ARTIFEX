import type { CSSProperties } from "react";

export const EDGE_IDLE_STROKE_WIDTH = 2;
export const EDGE_HIGHLIGHT_STROKE_WIDTH = 3.5;

export function explorationEdgeBaseStyle(color: string, animated = false): CSSProperties {
  return {
    stroke: color,
    strokeWidth: EDGE_IDLE_STROKE_WIDTH,
    strokeOpacity: animated ? 0.9 : 0.55,
  };
}

// Keep the hover glow and stroke-width readable at fit-view zoom levels while
// preserving the relationship color and staying proportional when zoomed in.
export function explorationEdgeHighlightStyle(color: string, zoom = 1): CSSProperties {
  const z = Number.isFinite(zoom) && zoom > 0 ? zoom : 1;
  const round = (value: number) => Math.round(value * 100) / 100;
  const strokeWidth = Math.max(EDGE_HIGHLIGHT_STROKE_WIDTH, round(3 / z));
  const glowSmall = round(Math.max(1, 4 / z));
  const glowLarge = round(Math.max(2, 8 / z));
  return {
    stroke: color,
    strokeWidth,
    strokeOpacity: 1,
    filter: `brightness(1.2) drop-shadow(0 0 ${glowSmall}px ${color}) drop-shadow(0 0 ${glowLarge}px ${color})`,
  };
}

export function explorationEdgeAriaLabel(label: string, source: string, target: string): string {
  return `Edge from ${source} to ${target}: ${label}`;
}
