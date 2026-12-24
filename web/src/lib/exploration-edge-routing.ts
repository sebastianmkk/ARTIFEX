export interface FlowRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface RoutePoint {
  x: number;
  y: number;
}

export interface RoutedEdgePath {
  points: RoutePoint[];
  path: string;
  label: RoutePoint;
}

export interface ExplorationRouteOptions {
  groupBoxes?: ReadonlyArray<FlowRect>;
  nodeBoxes?: ReadonlyArray<FlowRect>;
  headerHeight?: number;
  clearance?: number;
  cardClearance?: number;
  bendPenalty?: number;
  cornerRadius?: number;
}

const EPS = 0.01;

function inflate(rect: FlowRect, pad: number): FlowRect {
  return {
    x: rect.x - pad,
    y: rect.y - pad,
    width: rect.width + pad * 2,
    height: rect.height + pad * 2,
  };
}

export function rectContainsPoint(rect: FlowRect, point: RoutePoint, pad = 0): boolean {
  return (
    point.x >= rect.x - pad &&
    point.x <= rect.x + rect.width + pad &&
    point.y >= rect.y - pad &&
    point.y <= rect.y + rect.height + pad
  );
}

// Strict interior test: paths may run along obstacle boundaries (grid lanes) without overlapping.
export function segmentEntersRectInterior(a: RoutePoint, b: RoutePoint, rect: FlowRect): boolean {
  const left = rect.x;
  const right = rect.x + rect.width;
  const top = rect.y;
  const bottom = rect.y + rect.height;
  if (Math.abs(a.y - b.y) < EPS) {
    const y = a.y;
    if (!(y > top + EPS && y < bottom - EPS)) return false;
    const lo = Math.min(a.x, b.x);
    const hi = Math.max(a.x, b.x);
    return Math.min(hi, right) - Math.max(lo, left) > EPS;
  }
  if (Math.abs(a.x - b.x) < EPS) {
    const x = a.x;
    if (!(x > left + EPS && x < right - EPS)) return false;
    const lo = Math.min(a.y, b.y);
    const hi = Math.max(a.y, b.y);
    return Math.min(hi, bottom) - Math.max(lo, top) > EPS;
  }
  return false;
}

function buildObstacles(source: RoutePoint, target: RoutePoint, options: ExplorationRouteOptions): FlowRect[] {
  const clearance = options.clearance ?? 20;
  const cardClearance = options.cardClearance ?? 8;
  const headerHeight = options.headerHeight ?? 92;
  const groups = options.groupBoxes ?? [];
  const nodes = options.nodeBoxes ?? [];
  const sourceGroup = groups.find((g) => rectContainsPoint(g, source)) ?? null;
  const targetGroup = groups.find((g) => rectContainsPoint(g, target)) ?? null;
  const obstacles: FlowRect[] = [];
  for (const group of groups) {
    if (group === sourceGroup || group === targetGroup) {
      // Endpoint groups stay enterable; only their header band is off limits.
      obstacles.push(
        inflate(
          { x: group.x, y: group.y, width: group.width, height: Math.min(headerHeight, group.height) },
          clearance,
        ),
      );
    } else {
      obstacles.push(inflate(group, clearance));
    }
  }
  for (const node of nodes) {
    const isEndpoint = rectContainsPoint(node, source, 1.5) || rectContainsPoint(node, target, 1.5);
    obstacles.push(isEndpoint ? node : inflate(node, cardClearance));
  }
  return obstacles;
}

function uniqueSorted(values: ReadonlyArray<number>): number[] {
  return [...new Set(values)].sort((a, b) => a - b);
}

class MinHeap {
  private costs: number[] = [];
  private priorities: number[] = [];
  private states: number[] = [];

  get size(): number {
    return this.states.length;
  }

  push(state: number, cost: number, priority = cost): void {
    let i = this.states.length;
    this.states.push(state);
    this.costs.push(cost);
    this.priorities.push(priority);
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (this.priorities[parent] <= priority) break;
      this.states[i] = this.states[parent];
      this.costs[i] = this.costs[parent];
      this.priorities[i] = this.priorities[parent];
      i = parent;
    }
    this.states[i] = state;
    this.costs[i] = cost;
    this.priorities[i] = priority;
  }

  pop(): { state: number; cost: number } | null {
    if (this.states.length === 0) return null;
    const state = this.states[0];
    const cost = this.costs[0];
    const lastState = this.states.pop() as number;
    const lastCost = this.costs.pop() as number;
    const lastPriority = this.priorities.pop() as number;
    if (this.states.length > 0) {
      let i = 0;
      const n = this.states.length;
      while (true) {
        const l = i * 2 + 1;
        const r = l + 1;
        let smallest = i;
        let smallestPriority = lastPriority;
        if (l < n && this.priorities[l] < smallestPriority) {
          smallest = l;
          smallestPriority = this.priorities[l];
        }
        if (r < n && this.priorities[r] < smallestPriority) {
          smallest = r;
          smallestPriority = this.priorities[r];
        }
        if (smallest === i) break;
        this.states[i] = this.states[smallest];
        this.costs[i] = this.costs[smallest];
        this.priorities[i] = this.priorities[smallest];
        i = smallest;
      }
      this.states[i] = lastState;
      this.costs[i] = lastCost;
      this.priorities[i] = lastPriority;
    }
    return { state, cost };
  }
}

function simplifyPoints(points: ReadonlyArray<RoutePoint>): RoutePoint[] {
  const out: RoutePoint[] = [];
  for (const point of points) {
    const last = out[out.length - 1];
    if (last && Math.abs(last.x - point.x) < EPS && Math.abs(last.y - point.y) < EPS) continue;
    out.push({ x: point.x, y: point.y });
    while (out.length >= 3) {
      const a = out[out.length - 3];
      const b = out[out.length - 2];
      const c = out[out.length - 1];
      const collinearX = Math.abs(a.x - b.x) < EPS && Math.abs(b.x - c.x) < EPS;
      const collinearY = Math.abs(a.y - b.y) < EPS && Math.abs(b.y - c.y) < EPS;
      if (!collinearX && !collinearY) break;
      out.splice(out.length - 2, 1);
    }
  }
  return out;
}

function routeOrthogonal(
  source: RoutePoint,
  target: RoutePoint,
  obstacles: ReadonlyArray<FlowRect>,
  bendPenalty: number,
  constrainEnds = true,
): RoutePoint[] {
  const xs = uniqueSorted([source.x, target.x, ...obstacles.flatMap((o) => [o.x, o.x + o.width])]);
  const ys = uniqueSorted([source.y, target.y, ...obstacles.flatMap((o) => [o.y, o.y + o.height])]);
  const nx = xs.length;
  const ny = ys.length;
  const pointAt = (ix: number, iy: number): RoutePoint => ({ x: xs[ix], y: ys[iy] });
  const valid = (ix: number, iy: number): boolean => {
    const p = pointAt(ix, iy);
    for (const o of obstacles) {
      if (p.x > o.x + EPS && p.x < o.x + o.width - EPS && p.y > o.y + EPS && p.y < o.y + o.height - EPS) {
        return false;
      }
    }
    return true;
  };
  const blocked = (a: RoutePoint, b: RoutePoint): boolean => {
    for (const o of obstacles) if (segmentEntersRectInterior(a, b, o)) return true;
    return false;
  };

  const xIndex = new Map<number, number>(xs.map((x, i) => [x, i]));
  const yIndex = new Map<number, number>(ys.map((y, i) => [y, i]));
  const startIx = xIndex.get(source.x);
  const startIy = yIndex.get(source.y);
  const targetIx = xIndex.get(target.x);
  const targetIy = yIndex.get(target.y);
  if (startIx === undefined || startIy === undefined || targetIx === undefined || targetIy === undefined) {
    return simplifyPoints([source, target]);
  }

  // Most edges in the layered graph only need one vertical lane. Probe a few
  // lanes before falling back to the full A* search over the obstacle grid.
  const tryLane = (laneIx: number): RoutePoint[] | null => {
    if (laneIx <= startIx || laneIx >= targetIx) return null;
    const laneX = xs[laneIx];
    if (laneX <= source.x + EPS || laneX >= target.x - EPS) return null;
    const a = { x: laneX, y: source.y };
    const b = { x: laneX, y: target.y };
    if (blocked(source, a) || blocked(a, b) || blocked(b, target)) return null;
    if (!valid(laneIx, startIy) || !valid(laneIx, targetIy)) return null;
    return simplifyPoints([source, a, b, target]);
  };
  if (constrainEnds && source.x < target.x - EPS) {
    const span = targetIx - startIx;
    const candidates = new Set<number>([
      startIx + 1,
      targetIx - 1,
      startIx + Math.floor(span / 2),
      startIx + Math.floor(span / 4),
      startIx + Math.floor((span * 3) / 4),
    ]);
    // A dense obstacle field can sit in the middle; sample a few evenly spaced
    // lanes as well before paying for the full graph search.
    if (span > 16) {
      for (let k = 1; k <= 6; k++) candidates.add(startIx + Math.floor((span * k) / 7));
    }
    for (const laneIx of candidates) {
      const fast = tryLane(laneIx);
      if (fast) return fast;
    }
  }

  const heuristic = (ix: number, iy: number): number => {
    return Math.abs(xs[ix] - target.x) + Math.abs(ys[iy] - target.y);
  };

  const totalNodes = nx * ny;
  const stateCount = totalNodes * 3;
  const dist = new Float64Array(stateCount).fill(Number.POSITIVE_INFINITY);
  const prev = new Int32Array(stateCount).fill(-1);
  const nodeOf = (ix: number, iy: number) => ix * ny + iy;
  const stateOf = (node: number, axis: number) => node * 3 + axis;
  const startNode = nodeOf(startIx, startIy);
  const targetNode = nodeOf(targetIx, targetIy);
  const startState = stateOf(startNode, 0);
  dist[startState] = 0;
  const heap = new MinHeap();
  heap.push(startState, 0, heuristic(startIx, startIy));
  let found = -1;

  while (heap.size > 0) {
    const item = heap.pop() as { state: number; cost: number };
    if (item.cost > dist[item.state]) continue;
    const node = Math.floor(item.state / 3);
    const axis = item.state % 3;
    if (node === targetNode) {
      found = item.state;
      break;
    }
    const ix = Math.floor(node / ny);
    const iy = node % ny;
    const from = pointAt(ix, iy);
    const moves: Array<{ ix: number; iy: number; axis: number }> = [];
    if (ix > 0) moves.push({ ix: ix - 1, iy, axis: 1 });
    if (ix < nx - 1) moves.push({ ix: ix + 1, iy, axis: 1 });
    if (iy > 0) moves.push({ ix, iy: iy - 1, axis: 2 });
    if (iy < ny - 1) moves.push({ ix, iy: iy + 1, axis: 2 });
    let allowed = moves;
    if (constrainEnds && node === startNode) {
      // Source handle is on the right card edge: leave horizontally to the right.
      const right = moves.filter((m) => m.axis === 1 && m.ix === ix + 1);
      if (right.some((m) => !blocked(from, pointAt(m.ix, m.iy)) && valid(m.ix, m.iy))) allowed = right;
    }
    for (const move of allowed) {
      const to = pointAt(move.ix, move.iy);
      if (blocked(from, to)) continue;
      const nextNode = nodeOf(move.ix, move.iy);
      if (!valid(move.ix, move.iy)) continue;
      if (constrainEnds && nextNode === targetNode) {
        // Target handle is on the left card edge: arrive horizontally from the left.
        if (!(move.axis === 1 && move.ix === targetIx && move.iy === targetIy)) continue;
      }
      const step = Math.abs(to.x - from.x) + Math.abs(to.y - from.y);
      const bend = axis !== 0 && axis !== move.axis ? bendPenalty : 0;
      const nextState = stateOf(nextNode, move.axis);
      const nextCost = item.cost + step + bend;
      if (nextCost < dist[nextState]) {
        dist[nextState] = nextCost;
        prev[nextState] = item.state;
        heap.push(nextState, nextCost, nextCost + heuristic(move.ix, move.iy));
      }
    }
  }

  if (found < 0) return simplifyPoints([source, target]);
  const points: RoutePoint[] = [];
  let cursor = found;
  while (cursor >= 0) {
    const node = Math.floor(cursor / 3);
    const ix = Math.floor(node / ny);
    const iy = node % ny;
    points.push(pointAt(ix, iy));
    cursor = prev[cursor];
  }
  points.reverse();
  return simplifyPoints(points);
}

export function roundedOrthogonalPath(points: ReadonlyArray<RoutePoint>, radius = 10): string {
  if (points.length === 0) return "";
  const fmt = (value: number) => String(Math.round(value * 100) / 100);
  if (points.length === 1) return `M ${fmt(points[0].x)} ${fmt(points[0].y)}`;
  let d = `M ${fmt(points[0].x)} ${fmt(points[0].y)}`;
  for (let i = 1; i < points.length - 1; i++) {
    const prev = points[i - 1];
    const cur = points[i];
    const next = points[i + 1];
    const inLen = Math.hypot(cur.x - prev.x, cur.y - prev.y);
    const outLen = Math.hypot(next.x - cur.x, next.y - cur.y);
    const r = Math.min(radius, inLen / 2, outLen / 2);
    if (r <= 0.5 || inLen < EPS || outLen < EPS) {
      d += ` L ${fmt(cur.x)} ${fmt(cur.y)}`;
      continue;
    }
    const inX = (cur.x - prev.x) / inLen;
    const inY = (cur.y - prev.y) / inLen;
    const outX = (next.x - cur.x) / outLen;
    const outY = (next.y - cur.y) / outLen;
    d += ` L ${fmt(cur.x - inX * r)} ${fmt(cur.y - inY * r)}`;
    d += ` Q ${fmt(cur.x)} ${fmt(cur.y)} ${fmt(cur.x + outX * r)} ${fmt(cur.y + outY * r)}`;
  }
  const last = points[points.length - 1];
  d += ` L ${fmt(last.x)} ${fmt(last.y)}`;
  return d;
}

export function pointAlongRoute(points: ReadonlyArray<RoutePoint>, ratio = 0.5): RoutePoint {
  if (points.length === 0) return { x: 0, y: 0 };
  if (points.length === 1) return { ...points[0] };
  let total = 0;
  for (let i = 1; i < points.length; i++) {
    total += Math.hypot(points[i].x - points[i - 1].x, points[i].y - points[i - 1].y);
  }
  let remaining = total * Math.min(1, Math.max(0, ratio));
  for (let i = 1; i < points.length; i++) {
    const a = points[i - 1];
    const b = points[i];
    const len = Math.hypot(b.x - a.x, b.y - a.y);
    if (len > 0 && remaining <= len) {
      const t = remaining / len;
      return { x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t };
    }
    remaining -= len;
  }
  return { ...points[points.length - 1] };
}

export function routeExplorationEdge(
  source: RoutePoint,
  target: RoutePoint,
  options: ExplorationRouteOptions = {},
): RoutedEdgePath {
  const obstacles = buildObstacles(source, target, options);
  const bendPenalty = options.bendPenalty ?? 36;
  let points = routeOrthogonal(source, target, obstacles, bendPenalty, true);
  if (points.length <= 2 && (Math.abs(source.x - target.x) > EPS || Math.abs(source.y - target.y) > EPS)) {
    points = routeOrthogonal(source, target, obstacles, bendPenalty, false);
  }
  return {
    points,
    path: roundedOrthogonalPath(points, options.cornerRadius ?? 10),
    label: pointAlongRoute(points, 0.78),
  };
}
