/**
 * Layout for dependency graphs: layers from left to right, or top to bottom, so that
 * every edge points the same way, ordered to keep connected packages close.
 * Deterministic and free of React, so it can be run on its own.
 */
export interface Link {
  source: string;
  target: string;
}

export interface Point {
  x: number;
  y: number;
}

export const NODE_WIDTH = 188;
export const NODE_HEIGHT = 46;
const LANE = 26; // room kept free for an edge that passes a layer
/** Distance between layers, and between neighbours in one layer. */
const ACROSS = { layer: 250, row: 66 };
const DOWN = { layer: 84, row: 210 };
const SWEEPS = 12;

function neighbours(links: Link[]) {
  const parents = new Map<string, string[]>();
  const children = new Map<string, string[]>();
  for (const { source, target } of links) {
    parents.set(target, [...(parents.get(target) ?? []), source]);
    children.set(source, [...(children.get(source) ?? []), target]);
  }
  return { parents, children };
}

/** The package and everything between it and the project. */
export function ancestors(links: Link[], id: string): Set<string> {
  const { parents } = neighbours(links);
  const seen = new Set([id]);
  const queue = [id];
  for (let next = queue.pop(); next !== undefined; next = queue.pop()) {
    for (const parent of parents.get(next) ?? []) {
      if (!seen.has(parent)) {
        seen.add(parent);
        queue.push(parent);
      }
    }
  }
  return seen;
}

/** Up to `limit` shortest routes from a root to `target`, each listed root first. */
export function shortestRoutes(links: Link[], target: string, limit: number): string[][] {
  const { parents } = neighbours(links);
  const found: string[][] = [];
  const queue: string[][] = [[target]];
  // The bound keeps very dense graphs responsive; short routes are found first.
  for (let i = 0; i < queue.length && i < 20_000 && found.length < limit; i++) {
    const route = queue[i];
    const above = parents.get(route[0]) ?? [];
    if (above.length === 0) found.push(route);
    for (const parent of above) if (!route.includes(parent)) queue.push([parent, ...route]);
  }
  return found;
}

/** Layer of each node: one past its furthest parent. Edges that close a cycle are ignored. */
function layers(ids: string[], links: Link[]) {
  const { parents } = neighbours(links);
  const layer = new Map<string, number>();
  const open = new Set<string>();
  const visit = (id: string): number => {
    const known = layer.get(id);
    if (known !== undefined) return known;
    open.add(id);
    let value = 0;
    for (const parent of parents.get(id) ?? []) if (!open.has(parent)) value = Math.max(value, visit(parent) + 1);
    open.delete(id);
    layer.set(id, value);
    return value;
  };
  ids.forEach(visit);
  return layer;
}

/**
 * Positions for the nodes, and for each edge that skips layers the points where it enters
 * them. `lanes` reserves room for those edges so they never run behind a package; it is
 * meant for small graphs, as it makes large ones very tall. `down` runs from top to bottom,
 * which keeps a few long routes readable in a panel.
 */
export function layoutGraph(ids: string[], links: Link[], { lanes = false, down = false } = {}) {
  const gap = down ? DOWN : ACROSS;
  const layer = layers(ids, links);
  const columns: { id: string; height: number }[][] = [];
  const y = new Map<string, number>();
  const segments: Link[] = [];
  const via = new Map<string, string[]>();
  const add = (column: number, id: string, height: number) => {
    const items = (columns[column] ??= []);
    y.set(id, items.length * gap.row);
    items.push({ id, height });
  };

  for (const id of ids) add(layer.get(id) ?? 0, id, gap.row);
  for (const link of links) {
    const from = layer.get(link.source) ?? 0;
    const to = layer.get(link.target) ?? 0;
    const key = `${link.source}-${link.target}`;
    let previous = link.source;
    if (lanes) {
      for (let column = from + 1; column < to; column++) {
        const id = `${key}:${column}`;
        add(column, id, LANE);
        via.set(key, [...(via.get(key) ?? []), id]);
        segments.push({ source: previous, target: id });
        previous = id;
      }
    }
    segments.push({ source: previous, target: link.target });
  }

  const { parents, children } = neighbours(segments);
  for (let sweep = 0; sweep < SWEEPS; sweep++) {
    const forward = sweep % 2 === 0;
    for (const items of forward ? columns : [...columns].reverse()) {
      if (!items) continue;
      const wanted = new Map(
        items.map(({ id }) => {
          const near = (forward ? parents : children).get(id) ?? [];
          return [id, near.length ? near.reduce((sum, n) => sum + (y.get(n) ?? 0), 0) / near.length : (y.get(id) ?? 0)];
        }),
      );
      items.sort((a, b) => (wanted.get(a.id) ?? 0) - (wanted.get(b.id) ?? 0));
      let shift = 0;
      let last: { at: number; height: number } | null = null;
      for (const { id, height } of items) {
        const want = wanted.get(id) ?? 0;
        const at: number = last ? Math.max(want, last.at + (last.height + height) / 2) : want;
        y.set(id, at);
        shift += want - at;
        last = { at, height };
      }
      for (const { id } of items) y.set(id, (y.get(id) ?? 0) + shift / items.length);
    }
  }

  const nodes = new Map<string, Point>(
    ids.map((id) => {
      const along = (layer.get(id) ?? 0) * gap.layer;
      const across = y.get(id) ?? 0;
      return [id, down ? { x: across - NODE_WIDTH / 2, y: along } : { x: along, y: across - NODE_HEIGHT / 2 }];
    }),
  );
  const waypoints = new Map<string, Point[]>();
  for (const [key, points] of via) {
    waypoints.set(
      key,
      points.map((id) => {
        const along = Number(id.slice(id.lastIndexOf(":") + 1)) * gap.layer;
        const across = y.get(id) ?? 0;
        return down ? { x: across, y: along } : { x: along, y: across };
      }),
    );
  }
  return { nodes, waypoints, layers: columns.length };
}

/** A smooth line from one package to the next, straight where it passes a layer. */
export function edgePath(from: Point, to: Point, waypoints: Point[], down = false): string {
  let at = from;
  let path = `M${from.x} ${from.y}`;
  const curve = (end: Point) => {
    if (down) {
      const bend = Math.max(12, (end.y - at.y) / 2);
      path += `C${at.x} ${at.y + bend} ${end.x} ${end.y - bend} ${end.x} ${end.y}`;
    } else {
      const bend = Math.max(24, (end.x - at.x) / 2);
      path += `C${at.x + bend} ${at.y} ${end.x - bend} ${end.y} ${end.x} ${end.y}`;
    }
    at = end;
  };
  for (const point of waypoints) {
    curve(point);
    at = down ? { x: point.x, y: point.y + NODE_HEIGHT } : { x: point.x + NODE_WIDTH, y: point.y };
    path += `L${at.x} ${at.y}`;
  }
  curve(to);
  return path;
}
