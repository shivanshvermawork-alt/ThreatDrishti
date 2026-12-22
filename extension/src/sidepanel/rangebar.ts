// Geometry of the version-vs-range bar. The backend decides the ranges (from the matched NVD rule);
// this only turns them into positions. The bar is schematic, not to scale.

export interface BarRange {
  exact: boolean;
  lower: string | null;
  lower_inclusive: boolean;
  upper: string | null;
  upper_inclusive: boolean;
  position: number | null; // 0..1 inside the range when it could be computed
  text: string;
}

export interface RangeBarData {
  observed: string;
  ranges: BarRange[];
  text: string;
  schematic?: string;
}

export interface BarGeometry {
  leftPct: number; // start of the affected zone
  widthPct: number;
  markerPct: number; // where the observed version sits on the whole track
  openStart: boolean;
  openEnd: boolean;
  lowerLabel: string;
  upperLabel: string;
  text: string;
}

const ZONE_LEFT = 28;
const ZONE_RIGHT = 72;

function boundLabel(version: string | null, inclusive: boolean, open: string): string {
  if (version === null) return open;
  return `${inclusive ? "≥" : ">"} ${version}`;
}

function upperBoundLabel(version: string | null, inclusive: boolean, open: string): string {
  if (version === null) return open;
  return `${inclusive ? "≤" : "<"} ${version}`;
}

/** One geometry per matched range; the observed marker is always inside its affected zone. */
export function barGeometry(bar: RangeBarData | null | undefined): BarGeometry[] {
  if (!bar) return [];
  return bar.ranges.map((range) => {
    if (range.exact) {
      return {
        leftPct: 44,
        widthPct: 12,
        markerPct: 50,
        openStart: false,
        openEnd: false,
        lowerLabel: `= ${range.lower ?? "?"}`,
        upperLabel: "",
        text: range.text,
      };
    }
    const openStart = range.lower === null;
    const openEnd = range.upper === null;
    const left = openStart ? 0 : ZONE_LEFT;
    const right = openEnd ? 100 : ZONE_RIGHT;
    const position = range.position === null ? 0.5 : Math.min(1, Math.max(0, range.position));
    return {
      leftPct: left,
      widthPct: right - left,
      markerPct: left + position * (right - left),
      openStart,
      openEnd,
      lowerLabel: boundLabel(range.lower, range.lower_inclusive, "no lower bound"),
      upperLabel: upperBoundLabel(range.upper, range.upper_inclusive, "no upper limit"),
      text: range.text,
    };
  });
}
