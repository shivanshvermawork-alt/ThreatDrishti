// Turn what the injected functions returned into `dom_markers` strings, in the exact format the
// backend rules and the evaluation fixtures use:
//   title=It works!                      meta[generator]=WordPress 6.4.2
//   global:jQuery.fn.jquery=3.4.1        attr:ng-version=17.0.2
//   footer=Apache Tomcat/9.0.30          h3=Apache Tomcat/9.0.30

import type { PageSnapshot } from "../page/inject";
import { LIMITS, cleanText } from "./redact";

const GLOBAL_PATH = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*){0,3}$/;
const GLOBAL_VALUE = /^[0-9A-Za-z.\-+_]{1,40}$/;

function marker(prefix: string, value: string | null | undefined): string | null {
  if (!value) return null;
  const cleaned = cleanText(value, LIMITS.domMarker).trim();
  return cleaned ? `${prefix}=${cleaned}` : null;
}

export function buildMarkers(
  snapshot: Partial<PageSnapshot> | null | undefined,
  globals: Record<string, unknown> | null | undefined,
): string[] {
  const markers: string[] = [];
  const push = (item: string | null): void => {
    if (item && !markers.includes(item) && markers.length < LIMITS.domMarkers) markers.push(item);
  };

  if (snapshot) {
    push(marker("title", snapshot.title));
    for (const generator of snapshot.metaGenerators ?? []) push(marker("meta[generator]", generator));
    push(marker("attr:ng-version", snapshot.ngVersion));
    for (const footer of snapshot.footers ?? []) push(marker("footer", footer));
    for (const heading of snapshot.headings ?? []) push(marker("h3", heading));
  }
  if (globals) {
    for (const [path, value] of Object.entries(globals)) {
      if (!GLOBAL_PATH.test(path) || typeof value !== "string" || !GLOBAL_VALUE.test(value)) continue;
      push(`global:${path}=${value}`);
    }
  }
  return markers;
}
