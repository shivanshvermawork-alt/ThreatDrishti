// Functions injected into the inspected page with chrome.scripting.executeScript({ func }).
//
// Chrome serialises an injected function with toString(), so each function below must be COMPLETELY
// self-contained: no imports, no module-level helpers, no closures. tests/inject.test.ts evaluates
// their source text in an empty VM context to prove it.
//
// They only READ. They never write to the DOM, never add listeners, never touch storage or cookies,
// and never call page functions: global lookups use property descriptors so a page-defined getter
// is skipped instead of being run. What they return is untrusted page data; the service worker
// validates and caps it (shared/markers.ts) and the backend sanitises it again.

export interface PageSnapshot {
  title: string;
  metaGenerators: string[];
  ngVersion: string | null;
  footers: string[];
  headings: string[];
}

/** DOM facts for fingerprinting. Runs in the extension's isolated world. */
export function readDomSnapshot(doc: Document = document): PageSnapshot {
  const text = (node: Element | null | undefined): string =>
    ((node && node.textContent) || "").replace(/\s+/g, " ").trim().slice(0, 160);
  const snapshot: PageSnapshot = {
    title: "",
    metaGenerators: [],
    ngVersion: null,
    footers: [],
    headings: [],
  };
  try {
    snapshot.title = (doc.title || "").slice(0, 160);
    const metas = doc.querySelectorAll('meta[name="generator" i]');
    for (let i = 0; i < metas.length && i < 5; i += 1) {
      const content = metas[i]?.getAttribute("content");
      if (content) snapshot.metaGenerators.push(content.slice(0, 120));
    }
    const ng = doc.querySelector("[ng-version]");
    snapshot.ngVersion = ng ? (ng.getAttribute("ng-version") || "").slice(0, 40) || null : null;
    const footers = doc.querySelectorAll("footer, #footer, .footer, .page-footer");
    for (let i = 0; i < footers.length && snapshot.footers.length < 3; i += 1) {
      const value = text(footers[i]);
      if (value) snapshot.footers.push(value);
    }
    const headings = doc.querySelectorAll("h1, h3");
    for (let i = 0; i < headings.length && snapshot.headings.length < 4; i += 1) {
      const value = text(headings[i]);
      if (value) snapshot.headings.push(value);
    }
  } catch {
    // a hostile page can break DOM APIs; return what we have
  }
  return snapshot;
}

/**
 * Version strings of a fixed list of well-known libraries. Runs in the page's own (MAIN) world,
 * because an isolated world cannot see page globals. Keys look like "jQuery.fn.jquery".
 */
export function readPageGlobals(root: unknown = globalThis): Record<string, string> {
  const paths = [
    "jQuery.fn.jquery",
    "jQuery.ui.version",
    "bootstrap.Tooltip.VERSION",
    "bootstrap.version",
    "angular.version.full",
    "React.version",
    "Vue.version",
    "_.VERSION",
  ];
  const found: Record<string, string> = {};
  for (const path of paths) {
    try {
      let current: unknown = root;
      for (const part of path.split(".")) {
        if (current === null || (typeof current !== "object" && typeof current !== "function")) {
          current = undefined;
          break;
        }
        const descriptor = Object.getOwnPropertyDescriptor(current as object, part);
        // data properties only: never run a getter the page defined
        current = descriptor && "value" in descriptor ? descriptor.value : undefined;
      }
      if (typeof current === "string" && /^[0-9A-Za-z.\-+_]{1,40}$/.test(current)) {
        found[path] = current;
      }
    } catch {
      // ignore: a proxy or frozen object that throws
    }
  }
  return found;
}
