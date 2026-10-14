import assert from "node:assert/strict";
import { describe, it } from "node:test";
import vm from "node:vm";

import { buildMarkers } from "../src/shared/markers";
import { readDomSnapshot, readPageGlobals } from "../src/page/inject";

// Chrome serialises an injected function with toString(). Evaluating that text in an EMPTY VM
// context proves the function does not reference anything outside itself.
function runSerialised<T>(fn: (...args: never[]) => T, sandbox: Record<string, unknown> = {}): T {
  const context = vm.createContext(sandbox);
  return vm.runInContext(`(${fn.toString()})()`, context) as T;
}

// Objects created inside a vm context have another realm's prototypes; compare them as plain JSON.
function plain<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function fakeElement(text: string, attrs: Record<string, string> = {}) {
  return {
    textContent: text,
    getAttribute: (name: string) => attrs[name] ?? null,
  };
}

function fakeDocument(parts: {
  title?: string;
  generators?: string[];
  ng?: string;
  footers?: string[];
  headings?: string[];
}) {
  return {
    title: parts.title ?? "",
    querySelectorAll(selector: string) {
      if (selector.startsWith("meta[")) {
        return (parts.generators ?? []).map((content) => fakeElement("", { content }));
      }
      if (selector.startsWith("footer")) return (parts.footers ?? []).map((t) => fakeElement(t));
      if (selector.startsWith("h1")) return (parts.headings ?? []).map((t) => fakeElement(t));
      return [];
    },
    querySelector(selector: string) {
      return selector === "[ng-version]" && parts.ng ? fakeElement("", { "ng-version": parts.ng }) : null;
    },
  } as unknown as Document;
}

describe("injected functions are self-contained", () => {
  it("readPageGlobals runs from its source text alone", () => {
    const sandbox = { jQuery: { fn: { jquery: "3.4.1" } } };
    const result = vm.runInContext(
      `(${readPageGlobals.toString()})(globalThis)`,
      vm.createContext(sandbox),
    ) as Record<string, string>;
    assert.deepEqual(plain(result), { "jQuery.fn.jquery": "3.4.1" });
  });

  it("readDomSnapshot runs from its source text alone", () => {
    const sandbox = {
      document: fakeDocument({ title: "It works!", generators: ["WordPress 6.4.2"] }),
    };
    const snapshot = runSerialised(readDomSnapshot as () => ReturnType<typeof readDomSnapshot>, sandbox);
    assert.equal(snapshot.title, "It works!");
    assert.deepEqual(plain(snapshot.metaGenerators), ["WordPress 6.4.2"]);
  });
});

describe("readPageGlobals", () => {
  it("reads only the fixed list of library versions", () => {
    const root = {
      jQuery: { fn: { jquery: "3.4.1" }, ui: { version: "1.12.1" } },
      bootstrap: { Tooltip: { VERSION: "3.3.7" } },
      angular: { version: { full: "1.8.2" } },
      React: { version: "18.2.0" },
      Vue: { version: "3.3.4" },
      _: { VERSION: "4.17.21" },
      secretToken: "should-not-be-read",
      document: { cookie: "sid=abc" },
    };
    const found = readPageGlobals(root);
    assert.deepEqual(found, {
      "jQuery.fn.jquery": "3.4.1",
      "jQuery.ui.version": "1.12.1",
      "bootstrap.Tooltip.VERSION": "3.3.7",
      "angular.version.full": "1.8.2",
      "React.version": "18.2.0",
      "Vue.version": "3.3.4",
      "_.VERSION": "4.17.21",
    });
    assert.ok(!JSON.stringify(found).includes("should-not-be-read"));
  });

  it("never runs a getter defined by the page", () => {
    let ran = false;
    const root = {
      jQuery: {
        fn: {
          get jquery() {
            ran = true;
            return "9.9.9";
          },
        },
      },
    };
    assert.deepEqual(readPageGlobals(root), {});
    assert.equal(ran, false);
  });

  it("ignores values that are not version-looking strings and hostile objects", () => {
    const hostile = new Proxy(
      {},
      {
        getOwnPropertyDescriptor() {
          throw new Error("trap");
        },
      },
    );
    const root = {
      jQuery: { fn: { jquery: "<script>alert(1)</script>" } },
      React: { version: 18 },
      Vue: hostile,
    };
    assert.deepEqual(readPageGlobals(root), {});
    assert.deepEqual(readPageGlobals(null), {});
  });
});

describe("readDomSnapshot", () => {
  it("collects title, generator, ng-version, footers and headings", () => {
    const doc = fakeDocument({
      title: "Welcome",
      generators: ["WordPress 6.4.2", "Other 1.0"],
      ng: "17.0.2",
      footers: ["  Powered by   Apache Tomcat/9.0.30  "],
      headings: ["Apache Tomcat/9.0.30"],
    });
    const snapshot = readDomSnapshot(doc);
    assert.equal(snapshot.title, "Welcome");
    assert.deepEqual(snapshot.metaGenerators, ["WordPress 6.4.2", "Other 1.0"]);
    assert.equal(snapshot.ngVersion, "17.0.2");
    assert.deepEqual(snapshot.footers, ["Powered by Apache Tomcat/9.0.30"]);
    assert.deepEqual(buildMarkers(snapshot, {}).slice(-1), ["h3=Apache Tomcat/9.0.30"]);
  });

  it("survives a page that breaks DOM APIs", () => {
    const broken = {
      get title(): string {
        throw new Error("no title for you");
      },
    } as unknown as Document;
    const snapshot = readDomSnapshot(broken);
    assert.deepEqual(snapshot.metaGenerators, []);
  });

  it("does not write to the page: it only calls read methods", () => {
    const calls: string[] = [];
    const doc = new Proxy(fakeDocument({ title: "x" }), {
      get(target, prop, receiver) {
        calls.push(String(prop));
        return Reflect.get(target, prop, receiver);
      },
      set() {
        throw new Error("write attempted");
      },
    });
    readDomSnapshot(doc);
    assert.ok(calls.every((c) => ["title", "querySelectorAll", "querySelector"].includes(c)), calls.join());
  });
});

describe("buildMarkers validation", () => {
  it("drops odd global paths and values", () => {
    const markers = buildMarkers(null, {
      "jQuery.fn.jquery": "3.4.1",
      "a b": "1.0.0",
      "x.y": "<img src=x>",
      "z.v": 12,
      "../../etc": "1.0",
    });
    assert.deepEqual(markers, ["global:jQuery.fn.jquery=3.4.1"]);
  });

  it("de-duplicates and caps", () => {
    const markers = buildMarkers(
      { title: "t", metaGenerators: Array(5).fill("WordPress 6.4.2"), footers: [], headings: [] },
      {},
    );
    assert.deepEqual(markers, ["title=t", "meta[generator]=WordPress 6.4.2"]);
  });
});
