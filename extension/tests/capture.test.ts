import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";

import {
  CaptureController,
  type HeadersEvent,
  type ListenerPort,
  type RequestEvent,
} from "../src/capture/capture";
import type { TelemetryPayload } from "../src/shared/telemetry";

class FakePort implements ListenerPort {
  handlers: { onHeaders(e: HeadersEvent): void; onRequest(e: RequestEvent): void } | null = null;
  attachCalls = 0;
  detachCalls = 0;
  attach(handlers: NonNullable<FakePort["handlers"]>): void {
    this.handlers = handlers;
    this.attachCalls += 1;
  }
  detach(): void {
    this.handlers = null;
    this.detachCalls += 1;
  }
  headers(e: Partial<HeadersEvent> & { url: string }): void {
    this.handlers?.onHeaders({ tabId: 1, type: "main_frame", statusCode: 200, ...e });
  }
  script(e: Partial<RequestEvent> & { url: string }): void {
    this.handlers?.onRequest({ tabId: 1, type: "script", ...e });
  }
}

const SCOPE = ["example.com", "*.staging.example.org"];
const COOKIE_VALUE = "very-secret-cookie-value";

let port: FakePort;
let emitted: TelemetryPayload[];
let controller: CaptureController;

beforeEach(() => {
  port = new FakePort();
  emitted = [];
  controller = new CaptureController(port, {
    emit: (t) => {
      emitted.push(t);
      return false; // no panel open: stays buffered
    },
    now: () => new Date("2026-10-14T09:30:00.000Z"),
  });
});

function loadInScopePage(tabId = 1): void {
  port.headers({
    tabId,
    url: "https://www.example.com/",
    ip: "93.184.216.34",
    responseHeaders: [
      { name: "Server", value: "nginx/1.20.0" },
      { name: "Set-Cookie", value: `sid=${COOKIE_VALUE}; Path=/` },
    ],
  });
  port.script({ tabId, url: "https://code.jquery.com/jquery-3.4.1.min.js?token=zzz" });
  port.script({ tabId, url: "https://www.example.com/app.js" });
}

describe("capture is limited to the user's scope", () => {
  it("captures an in-scope page and redacts it", () => {
    controller.arm(SCOPE);
    loadInScopePage();
    const telemetry = controller.pageRead(1, "https://www.example.com/", { title: "Home" }, {
      "jQuery.fn.jquery": "3.4.1",
    });
    assert.ok(telemetry);
    assert.equal(telemetry.url, "https://www.example.com/");
    assert.equal(telemetry.remote_ip, "93.184.216.34");
    assert.deepEqual(telemetry.headers, { server: "nginx/1.20.0" });
    assert.deepEqual(telemetry.cookie_names, ["sid"]);
    assert.deepEqual(telemetry.script_urls, [
      "https://code.jquery.com/jquery-3.4.1.min.js",
      "https://www.example.com/app.js",
    ]);
    assert.deepEqual(telemetry.dom_markers, ["title=Home", "global:jQuery.fn.jquery=3.4.1"]);
    assert.ok(!JSON.stringify(telemetry).includes(COOKIE_VALUE));
    assert.equal(emitted.length, 1);
  });

  it("ignores out-of-scope pages: nothing is stored, nothing is emitted", () => {
    controller.arm(SCOPE);
    port.headers({ url: "https://evil.test/", responseHeaders: [{ name: "Server", value: "x" }] });
    port.script({ url: "https://evil.test/a.js" });
    assert.equal(controller.openRecords, 0);
    assert.equal(controller.pageRead(1, "https://evil.test/", { title: "t" }, null), null);
    assert.equal(controller.finishWithoutPage(1), null);
    assert.equal(controller.bufferedCount, 0);
    assert.equal(emitted.length, 0);
  });

  it("matches whole labels only", () => {
    controller.arm(SCOPE);
    for (const url of [
      "https://evil-example.com/",
      "https://example.com.evil.io/",
      "https://staging.example.org/",
    ]) {
      port.headers({ url });
    }
    assert.equal(controller.openRecords, 0);
  });

  it("ignores script URLs of tabs that are not in scope or not in a main_frame record", () => {
    controller.arm(SCOPE);
    port.script({ tabId: 5, url: "https://cdn.test/a.js" });
    port.headers({ tabId: 2, url: "https://evil.test/" });
    port.script({ tabId: 2, url: "https://cdn.test/b.js" });
    assert.equal(controller.openRecords, 0);
  });

  it("ignores requests that do not belong to a tab and non-main-frame headers", () => {
    controller.arm(SCOPE);
    port.headers({ tabId: -1, url: "https://www.example.com/" });
    port.headers({ type: "sub_frame", url: "https://www.example.com/frame" });
    assert.equal(controller.openRecords, 0);
  });

  it("a tab that navigates out of scope loses its earlier record", () => {
    controller.arm(SCOPE);
    port.headers({ url: "https://www.example.com/" });
    assert.equal(controller.openRecords, 1);
    port.headers({ url: "https://other.test/" });
    assert.equal(controller.openRecords, 0);
  });

  it("an empty scope captures nothing", () => {
    controller.arm([]);
    port.headers({ url: "https://www.example.com/" });
    assert.equal(controller.openRecords, 0);
  });

  it("narrowing the scope drops records that fell out of it", () => {
    controller.arm(SCOPE);
    port.headers({ url: "https://www.example.com/" });
    controller.setScope(["other.example.net"]);
    assert.equal(controller.openRecords, 0);
  });

  it("rejects page facts for a different host than the one whose headers were seen", () => {
    controller.arm(SCOPE);
    port.headers({ url: "https://www.example.com/" });
    assert.equal(controller.pageRead(1, "https://www.other.com/", { title: "x" }, null), null);
  });

  it("emits a page once", () => {
    controller.arm(SCOPE);
    loadInScopePage();
    assert.ok(controller.pageRead(1, "https://www.example.com/", { title: "a" }, null));
    assert.equal(controller.pageRead(1, "https://www.example.com/", { title: "a" }, null), null);
    assert.equal(emitted.length, 1);
  });
});

describe("the kill switch stops capture", () => {
  it("before arm() nothing is captured even though listeners may be attached", () => {
    controller.attachListeners();
    assert.equal(controller.listenersAttached, true);
    port.headers({ url: "https://www.example.com/" });
    assert.equal(controller.openRecords, 0);
  });

  it("halt() removes the listeners and clears every in-memory record and buffer", () => {
    controller.arm(SCOPE);
    loadInScopePage(1);
    loadInScopePage(2);
    controller.pageRead(1, "https://www.example.com/", { title: "a" }, null);
    assert.equal(controller.openRecords, 1);
    assert.equal(controller.bufferedCount, 1);

    controller.halt();

    assert.equal(port.handlers, null, "listeners were removed");
    assert.equal(port.detachCalls, 1);
    assert.equal(controller.listenersAttached, false);
    assert.equal(controller.isArmed, false);
    assert.equal(controller.openRecords, 0);
    assert.equal(controller.bufferedCount, 0);
    assert.deepEqual(controller.drainBuffered(), []);
  });

  it("after halt() late events and late page facts are ignored", () => {
    controller.arm(SCOPE);
    loadInScopePage();
    controller.halt();
    // events that were already in flight
    controller.onHeaders({ tabId: 1, type: "main_frame", url: "https://www.example.com/" });
    controller.onRequest({ tabId: 1, type: "script", url: "https://www.example.com/a.js" });
    assert.equal(controller.openRecords, 0);
    assert.equal(controller.pageRead(1, "https://www.example.com/", { title: "late" }, null), null);
    assert.equal(controller.finishWithoutPage(1), null);
    assert.equal(emitted.length, 0);
  });

  it("re-arming attaches fresh listeners and captures again", () => {
    controller.arm(SCOPE);
    controller.halt();
    port.headers({ url: "https://www.example.com/" });
    assert.equal(controller.openRecords, 0);
    controller.arm(SCOPE);
    assert.equal(port.attachCalls, 2);
    port.headers({ url: "https://www.example.com/" });
    assert.equal(controller.openRecords, 1);
  });

  it("halting twice is harmless", () => {
    controller.arm(SCOPE);
    controller.halt();
    controller.halt();
    assert.equal(controller.isArmed, false);
  });
});

describe("delivery to the side panel", () => {
  it("keeps undelivered telemetry buffered, drops delivered telemetry from the buffer", async () => {
    const delivered: TelemetryPayload[] = [];
    const ctl = new CaptureController(port, {
      emit: (t) => {
        delivered.push(t);
        return Promise.resolve(delivered.length === 1); // the first goes through, the second does not
      },
    });
    ctl.arm(SCOPE);
    for (const tabId of [1, 2]) {
      port.headers({ tabId, url: `https://www.example.com/${tabId}` });
      ctl.finishWithoutPage(tabId);
    }
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(ctl.bufferedCount, 1);
    assert.equal(ctl.drainBuffered()[0]?.url, "https://www.example.com/2");
  });

  it("caps the buffer", () => {
    const ctl = new CaptureController(port, { emit: () => false, maxBuffered: 3 });
    ctl.arm(SCOPE);
    for (let tabId = 1; tabId <= 6; tabId += 1) {
      port.headers({ tabId, url: `https://www.example.com/${tabId}` });
      ctl.finishWithoutPage(tabId);
    }
    assert.equal(ctl.bufferedCount, 3);
  });
});
