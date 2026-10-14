import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  ARMED,
  KillSwitch,
  parseHaltState,
  type HaltState,
  type StateStore,
} from "../src/shared/killswitch";

class MemoryStore implements StateStore {
  value: unknown;
  writes: HaltState[] = [];
  failRead = false;
  failWrite = false;
  async read(): Promise<unknown> {
    if (this.failRead) throw new Error("storage unavailable");
    return this.value;
  }
  async write(state: HaltState): Promise<void> {
    if (this.failWrite) throw new Error("quota");
    this.writes.push(state);
    this.value = state;
  }
}

const clock = () => new Date("2026-10-14T10:00:00.000Z");

describe("kill switch state logic", () => {
  it("fails closed until the persisted state has been read", async () => {
    const ks = new KillSwitch(new MemoryStore(), clock);
    assert.equal(ks.isHalted(), true);
    assert.equal(ks.isLoaded, false);
    await ks.load();
    assert.equal(ks.isHalted(), false);
    assert.equal(ks.isLoaded, true);
  });

  it("fails closed when storage cannot be read", async () => {
    const store = new MemoryStore();
    store.failRead = true;
    const ks = new KillSwitch(store, clock);
    await ks.load();
    assert.equal(ks.isHalted(), true);
    assert.equal(ks.isLoaded, false);
  });

  it("halt() stops everything now and persists the state", async () => {
    const store = new MemoryStore();
    const ks = new KillSwitch(store, clock);
    await ks.load();
    const seen: boolean[] = [];
    ks.subscribe((s) => seen.push(s.halted));
    const state = await ks.halt("pressed in test");
    assert.equal(ks.isHalted(), true);
    assert.deepEqual(state, {
      halted: true,
      at: "2026-10-14T10:00:00.000Z",
      reason: "pressed in test",
    });
    assert.deepEqual(store.writes, [state]);
    assert.deepEqual(seen, [true]);
  });

  it("is halted in memory before the write finishes", async () => {
    const store = new MemoryStore();
    let release: () => void = () => undefined;
    store.write = (state) =>
      new Promise((resolve) => {
        release = () => {
          store.value = state;
          resolve();
        };
      });
    const ks = new KillSwitch(store, clock);
    await ks.load();
    const pending = ks.halt();
    assert.equal(ks.isHalted(), true, "nothing may be captured while the write is pending");
    release();
    await pending;
  });

  it("stays halted and still notifies when persisting fails", async () => {
    const store = new MemoryStore();
    const ks = new KillSwitch(store, clock);
    await ks.load();
    const seen: boolean[] = [];
    ks.subscribe((s) => seen.push(s.halted));
    store.failWrite = true;
    await assert.rejects(ks.halt());
    assert.equal(ks.isHalted(), true);
    assert.deepEqual(seen, [true]);
  });

  it("survives a service-worker restart: a new instance on the same store is halted", async () => {
    const store = new MemoryStore();
    const first = new KillSwitch(store, clock);
    await first.load();
    await first.halt("before restart");
    const afterRestart = new KillSwitch(store, clock);
    assert.equal(afterRestart.isHalted(), true, "halted before load");
    await afterRestart.load();
    assert.equal(afterRestart.isHalted(), true, "still halted after load");
    assert.equal(afterRestart.snapshot().reason, "before restart");
  });

  it("only rearm() clears a halt", async () => {
    const store = new MemoryStore();
    const ks = new KillSwitch(store, clock);
    await ks.load();
    await ks.halt();
    await ks.load(); // reading again does not re-arm
    assert.equal(ks.isHalted(), true);
    await ks.rearm();
    assert.equal(ks.isHalted(), false);
    assert.deepEqual(store.value, ARMED);
    const restarted = new KillSwitch(store, clock);
    await restarted.load();
    assert.equal(restarted.isHalted(), false);
  });

  it("follows changes made in another extension context", async () => {
    const ks = new KillSwitch(new MemoryStore(), clock);
    await ks.load();
    const seen: boolean[] = [];
    ks.subscribe((s) => seen.push(s.halted));
    ks.applyExternal({ halted: true, at: "2026-10-14T10:01:00.000Z", reason: "panel" });
    assert.equal(ks.isHalted(), true);
    ks.applyExternal({ halted: false });
    assert.equal(ks.isHalted(), false);
    ks.applyExternal({ halted: false }); // no change, no notification
    assert.deepEqual(seen, [true, false]);
  });

  it("a throwing listener does not stop the others", async () => {
    const ks = new KillSwitch(new MemoryStore(), clock);
    await ks.load();
    let called = false;
    ks.subscribe(() => {
      throw new Error("boom");
    });
    ks.subscribe(() => {
      called = true;
    });
    await ks.halt();
    assert.equal(called, true);
  });

  it("parses stored garbage as armed only when it is clearly not halted", () => {
    assert.equal(parseHaltState(undefined).halted, false);
    assert.equal(parseHaltState("halted").halted, false);
    assert.equal(parseHaltState({ halted: "yes" }).halted, false);
    assert.equal(parseHaltState({ halted: true }).halted, true);
    assert.equal(parseHaltState({ halted: true, reason: "x".repeat(500) }).reason?.length, 200);
  });
});
