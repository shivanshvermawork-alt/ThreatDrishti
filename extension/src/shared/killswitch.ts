// Kill-switch state. Pure logic over an injected store, so it is unit-tested without Chrome.
//
// Rules:
//  * FAIL CLOSED: until the persisted state has been read, `isHalted()` is true.
//  * HALTED PERSISTS: the state lives in chrome.storage.local, so a service-worker restart, a
//    closed side panel or a browser restart cannot silently re-arm capture. Only `rearm()` does.
//  * `halt()` writes the state first and notifies listeners second, so a crash between the two
//    still leaves the switch halted.

export interface HaltState {
  halted: boolean;
  at: string | null;
  reason: string | null;
}

export const ARMED: HaltState = { halted: false, at: null, reason: null };
export const KILL_SWITCH_KEY = "killSwitch";

export interface StateStore {
  read(): Promise<unknown>;
  write(state: HaltState): Promise<void>;
}

export type HaltListener = (state: HaltState) => void;

export function parseHaltState(raw: unknown): HaltState {
  if (typeof raw !== "object" || raw === null) return { ...ARMED };
  const r = raw as Record<string, unknown>;
  if (r.halted !== true) return { ...ARMED };
  return {
    halted: true,
    at: typeof r.at === "string" ? r.at : null,
    reason: typeof r.reason === "string" ? r.reason.slice(0, 200) : null,
  };
}

export class KillSwitch {
  private state: HaltState = { halted: true, at: null, reason: "not loaded yet" };
  private loaded = false;
  private readonly listeners = new Set<HaltListener>();

  constructor(
    private readonly store: StateStore,
    private readonly clock: () => Date = () => new Date(),
  ) {}

  get isLoaded(): boolean {
    return this.loaded;
  }

  isHalted(): boolean {
    return this.state.halted;
  }

  snapshot(): HaltState {
    return { ...this.state };
  }

  /** Read the persisted state. A storage error leaves the switch halted (fail closed). */
  async load(): Promise<HaltState> {
    try {
      this.apply(parseHaltState(await this.store.read()));
      this.loaded = true;
    } catch {
      this.loaded = false;
      this.apply({ halted: true, at: null, reason: "state could not be read" });
    }
    return this.snapshot();
  }

  async halt(reason = "kill switch pressed"): Promise<HaltState> {
    const next: HaltState = { halted: true, at: this.clock().toISOString(), reason };
    this.state = next; // in-memory first: nothing may be captured while the write is pending
    this.loaded = true;
    try {
      await this.store.write(next);
    } finally {
      this.notify(); // even if persisting failed: stop everything now, report the error to the caller
    }
    return this.snapshot();
  }

  async rearm(): Promise<HaltState> {
    await this.store.write({ ...ARMED });
    this.loaded = true;
    this.apply({ ...ARMED });
    return this.snapshot();
  }

  /** A change made in another extension context (service worker <-> side panel). */
  applyExternal(raw: unknown): void {
    this.loaded = true;
    this.apply(parseHaltState(raw));
  }

  subscribe(listener: HaltListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private apply(next: HaltState): void {
    const changed =
      next.halted !== this.state.halted || next.at !== this.state.at || next.reason !== this.state.reason;
    this.state = next;
    if (changed) this.notify();
  }

  private notify(): void {
    for (const listener of [...this.listeners]) {
      try {
        listener(this.snapshot());
      } catch {
        // one broken listener must not stop the others from halting
      }
    }
  }
}

/** chrome.storage.local-backed store (browser only). */
export function chromeStateStore(): StateStore {
  return {
    async read() {
      const stored = await chrome.storage.local.get(KILL_SWITCH_KEY);
      return stored[KILL_SWITCH_KEY];
    },
    async write(state) {
      await chrome.storage.local.set({ [KILL_SWITCH_KEY]: state });
    },
  };
}
