// First-run setup wizard: pure state logic. The wizard only guides; it never skips a guard (pairing,
// scope, human approval all still happen exactly as before).

export type StepId = "connect" | "scope" | "open" | "review";
export type StepStatus = "done" | "current" | "todo";

export interface WizardInput {
  paired: boolean; // a token (device or pairing) is stored
  connected: boolean; // WebSocket handshake finished
  scopeCount: number;
  pageSeen: boolean; // telemetry was sent or an agent run started
  cardCount: number;
  decidedCount: number;
  dismissed: boolean;
}

export interface WizardStep {
  id: StepId;
  title: string;
  hint: string;
  status: StepStatus;
}

export interface WizardState {
  steps: WizardStep[];
  current: StepId | null;
  doneCount: number;
  complete: boolean;
  visible: boolean;
}

const DEFS: Array<{ id: StepId; title: string; hint: string }> = [
  { id: "connect", title: "Connect", hint: "Enter the pairing code shown by start.ps1 (or at http://localhost:8000/pair)." },
  { id: "scope", title: "Add a site", hint: "Type a site you are allowed to inspect, such as example.com. Chrome will ask for access to that site only." },
  { id: "open", title: "Open the page", hint: "Open the site in a tab (or reload it). The panel reads what your browser already received." },
  { id: "review", title: "Review a finding", hint: "Open the Review tab, read a card and approve or reject it. Nothing is reported until you decide." },
];

export function wizardState(input: WizardInput): WizardState {
  const done: Record<StepId, boolean> = {
    connect: input.paired && input.connected,
    scope: input.scopeCount > 0,
    open: input.pageSeen || input.cardCount > 0,
    review: input.decidedCount > 0,
  };
  let currentAssigned = false;
  const steps = DEFS.map((def): WizardStep => {
    // a later step is never "done" while an earlier one is not (you cannot review without a connection)
    const earlierOpen = DEFS.slice(0, DEFS.indexOf(def)).some((d) => !done[d.id]);
    const finished = done[def.id] && !earlierOpen;
    let status: StepStatus = "todo";
    if (finished) status = "done";
    else if (!currentAssigned) {
      status = "current";
      currentAssigned = true;
    }
    return { ...def, status };
  });
  const doneCount = steps.filter((s) => s.status === "done").length;
  const complete = doneCount === steps.length;
  return {
    steps,
    current: steps.find((s) => s.status === "current")?.id ?? null,
    doneCount,
    complete,
    visible: !input.dismissed && !complete,
  };
}

export type ErrorKind =
  | "backend_down"
  | "not_paired"
  | "wrong_code"
  | "expired_code"
  | "used_code"
  | "locked"
  | "rate_limited"
  | "scope_refused"
  | "permission_denied"
  | "unknown";

/** Plain-language messages for the things that go wrong in the first minute. */
export function friendlyError(kind: ErrorKind, detail?: string): string {
  switch (kind) {
    case "backend_down":
      return "The backend isn't running. Start it with start.ps1, then try again.";
    case "not_paired":
      return "This browser isn't paired with the backend yet. Enter the pairing code to connect.";
    case "wrong_code":
      return "That code isn't right. Check it against the one shown by start.ps1 and try again.";
    case "expired_code":
      return "That code has expired. Open http://localhost:8000/pair for a new one.";
    case "used_code":
      return "That code was already used. Open http://localhost:8000/pair for a new one.";
    case "locked":
      return "Too many wrong tries, so pairing is locked for a few minutes. Wait, then open the /pair page for a new code.";
    case "rate_limited":
      return "Too many attempts in a short time. Wait a minute and try again.";
    case "scope_refused":
      return detail ? `That site can't be added: ${detail}` : "That site can't be added.";
    case "permission_denied":
      return "Chrome did not give the extension access to that site, so it was not added.";
    default:
      return detail ? `Something went wrong: ${detail}` : "Something went wrong. Try again.";
  }
}

const REASONS: Record<string, ErrorKind> = {
  wrong: "wrong_code",
  expired: "expired_code",
  used: "used_code",
  no_code: "expired_code",
  locked: "locked",
  rate_limited: "rate_limited",
};

export function errorKindForPairing(status: number, reason: string | undefined): ErrorKind {
  if (status === 0) return "backend_down";
  return (reason && REASONS[reason]) || "unknown";
}

/** Accepts "abcd-2345", "ABCD 2345" and the like; returns the 8 characters or null. */
export function normalizeCode(input: string): string | null {
  const code = input.toUpperCase().replace(/[^A-Z0-9]/g, "");
  return /^[A-HJ-NP-Z2-9]{8}$/.test(code) ? code : null;
}
