// Rendering of the six screens from AppState. Pure DOM building: no network, no storage, and every
// string from the server goes through textContent (see dom.ts).

import type { ReviewCardPayload } from "../shared/protocol";
import { clear, h, byId, timeOf, type Child } from "./dom";
import { formatCvss, formatTimestamp } from "./grouping";
import type { GroundingView } from "./grounding";
import { barGeometry } from "./rangebar";
import {
  URGENCY_LABEL,
  categoryBlurb,
  flawText,
  urgencyOf,
  type ProgramRow,
  type ReportModel,
} from "./report";
import { EPSS_EXPLAINER, KEV_EXPLAINER, riskBadges } from "./risk";
import { checkedAtText, scanProgress, type Screen, type ScanStep, type TamperTile } from "./screens";
import type { AppState, StreamItem } from "./store";
import { firstSentence, nvdText } from "./plain";

// ---------------------------------------------------------------------- chrome (headers, status)

const STATUS_LABEL: Record<AppState["conn"]["status"], string> = {
  connecting: "Connecting",
  connected: "Checking on",
  disconnected: "App not running",
  unauthorized: "Not connected",
  halted: "Checking off",
};

export function renderChrome(state: AppState, screen: Screen, backLabel: string): void {
  const app = byId("app");
  app.dataset["screen"] = screen;
  app.dataset["halted"] = String(state.halted.halted);
  for (const section of document.querySelectorAll<HTMLElement>(".screen")) {
    section.hidden = section.dataset["screen"] !== screen;
  }
  byId("bar-main").hidden = !(screen === "add" || screen === "scanning" || screen === "report");
  byId("bar-back").hidden = !(screen === "issue" || screen === "settings");
  byId("back-label").textContent = backLabel;
  const status = byId("status");
  status.dataset["state"] = state.conn.status;
  status.title = state.conn.detail;
  byId("status-label").textContent = STATUS_LABEL[state.conn.status];
}

// ---------------------------------------------------------------------- connect and add

export function renderConnectMessage(message: { text: string; tone: "bad" | "info" } | null): void {
  const el = byId("connect-msg");
  el.hidden = message === null;
  el.textContent = message?.text ?? "";
  el.dataset["tone"] = message?.tone ?? "bad";
}

export function renderAddMessage(text: string | null): void {
  const el = byId("add-msg");
  el.hidden = text === null;
  el.textContent = text ?? "";
}

// ---------------------------------------------------------------------- checking

export function renderScanning(state: AppState, steps: readonly ScanStep[]): void {
  const title = byId("scan-title");
  title.textContent = state.target ?? "your site";
  const { done, total } = scanProgress(steps);
  const bar = byId("scan-progress");
  bar.setAttribute("aria-valuenow", String(done));
  byId("scan-progress-fill").style.width = `${Math.round((done / total) * 100)}%`;
  byId("scan-count").textContent = `Step ${Math.min(done + 1, total)} of ${total}`;
  const list = byId("scan-steps");
  clear(list);
  steps.forEach((step, index) => {
    const mark =
      step.status === "active"
        ? h("span", { class: "spinner", attrs: { "aria-hidden": "true" } })
        : h("span", { class: "step-mark", text: step.status === "done" ? "\u2713" : String(index + 1), attrs: { "aria-hidden": "true" } });
    list.appendChild(
      h(
        "li",
        { class: "step", data: { status: step.status }, attrs: step.status === "active" ? { "aria-current": "step" } : {} },
        mark,
        h(
          "div",
          {},
          h("div", { class: "step-title", text: step.title }),
          h("div", { class: "step-detail", text: step.detail }),
        ),
      ),
    );
  });
}

// ---------------------------------------------------------------------- report

export interface ReportView {
  site: string | null;
  finishedAt: Date | null;
  now: Date;
  tamper: TamperTile | null;
  halted: boolean;
  /** Text for the empty state, or null when there is something to show. */
  emptyText: string | null;
  detail: boolean;
  approved: number;
}

export function renderReport(model: ReportModel, view: ReportView, onOpen: (program: ProgramRow) => void): void {
  byId("report-site").textContent = view.site ?? "your site";
  byId("report-when").textContent = checkedAtText(view.finishedAt, view.now);
  byId("report-title").textContent = model.headline;
  byId("report-lede").textContent = view.emptyText ?? model.lede;
  byId("halt-banner").hidden = !view.halted;

  const hasFlaws = model.flaws > 0;
  byId("report-bar-wrap").hidden = !hasFlaws;
  if (hasFlaws) {
    const bar = byId("urgency-bar");
    clear(bar);
    bar.setAttribute("aria-label", `${model.flaws} known flaws: ${model.now} fix now, ${model.soon} fix soon, ${model.low} low risk`);
    for (const [key, n] of [["now", model.now], ["soon", model.soon], ["low", model.low]] as const) {
      if (n === 0) continue;
      const seg = h("div", { class: `u-${key}` });
      seg.style.flex = String(n);
      bar.appendChild(seg);
    }
    const legend = byId("urgency-legend");
    clear(legend);
    legend.appendChild(h("span", {}, h("b", { class: "n-now", text: String(model.now) }), " fix now"));
    legend.appendChild(h("span", {}, h("b", { class: "n-soon", text: String(model.soon) }), " fix soon"));
    legend.appendChild(h("span", {}, h("b", { text: String(model.low) }), " low risk"));
    legend.appendChild(h("span", { class: "total", text: `${model.flaws} ${model.flaws === 1 ? "flaw" : "flaws"}` }));
  }

  const programs = byId("programs");
  programs.hidden = model.programs.length === 0;
  const rows = byId("program-rows");
  clear(rows);
  for (const program of model.programs) rows.appendChild(programRow(program, onOpen));

  byId("report-actions").hidden = model.programs.length === 0;

  const tamper = byId("tamper");
  tamper.hidden = view.tamper === null || model.programs.length === 0;
  if (view.tamper) {
    tamper.dataset["tone"] = view.tamper.tone;
    byId("tamper-title").textContent = view.tamper.title;
    byId("tamper-text").textContent = view.tamper.text;
  }
  byId("technical").hidden = !view.detail;
  (byId("export-md") as HTMLButtonElement).disabled = view.approved === 0;
  (byId("export-json") as HTMLButtonElement).disabled = view.approved === 0;
  (byId("save-pdf") as HTMLButtonElement).disabled = model.programs.length === 0;
  (byId("copy-summary") as HTMLButtonElement).disabled = model.programs.length === 0;
}

const VERDICT_TEXT = { update_now: "Update now", update: "Update", no_action: "No action" } as const;

function programRow(program: ProgramRow, onOpen: (program: ProgramRow) => void): HTMLElement {
  const clickable = program.flaws > 0;
  const found = program.version ?? "Hidden";
  const safe = program.flaws === 0 ? "n/a" : (program.safeFrom.version ?? "Unknown");
  const cells: Child[] = [
    h(
      "span",
      {},
      h("span", { class: "program-name", text: program.name }),
      h("span", { class: "program-note", text: program.note }),
    ),
    h("span", { class: "found", text: found, data: { verdict: program.verdict } }),
    h("span", { class: `safe${program.flaws === 0 || !program.safeFrom.version ? " na" : ""}`, text: safe }),
    h("span", { class: "pill", text: VERDICT_TEXT[program.verdict], data: { verdict: program.verdict } }),
  ];
  if (!clickable) return h("div", { class: "program-row" }, ...cells);
  return h(
    "button",
    {
      class: "program-row",
      type: "button",
      attrs: { "aria-label": `${program.name} ${found}: ${VERDICT_TEXT[program.verdict]}. ${program.note}. Open details.` },
      on: { click: () => onOpen(program) },
    },
    ...cells,
  );
}

// ---------------------------------------------------------------------- one program

export interface IssueView {
  detail: boolean;
  canDecide: boolean;
  busy: readonly string[];
  /** How many flaws to list before "Show N more". */
  shown: number;
}

export interface IssueHandlers {
  onDecision(card: ReviewCardPayload, decision: "approve" | "reject"): void;
  onShowAll(): void;
}

export const FLAWS_SHOWN_FIRST = 3;

export function renderIssue(program: ProgramRow, view: IssueView, handlers: IssueHandlers): void {
  byId("issue-title").textContent = program.name;
  const lede = byId("issue-lede");
  clear(lede);
  const found = program.version ?? "an unknown version";
  lede.appendChild(document.createTextNode(`${categoryBlurb(program.category)} Your site runs `));
  lede.appendChild(h("b", { class: "v-bad", text: found }));
  lede.appendChild(document.createTextNode(". "));
  const safe = program.safeFrom;
  if (safe.version) {
    const all = safe.covered === program.flaws;
    lede.appendChild(document.createTextNode("Updating to "));
    lede.appendChild(h("b", { class: "v-ok", text: `${safe.version} or later` }));
    lede.appendChild(
      document.createTextNode(all ? ` fixes all ${program.flaws} ${program.flaws === 1 ? "flaw" : "flaws"} below.` : ` fixes ${safe.covered} of the ${program.flaws} flaws below. For the rest, check the vendor's advisory.`),
    );
  } else {
    lede.appendChild(document.createTextNode("The database names no fixed version for these flaws. Check the vendor's advisory."));
  }

  renderScale(program);
  byId("issue-count").textContent = `${program.flaws}, most urgent first`;

  const host = byId("flaws");
  clear(host);
  const visible = program.cards.slice(0, view.shown);
  visible.forEach((card, index) => host.appendChild(flawArticle(card, index === 0, view, handlers)));
  const more = byId("more-flaws");
  const rest = program.cards.length - visible.length;
  more.hidden = rest <= 0;
  more.textContent = `Show ${rest} more ${rest === 1 ? "flaw" : "flaws"}`;
  more.onclick = handlers.onShowAll;
}

/** Version scale: schematic, from the range of the most urgent flaw. Words carry the meaning, colour only helps. */
function renderScale(program: ProgramRow): void {
  const host = byId("issue-scale");
  clear(host);
  const withBar = program.cards.find((c) => c.range_bar && barGeometry(c.range_bar).length > 0);
  const shape = withBar ? barGeometry(withBar.range_bar)[0] : undefined;
  if (!withBar || !shape || !program.version) {
    host.hidden = true;
    return;
  }
  host.hidden = false;
  host.setAttribute("role", "img");
  const safeText = program.safeFrom.version ? `, ${program.safeFrom.version} and later are safe from the flaws that state a fix` : "";
  host.setAttribute("aria-label", `Version scale: your ${program.version} is inside an affected range${safeText}`);
  const track = h("div", { class: "scale-track" });
  const zone = h("div", { class: "scale-zone" });
  zone.style.left = `${shape.leftPct}%`;
  zone.style.width = `${shape.widthPct}%`;
  track.appendChild(zone);
  if (program.safeFrom.version && !shape.openEnd) {
    const safe = h("div", { class: "scale-safe" });
    safe.style.left = `${shape.leftPct + shape.widthPct}%`;
    safe.style.right = "0";
    track.appendChild(safe);
  }
  const you = h("div", { class: "scale-you" }, h("span", { text: `You ${program.version}` }), h("i"));
  you.style.left = `${shape.markerPct}%`;
  track.appendChild(you);
  host.appendChild(track);
  const lower = h("span", {}, shape.lowerLabel, h("br"), h("span", { class: "bad", text: "Affected" }));
  lower.style.left = `${shape.leftPct}%`;
  host.appendChild(
    h(
      "div",
      { class: "scale-labels" },
      lower,
      program.safeFrom.version ? h("span", { class: "ok" }, program.safeFrom.version, h("br"), "Safe from here") : null,
    ),
  );
  host.appendChild(h("p", { class: "scale-note", text: "Schematic, not to scale. Shows the range for the most urgent flaw below." }));
}

function flawArticle(card: ReviewCardPayload, open: boolean, view: IssueView, handlers: IssueHandlers): HTMLElement {
  const urgency = urgencyOf(card);
  const text = flawText(card);
  const badges = riskBadges(card);
  const tags = h("div", { class: "flaw-tags" });
  if (urgency === "now") tags.appendChild(h("span", { class: "tag tag-attack", text: "Used in real attacks", title: `${card.risk_explainers?.kev ?? KEV_EXPLAINER} ${badges.kev.text}.` }));
  tags.appendChild(h("span", { class: `tag tag-${urgency}`, text: URGENCY_LABEL[urgency] }));

  const cve = text.cve
    ? h("a", { text: text.cve, href: `https://nvd.nist.gov/vuln/detail/${text.cve}`, target: "_blank", rel: "noopener noreferrer", title: "Open the NIST record" })
    : h("span", { text: card.title });

  const tech = h("div", { class: "tech" });
  const full = nvdText(card);
  const lead = firstSentence(full, 150);
  const description = lead && full.startsWith(lead) ? full.slice(lead.length).trim() : full;
  if (description) tech.appendChild(h("p", { text: description.length > 700 ? `${description.slice(0, 699).trimEnd()}…` : description }));
  const facts: string[] = [];
  if (card.risk?.kev?.status === "listed") facts.push(`${badges.kev.label}. ${badges.kev.text}.`);
  if (card.nvd_data_as_of) facts.push(`NIST data from ${formatTimestamp(card.nvd_data_as_of)}.`);
  if (card.fixed_in?.text) facts.push(`Fix: ${card.fixed_in.text}.`);
  if (facts.length) tech.appendChild(h("p", { text: facts.join(" ") }));
  if (view.detail) {
    const rows: string[] = [`CVSS ${formatCvss(card.cvss_v3_score)}${card.cvss_v3_vector ? ` (${card.cvss_v3_vector})` : ""}.`, `${badges.epss.label}. ${card.risk_explainers?.epss ?? EPSS_EXPLAINER}`];
    if (card.matched_rule) rows.push(`Matched rule: ${card.matched_rule.summary}`);
    rows.push(`Confidence ${Math.round(card.confidence * 100)}%, computed from evidence by code.`);
    for (const line of rows) tech.appendChild(h("p", { text: line }));
    const evidence = (card.evidence ?? []).filter((e) => e && e["kind"] !== "nvd_rule" && e["kind"] !== "observation");
    if (evidence.length) {
      tech.appendChild(
        h("ul", {}, ...evidence.slice(0, 6).map((e) => h("li", { text: `${String(e["kind"] ?? "evidence")}: ${String(e["detail"] ?? e["url"] ?? "")}`.slice(0, 200) }))),
      );
    }
  }

  const busy = view.busy.includes(card.finding_id);
  const decision =
    card.status === "pending"
      ? h(
          "div",
          { class: "decide" },
          h("button", { class: "btn btn-dark", type: "button", text: busy ? "Sending…" : "Keep in report", disabled: busy || !view.canDecide, title: view.canDecide ? "" : "Connect the app and turn checking on to decide", on: { click: () => handlers.onDecision(card, "approve") } }),
          h("button", { class: "btn btn-outline", type: "button", text: "Not relevant", disabled: busy || !view.canDecide, on: { click: () => handlers.onDecision(card, "reject") } }),
        )
      : h("div", { class: "decided", text: card.status === "approved" ? "Kept in report" : "Marked not relevant" });

  return h(
    "article",
    { class: "flaw", data: { urgency, status: card.status, finding: card.finding_id } },
    tags,
    h("h2", { text: text.title }),
    h("div", { class: "flaw-meta" }, cve, h("span", { text: text.severityText })),
    h("details", { attrs: open ? { open: "" } : {} }, h("summary", { text: "Technical details" }), tech),
    decision,
  );
}

// ---------------------------------------------------------------------- settings

export interface ScopeView {
  rules: string[];
  granted: Record<string, boolean>;
  syncedAt: string | null;
  syncError: string | null;
}

export interface SettingsView {
  halted: boolean;
  connected: boolean;
  detail: boolean;
  lastCheckedHost: string | null;
  flawCount: number;
  appText: string;
}

export function renderSettings(state: AppState, view: SettingsView, scope: ScopeView, onRemove: (rule: string) => void, onGrant: (rule: string) => void): void {
  const toggle = byId("checking-toggle");
  toggle.setAttribute("aria-checked", String(!view.halted));
  byId("checking-title").textContent = view.halted ? "Checking is off" : "Checking is on";
  byId("checking-help").textContent = view.halted ? "Nothing is read or sent. Turn on to check sites again." : "Turn off to stop reading pages right away.";
  byId("view-simple").setAttribute("aria-pressed", String(!view.detail));
  byId("view-detailed").setAttribute("aria-pressed", String(view.detail));
  const dot = byId("app-dot");
  dot.dataset["on"] = String(view.connected && !view.halted);
  byId("app-status").textContent = view.appText;
  byId("info-version").textContent = chrome.runtime.getManifest().version;
  byId("info-server").textContent = state.session ? `v${state.session.serverVersion}` : "\u2014";
  const tools = byId("tool-list");
  clear(tools);
  for (const name of state.session?.tools ?? []) tools.appendChild(h("li", { text: name }));

  const list = byId("scope-list");
  clear(list);
  for (const rule of scope.rules) {
    const granted = scope.granted[rule] !== false;
    const sub = rule === view.lastCheckedHost ? `Checked, ${view.flawCount} ${view.flawCount === 1 ? "flaw" : "flaws"}` : granted ? "Allowed" : "Chrome access was taken back";
    list.appendChild(
      h(
        "li",
        { class: "rule" },
        h("div", { class: "grow" }, h("div", { class: "rule-name", text: rule }), h("div", { class: "rule-sub", text: sub })),
        granted ? null : h("button", { class: "btn btn-outline btn-sm", type: "button", text: "Allow again", on: { click: () => onGrant(rule) } }),
        h("button", { class: "btn btn-outline btn-sm", type: "button", text: "Remove", attrs: { "aria-label": `Remove ${rule}` }, on: { click: () => onRemove(rule) } }),
      ),
    );
  }
  byId("scope-empty").hidden = scope.rules.length > 0;
}

// ---------------------------------------------------------------------- technical: log and grounding

const KIND_LABEL: Record<StreamItem["kind"], string> = {
  thought: "Thought",
  system: "System",
  tool_call: "Tool call",
  tool_result: "Result",
  telemetry: "Page",
  error: "Error",
  note: "Note",
};

export function renderStream(state: AppState): void {
  const list = byId("stream");
  clear(list);
  for (const item of state.stream) {
    const body: Child[] = [
      h("span", { class: "s-title", text: `${KIND_LABEL[item.kind]}: ${item.title}` }),
      h("span", { text: ` ${timeOf(item.at)}` }),
    ];
    if (item.text) body.push(h("div", { text: item.text }));
    if (item.detail !== undefined && item.detail !== null && Object.keys(item.detail as object).length > 0) {
      let pretty = "";
      try {
        pretty = JSON.stringify(item.detail, null, 2);
      } catch {
        pretty = String(item.detail);
      }
      if (pretty.length > 4000) pretty = `${pretty.slice(0, 4000)}\n... (truncated)`;
      body.push(h("details", {}, h("summary", { text: item.kind === "tool_call" ? "arguments" : "raw result" }), h("pre", { text: pretty })));
    }
    list.appendChild(h("li", {}, ...body));
  }
  byId("stream-empty").hidden = state.stream.length > 0;
  list.hidden = state.stream.length === 0;
}

export function renderGrounding(view: GroundingView): void {
  const host = byId("grounding");
  clear(host);
  host.hidden = false;
  host.appendChild(h("h2", { text: view.headline }));
  host.appendChild(h("p", { class: "muted-text", text: view.provenance }));
  if (view.stamp) host.appendChild(h("p", { class: "muted-text", text: view.stamp }));
  if (view.rows.length > 0) {
    host.appendChild(
      h(
        "table",
        {},
        h("thead", {}, h("tr", {}, ...["", "Made up", "Not applicable", "Applicable", "Recall"].map((t) => h("th", { text: t })))),
        h(
          "tbody",
          {},
          ...view.rows.map((r) => h("tr", {}, h("th", { text: r.label }), h("td", { text: r.fabricated }), h("td", { text: r.inapplicable }), h("td", { text: r.applicable }), h("td", { text: r.recall }))),
        ),
      ),
    );
  }
  if (view.note) host.appendChild(h("p", { class: "muted-text", text: view.note }));
}

// ---------------------------------------------------------------------- print

/** The printable report: filled just before window.print(), hidden on screen. */
export function renderPrint(model: ReportModel, site: string | null, finishedAt: Date | null, now: Date, tamper: TamperTile | null, pending: number): void {
  const host = byId("print-report");
  clear(host);
  host.appendChild(h("h1", { text: `Report for ${site ?? "your site"}` }));
  host.appendChild(h("p", { text: checkedAtText(finishedAt, now) }));
  host.appendChild(h("h2", { text: model.headline }));
  host.appendChild(h("p", { text: model.lede }));
  host.appendChild(h("p", { text: `Flaws: ${model.flaws} (${model.now} fix now, ${model.soon} fix soon, ${model.low} low risk).` }));
  host.appendChild(
    h(
      "table",
      {},
      h("thead", {}, h("tr", {}, ...["Software", "Found", "Safe from", "What to do"].map((t) => h("th", { text: t })))),
      h(
        "tbody",
        {},
        ...model.programs.map((p) =>
          h("tr", {}, h("td", { text: `${p.name}: ${p.note}` }), h("td", { text: p.version ?? "Hidden" }), h("td", { text: p.safeFrom.version ?? "n/a" }), h("td", { text: VERDICT_TEXT[p.verdict] })),
        ),
      ),
    ),
  );
  for (const p of model.programs.filter((x) => x.flaws > 0)) {
    host.appendChild(h("h2", { text: `${p.name} ${p.version ?? ""}`.trim() }));
    host.appendChild(
      h(
        "table",
        {},
        h("tbody", {}, ...p.cards.map((c) => {
          const t = flawText(c);
          return h("tr", {}, h("td", { text: t.cve ?? c.title }), h("td", { text: URGENCY_LABEL[urgencyOf(c)] }), h("td", { text: t.severityText }), h("td", { text: t.title }));
        })),
      ),
    );
  }
  if (tamper) host.appendChild(h("p", { text: `${tamper.title}. ${tamper.text}` }));
  if (pending > 0) host.appendChild(h("p", { text: `${pending} ${pending === 1 ? "flaw has" : "flaws have"} not been reviewed by a person yet.` }));
  host.appendChild(h("p", { text: "Flaws come from NIST's vulnerability database, matched by code. \"Used in real attacks\" means the flaw is in CISA's Known Exploited Vulnerabilities catalog." }));
}
