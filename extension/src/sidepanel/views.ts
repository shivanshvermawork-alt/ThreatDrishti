// Rendering of the side-panel views from AppState. Pure DOM building, no network, no storage.

import type { ReviewCardPayload } from "../shared/protocol";
import { clear, h, timeOf, byId, type Child } from "./dom";
import {
  SEVERITY_ORDER,
  TOP_PER_GROUP,
  countByStatus,
  filterCards,
  formatCvss,
  formatTimestamp,
  groupBySeverity,
  isCveId,
  normalizeSeverity,
  type SeverityGroup,
  type StatusFilter,
} from "./grouping";
import type { GroundingView } from "./grounding";
import { SEVERITY_ICON, type SafetyItem, type SummaryStrip } from "./chrome-ui";
import { plainSummary } from "./plain";
import type { WizardState } from "./wizard";
import { barGeometry } from "./rangebar";
import { EPSS_EXPLAINER, KEV_EXPLAINER, comparatorFor, riskBadges, topRisks, type SortMode } from "./risk";
import { cardList, type AppState, type StreamItem } from "./store";

// ---------------------------------------------------------------------- header, meter, stream

const STATUS_LABEL: Record<AppState["conn"]["status"], string> = {
  connecting: "Connecting",
  connected: "Connected",
  disconnected: "Disconnected",
  unauthorized: "Not paired",
  halted: "HALTED",
};

export function renderHeader(state: AppState): void {
  const status = byId("status");
  status.dataset["state"] = state.conn.status;
  byId("status-label").textContent = STATUS_LABEL[state.conn.status];
  status.title = state.conn.detail;
  byId("status-detail").textContent = state.conn.detail;

  const target = byId("meta-target");
  target.textContent = state.target ?? "—";
  target.title = state.run.url ?? "";
  byId("rounds-used").textContent = String(Math.min(state.run.round, state.run.maxRounds));
  byId("rounds-max").textContent = String(state.run.maxRounds);
  byId("meta-project").textContent = state.session?.projectId ?? "—";

  const halted = state.halted.halted;
  document.querySelector<HTMLElement>(".app")!.dataset["halted"] = String(halted);
  byId("halt-banner").hidden = !halted;
  if (halted) {
    byId("halt-detail").textContent = `Capture and the connection are stopped${state.halted.at ? ` (${timeOf(state.halted.at)})` : ""}. Nothing is captured or sent until you re-arm.`;
  }
  byId("rearm").hidden = !halted;
  byId("kill").hidden = halted;
  byId("kill-hint").textContent = halted
    ? "Stays halted across restarts until you re-arm."
    : "Stops capture, closes the connection, clears live data.";

  byId("info-session").textContent = state.session?.sessionId ?? "—";
  byId("info-server").textContent = state.session ? `v${state.session.serverVersion}` : "—";
  const tools = byId("tool-list");
  clear(tools);
  const names = state.session?.tools ?? [];
  if (names.length === 0) tools.appendChild(h("li", { class: "chip chip-empty", text: "available after handshake" }));
  for (const name of names) tools.appendChild(h("li", { class: "chip", text: name }));
}

export function renderMeter(state: AppState): void {
  const { run } = state;
  const last = [...run.confidence].reverse().find((point) => point.value !== null);
  const value = last?.value ?? null;
  const percent = value === null ? 0 : Math.round(value * 100);
  const met = value !== null && value >= run.threshold;

  const meter = byId("meter");
  meter.setAttribute("aria-valuenow", String(percent));
  const fill = byId("meter-fill");
  fill.style.width = `${percent}%`;
  fill.dataset["met"] = String(met);
  byId("meter-threshold").style.left = `calc(${Math.round(run.threshold * 100)}% - 1px)`;
  byId("meter-value").textContent = value === null ? "—" : `${percent}%`;
  byId("meter-note").textContent =
    run.state === "idle"
      ? "waiting for the agent"
      : value === null
        ? "no hypothesis scored yet"
        : met
          ? `at or above the ${Math.round(run.threshold * 100)}% stop threshold`
          : `below the ${Math.round(run.threshold * 100)}% stop threshold`;

  const chip = byId("run-state");
  chip.textContent =
    run.state === "running" ? `running, round ${run.round}/${run.maxRounds}` : run.state === "finished" ? `finished${run.stopReason ? `: ${run.stopReason}` : ""}${run.incomplete ? " (INCOMPLETE)" : ""}` : "idle";
  chip.dataset["tone"] = run.incomplete ? "bad" : run.state === "running" ? "warn" : run.stopReason === "converged" ? "good" : "";

  const steps = byId("meter-steps");
  clear(steps);
  for (let round = 1; round <= run.maxRounds; round += 1) {
    const point = run.confidence.find((c) => c.round === round);
    const v = point?.value ?? null;
    const bar = h("div", { class: "bar" });
    bar.style.height = v === null ? "3px" : `${Math.max(6, Math.round(v * 100))}%`;
    steps.appendChild(
      h(
        "li",
        {
          class: "step",
          data: { state: point ? "done" : "todo", met: String(v !== null && v >= run.threshold) },
          title: point ? `Round ${round}: ${v === null ? "no score" : `${Math.round(v * 100)}%`}, ${point.openHypotheses} open hypothesis(es)` : `Round ${round}`,
        },
        bar,
        h("span", { class: "step-label", text: String(round) }),
      ),
    );
  }
}

const KIND_LABEL: Record<StreamItem["kind"], string> = {
  thought: "Thought",
  system: "System",
  tool_call: "Tool call",
  tool_result: "Result",
  telemetry: "Telemetry",
  error: "Error",
  note: "Note",
};

function streamItem(item: StreamItem): HTMLElement {
  const head = h(
    "div",
    { class: "item-head" },
    h("span", { text: item.title, title: KIND_LABEL[item.kind] }),
    item.kind === "tool_call" ? h("span", { class: "chip", text: "call" }) : null,
    item.kind === "tool_result" && item.status ? h("span", { class: "chip", text: item.status, data: { tone: item.status === "ok" ? "good" : "bad" } }) : null,
    h("span", { class: "time", text: timeOf(item.at) }),
  );
  const body: Child[] = [head];
  if (item.text) body.push(h("div", { class: "item-text", text: item.text }));
  if (item.detail !== undefined && item.detail !== null && Object.keys(item.detail as object).length > 0) {
    let pretty = "";
    try {
      pretty = JSON.stringify(item.detail, null, 2);
    } catch {
      pretty = String(item.detail);
    }
    if (pretty.length > 6000) pretty = `${pretty.slice(0, 6000)}\n... (truncated)`;
    body.push(
      h("details", {}, h("summary", { text: item.kind === "tool_call" ? "arguments" : "raw result" }), h("pre", { text: pretty })),
    );
  }
  return h("li", { class: "item", data: { kind: item.kind, status: item.status ?? "" } }, ...body);
}

export function renderStream(state: AppState, hideSystem: boolean, simple = false): void {
  const list = byId("stream");
  const nearBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
  clear(list);
  // Simple view hides the raw reasoning and tool arguments; Detailed shows everything.
  const items = state.stream.filter(
    (i) =>
      !(hideSystem && i.kind === "system") && !(simple && (i.kind === "thought" || i.kind === "tool_call")),
  );
  for (const item of items) list.appendChild(streamItem(item));
  byId("stream-empty").hidden = state.stream.length > 0;
  list.hidden = state.stream.length === 0;
  if (nearBottom) list.scrollTop = list.scrollHeight;
}

export function renderGrounding(view: GroundingView): void {
  const host = byId("grounding");
  clear(host);
  host.hidden = false;
  host.appendChild(h("div", { class: "card-head" }, h("h2", { text: view.headline, attrs: { id: "grounding-title" } })));
  host.appendChild(h("p", { class: "muted small", text: view.provenance }));
  if (view.stamp) host.appendChild(h("p", { class: "stamp", text: view.stamp.toUpperCase() }));
  if (view.rows.length > 0) {
    host.appendChild(
      h(
        "table",
        { class: "mini-table" },
        h("thead", {}, h("tr", {}, ...["", "Fabricated", "Not applicable", "Applicable", "Recall"].map((t) => h("th", { text: t })))),
        h(
          "tbody",
          {},
          ...view.rows.map((r) =>
            h("tr", {}, h("th", { text: r.label }), h("td", { text: r.fabricated }), h("td", { text: r.inapplicable }), h("td", { text: r.applicable }), h("td", { text: r.recall })),
          ),
        ),
      ),
    );
  }
  if (view.note) host.appendChild(h("p", { class: "muted small", text: view.note }));
}

// ---------------------------------------------------------------------- review

export interface ReviewHandlers {
  onDecision(card: ReviewCardPayload, decision: "approve" | "reject"): void;
}

export interface ReviewUi {
  detail: boolean; // Detailed view; false is the Simple view
  sort: SortMode;
  filter: StatusFilter;
  expanded: Set<string>; // severities whose full list is shown
  canDecide: boolean; // connected and not halted
}

function bound(check: { bound: string; limit: string; satisfied: boolean | null }): HTMLElement {
  return h("li", {
    class: "bound",
    text: `${check.bound} ${check.limit}`,
    data: { ok: check.satisfied === null ? "unknown" : String(check.satisfied) },
  });
}

function barFill(percent: number): HTMLElement {
  const fill = h("div");
  fill.style.width = `${percent}%`;
  return fill;
}

/** Version-vs-range bar: text labels and a hatched zone, so it never relies on colour alone. */
/** KEV and EPSS badges: text and an icon carry the meaning, colour only reinforces it. */
export function renderRiskBadges(card: ReviewCardPayload): HTMLElement {
  const badges = riskBadges(card);
  const kev = h("span", {
    class: "risk-badge",
    text: `${badges.kev.tone === "alert" ? "\u26A0 " : ""}${badges.kev.label}`,
    title: `${card.risk_explainers?.kev ?? KEV_EXPLAINER} ${badges.kev.text}.`,
    data: { tone: badges.kev.tone, kind: "kev" },
  });
  const epss = h(
    "span",
    {
      class: "risk-badge",
      title: `${card.risk_explainers?.epss ?? EPSS_EXPLAINER} ${badges.epss.text}.`,
      data: { tone: badges.epss.tone, kind: "epss" },
    },
    badges.epss.percent === null ? null : h("span", { class: "epss-meter", attrs: { "aria-hidden": "true" } }, epssFill(badges.epss.percent)),
    badges.epss.label,
  );
  return h("div", { class: "risk-row" }, kev, epss);
}

function epssFill(percent: number): HTMLElement {
  const fill = h("span");
  fill.style.width = `${percent}%`;
  return fill;
}

/** "Top risks": the few pending findings that matter first, with a plain statement when there is no data. */
export function renderTopRisks(state: AppState, ui: ReviewUi, handlers: ReviewHandlers): void {
  const host = byId("top-risks");
  clear(host);
  const cards = cardList(state);
  const top = topRisks(cards);
  host.hidden = cards.filter((c) => c.status === "pending").length === 0;
  if (host.hidden) return;
  host.appendChild(h("h2", { text: "Top risks" }));
  if (top.length === 0) {
    host.appendChild(
      h("p", { class: "muted small", text: "No CISA KEV or EPSS data is loaded for these findings, so they are ordered by CVSS. Load it with: python -m app.nvd sync-risk" }),
    );
    return;
  }
  host.appendChild(h("p", { class: "muted small", text: "Ordered by: in the CISA KEV catalog, then EPSS percentile, then CVSS. This is an order, not a verdict." }));
  for (const card of top) host.appendChild(reviewCard(card, ui, state.busy.includes(card.finding_id), handlers));
}

export function renderRangeBar(card: ReviewCardPayload): HTMLElement | null {
  const bar = card.range_bar;
  const shapes = barGeometry(bar);
  if (!bar || shapes.length === 0) return null;
  const rows = shapes.map((shape) => {
    const zone = h("div", { class: "rbar-zone", title: "affected range (NVD)" });
    zone.style.left = `${shape.leftPct}%`;
    zone.style.width = `${shape.widthPct}%`;
    const marker = h("div", { class: "rbar-marker", title: `observed ${bar.observed}` }, h("span", { text: "▲" }));
    marker.style.left = `${shape.markerPct}%`;
    return h(
      "div",
      { class: "rbar-row" },
      h("div", { class: "rbar-track", data: { openStart: String(shape.openStart), openEnd: String(shape.openEnd) } }, zone, marker),
      h(
        "div",
        { class: "rbar-labels" },
        h("span", { text: shape.lowerLabel }),
        h("strong", { class: "rbar-observed", text: `observed ${bar.observed}` }),
        h("span", { text: shape.upperLabel }),
      ),
    );
  });
  return h(
    "div",
    { class: "rbar", attrs: { role: "img", "aria-label": bar.text } },
    h("div", { class: "rbar-title", text: "Observed version vs affected range" }),
    ...rows,
    h("p", { class: "rbar-text", text: `${bar.text} (schematic, not to scale)` }),
  );
}

function evidenceLine(item: Record<string, unknown>): HTMLElement {
  const kind = String(item["kind"] ?? "evidence");
  const detail = String(item["detail"] ?? item["url"] ?? "");
  const source = item["source"] ? ` [${String(item["source"])}]` : "";
  return h("li", {}, h("strong", { text: `${kind}: ` }), `${detail}${source}`);
}

export function reviewCard(card: ReviewCardPayload, ui: ReviewUi, busy: boolean, handlers: ReviewHandlers): HTMLElement {
  const severity = normalizeSeverity(card.severity);
  const percent = Math.round(card.confidence * 100);
  const cve = isCveId(card.cve_id)
    ? h("a", { class: "cve", text: card.cve_id, href: `https://nvd.nist.gov/vuln/detail/${card.cve_id}`, target: "_blank", rel: "noopener noreferrer", title: "Open the NVD record" })
    : h("span", { class: "cve", text: card.cve_id ?? card.title });

  const rule = card.matched_rule;
  const facts = h("dl", { class: "facts" });
  const fact = (label: string, ...value: Child[]): void => {
    facts.appendChild(h("div", { class: "fact" }, h("dt", { text: label }), h("dd", {}, ...value)));
  };
  fact(
    "Matched rule",
    rule ? rule.summary : "not recorded",
    rule && rule.checks.length ? h("ul", { class: "bounds" }, ...rule.checks.map(bound)) : null,
  );
  fact("NVD data", formatTimestamp(card.nvd_data_as_of));
  if (card.target_url) fact("Seen at", card.target_url);
  fact(
    "Fix",
    card.fixed_in?.text ?? "unknown",
    h("div", { class: "caveat", text: card.distro_caveat ?? "" }),
  );

  const evidence = (card.evidence ?? []).filter((e) => e && e["kind"] !== "nvd_rule" && e["kind"] !== "observation");
  const more = h(
    "details",
    { class: "more-info" },
    h("summary", { text: `Evidence (${evidence.length}) and description` }),
    evidence.length ? h("ul", { class: "evidence" }, ...evidence.map(evidenceLine)) : h("p", { class: "muted small", text: "No further evidence recorded." }),
    h("p", { class: "desc", text: card.description }),
  );

  const decided = card.status !== "pending";
  const actions = h(
    "div",
    { class: "rcard-actions" },
    decided
      ? h("span", { class: "decided", text: card.status === "approved" ? "Approved" : "Rejected", data: { status: card.status } })
      : null,
    !decided
      ? h("button", {
          class: "btn btn-reject",
          type: "button",
          text: "Reject",
          disabled: busy || !ui.canDecide,
          title: ui.canDecide ? "" : "Connect (and re-arm) to review",
          on: { click: () => handlers.onDecision(card, "reject") },
        })
      : null,
    !decided
      ? h("button", {
          class: "btn btn-approve",
          type: "button",
          text: busy ? "Sending…" : "Approve",
          disabled: busy || !ui.canDecide,
          title: ui.canDecide ? "" : "Connect (and re-arm) to review",
          on: { click: () => handlers.onDecision(card, "approve") },
        })
      : null,
  );

  return h(
    "article",
    {
      class: "rcard",
      data: { severity, status: card.status, finding: card.finding_id },
      attrs: { tabindex: "0", "aria-label": `${card.cve_id ?? card.title}, ${severity} severity, ${card.status}` },
    },
    h(
      "div",
      { class: "rcard-top" },
      cve,
      h("span", { class: "sev-chip", text: `${SEVERITY_ICON[severity]} ${severity}`, data: { severity } }),
      h("span", { class: "cvss" }, h("small", { text: "CVSS" }), formatCvss(card.cvss_v3_score)),
    ),
    h("div", { class: "product", text: `${card.technology ?? "unknown"} ${card.version ?? ""}`.trim() }),
    renderRiskBadges(card),
    ...(ui.detail ? [facts, renderRangeBar(card)] : [simpleBody(card)]),
    h(
      "div",
      { class: "conf", title: "Confidence is computed from evidence by code, never by the model" },
      h("div", { class: "conf-bar", data: { low: String(card.below_threshold) } }, barFill(percent)),
      h("span", { text: `${percent}%` }),
      card.below_threshold ? h("span", { class: "chip", text: "below threshold", data: { tone: "warn" } }) : null,
    ),
    ui.detail ? more : null,
    actions,
  );
}

/** Simple view: plain language, risk, fix. Built from stored fields (see plain.ts). */
function simpleBody(card: ReviewCardPayload): HTMLElement {
  const s = plainSummary(card);
  return h(
    "div",
    { class: "simple" },
    h("p", { class: "simple-headline", text: s.headline }),
    h("p", { class: "simple-what", text: s.what }),
    s.explanation ? h("p", { class: "simple-why", text: s.explanation }) : null,
    s.risk ? h("p", { class: "simple-risk", text: `\u26A0 ${s.risk}` }) : null,
    h("p", { class: "simple-fix" }, h("strong", { text: "Fix: " }), s.fix),
    h("p", { class: "caveat", text: s.caveat }),
  );
}

function groupSection(group: SeverityGroup, ui: ReviewUi, state: AppState, handlers: ReviewHandlers): HTMLElement {
  const expanded = ui.expanded.has(group.severity);
  const shown = expanded ? [...group.top, ...group.rest] : group.top;
  const list = h("div", { class: "group-list" }, ...shown.map((c) => reviewCard(c, ui, state.busy.includes(c.finding_id), handlers)));
  const section = h(
    "section",
    { class: "group", data: { severity: group.severity } },
    h(
      "div",
      { class: "group-head" },
      h("span", { class: "sev-icon", text: SEVERITY_ICON[group.severity], attrs: { "aria-hidden": "true" } }),
      h("h2", { text: group.severity }),
      h("span", { class: "chip", text: `${group.total}` }),
      group.rest.length ? h("span", { class: "muted small", text: expanded ? "all shown" : `top ${group.top.length} by ${ui.sort}` }) : null,
    ),
    list,
  );
  if (group.rest.length) {
    section.appendChild(
      h("button", {
        class: "btn btn-ghost more",
        type: "button",
        text: expanded ? "Show top only" : `Show ${group.rest.length} more`,
        on: {
          click: () => {
            if (expanded) ui.expanded.delete(group.severity);
            else ui.expanded.add(group.severity);
            renderReview(state, ui, handlers);
          },
        },
      }),
    );
  }
  return section;
}

export function renderReview(state: AppState, ui: ReviewUi, handlers: ReviewHandlers): void {
  const all = cardList(state);
  const counts = countByStatus(all);
  byId("count-pending").textContent = String(counts.pending);
  byId("count-approved").textContent = String(counts.approved);
  byId("count-rejected").textContent = String(counts.rejected);
  const badge = byId("review-badge");
  badge.hidden = counts.pending === 0;
  badge.textContent = String(counts.pending);
  for (const button of document.querySelectorAll<HTMLButtonElement>(".seg-btn")) {
    button.setAttribute("aria-pressed", String(button.dataset["filter"] === ui.filter));
  }
  (byId("export-md") as HTMLButtonElement).disabled = counts.approved === 0;
  (byId("export-json") as HTMLButtonElement).disabled = counts.approved === 0;

  renderTopRisks(state, ui, handlers);
  (byId("sort-mode") as HTMLSelectElement).value = ui.sort;
  const host = byId("review-groups");
  clear(host);
  const visible = filterCards(all, ui.filter);
  const note = byId("review-note");
  if (all.length === 0) {
    note.textContent = "";
    host.appendChild(
      h(
        "div",
        { class: "empty" },
        h("p", {}, h("strong", { text: "Nothing to review yet" })),
        h("p", { class: "muted small", text: "Findings appear here after the agent has matched an observed version against NVD. Nothing is reported or exported until you approve it." }),
      ),
    );
    return;
  }
  note.textContent = `${visible.length} shown. Each group lists the highest CVSS first. A match means the observed version lies in an affected range, not that the target is exploitable.`;
  if (visible.length === 0) {
    host.appendChild(h("div", { class: "empty compact" }, h("p", { class: "muted", text: `No ${ui.filter === "all" ? "" : `${ui.filter} `}findings.` })));
    return;
  }
  for (const group of groupBySeverity(visible, TOP_PER_GROUP, comparatorFor(ui.sort))) host.appendChild(groupSection(group, ui, state, handlers));
}

// ---------------------------------------------------------------------- summary, wizard, help

export function renderSummaryStrip(strip: SummaryStrip): void {
  const host = byId("summary-strip");
  clear(host);
  host.appendChild(h("span", { class: "sum-item", title: "Site", text: strip.site }));
  host.appendChild(h("span", { class: "sum-item", text: `Rounds ${strip.rounds}` }));
  host.appendChild(h("span", { class: "sum-item", text: `Confidence ${strip.confidence}` }));
  const findings = h("span", { class: "sum-findings", attrs: { role: "list", "aria-label": "Findings by severity" } });
  if (strip.findings.length === 0) findings.appendChild(h("span", { class: "sum-item muted", text: "No findings" }));
  for (const f of strip.findings) {
    findings.appendChild(
      h("span", { class: "sum-sev", data: { severity: f.severity }, attrs: { role: "listitem" }, text: `${f.icon} ${f.label} ${f.count}` }),
    );
  }
  host.appendChild(findings);
  host.appendChild(h("span", { class: "sum-kill", data: { armed: String(strip.killSwitch.armed) }, text: `${strip.killSwitch.armed ? "\u25CF" : "\u25A0"} ${strip.killSwitch.text}` }));
}

export interface WizardHandlers {
  onPair(code: string): void;
  onAddScope(site: string): void;
  onOpenTab(tab: string): void;
  onDismiss(): void;
}

export function renderWizard(
  wizard: WizardState,
  handlers: WizardHandlers,
  message: { text: string; tone: "bad" | "info" } | null,
): void {
  const host = byId("wizard");
  clear(host);
  host.hidden = !wizard.visible;
  if (!wizard.visible) return;
  host.appendChild(
    h(
      "div",
      { class: "card-head" },
      h("h2", { text: "Getting started", attrs: { id: "wizard-title" } }),
      h("button", { class: "btn btn-ghost", type: "button", text: "Hide", title: "You can still find everything in the tabs", on: { click: handlers.onDismiss } }),
    ),
  );
  host.appendChild(
    h(
      "ol",
      { class: "wizard-steps", attrs: { "aria-label": `Setup progress: ${wizard.doneCount} of ${wizard.steps.length} done` } },
      ...wizard.steps.map((step, index) =>
        h(
          "li",
          { class: "wizard-step", data: { status: step.status }, attrs: step.status === "current" ? { "aria-current": "step" } : {} },
          h("span", { class: "wizard-mark", text: step.status === "done" ? "\u2713" : String(index + 1), attrs: { "aria-hidden": "true" } }),
          h("span", { class: "wizard-title", text: step.title }),
          h("span", { class: "sr-only", text: ` (${step.status === "done" ? "done" : step.status === "current" ? "current step" : "later"})` }),
        ),
      ),
    ),
  );
  const current = wizard.steps.find((s) => s.status === "current");
  if (!current) return;
  host.appendChild(h("p", { class: "wizard-hint", text: current.hint }));
  if (current.id === "connect") {
    const input = h("input", { class: "input code-input", type: "text", attrs: { id: "wiz-code", autocomplete: "off", inputmode: "text", maxlength: "12", placeholder: "ABCD-2345", spellcheck: "false", "aria-label": "Pairing code" } });
    const submit = (): void => handlers.onPair(input.value);
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    host.appendChild(h("div", { class: "inline-form" }, input, h("button", { class: "btn btn-primary", type: "button", text: "Connect", on: { click: submit } })));
  } else if (current.id === "scope") {
    const input = h("input", { class: "input", type: "text", attrs: { id: "wiz-site", autocomplete: "off", placeholder: "example.com", spellcheck: "false", "aria-label": "Site to add" } });
    const submit = (): void => handlers.onAddScope(input.value);
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
    host.appendChild(h("div", { class: "inline-form" }, input, h("button", { class: "btn btn-primary", type: "button", text: "Add site", on: { click: submit } })));
  } else if (current.id === "review") {
    host.appendChild(h("button", { class: "btn btn-primary", type: "button", text: "Go to Review", on: { click: () => handlers.onOpenTab("review") } }));
  }
  if (message) host.appendChild(h("p", { class: "wizard-msg", data: { tone: message.tone }, text: message.text, attrs: { role: "alert" } }));
}

export function renderHelp(items: SafetyItem[]): void {
  const host = byId("safety-list");
  clear(host);
  for (const item of items) {
    host.appendChild(
      h(
        "li",
        { class: "safety-item", data: { ok: String(item.ok) } },
        h("details", {}, h("summary", {}, h("span", { class: "safety-mark", text: item.ok ? "\u2713" : "\u2715", attrs: { "aria-hidden": "true" } }), ` ${item.label}`), h("p", { class: "muted small", text: item.detail })),
      ),
    );
  }
}

export function renderSkeleton(visible: boolean): void {
  byId("review-skeleton").hidden = !visible;
}

// ---------------------------------------------------------------------- scope

export interface ScopeView {
  rules: string[];
  granted: Record<string, boolean>;
  syncedAt: string | null;
  syncError: string | null;
}

export function renderScope(view: ScopeView, onRemove: (rule: string) => void, onGrant: (rule: string) => void): void {
  const list = byId("scope-list");
  clear(list);
  for (const rule of view.rules) {
    const granted = view.granted[rule] !== false;
    list.appendChild(
      h(
        "li",
        { class: "rule" },
        h("span", { class: "name", text: rule }),
        h("span", { class: "chip", text: granted ? "browser access granted" : "no browser access", data: { tone: granted ? "good" : "warn" } }),
        granted ? null : h("button", { class: "btn btn-ghost", type: "button", text: "Grant", on: { click: () => onGrant(rule) } }),
        h("button", { class: "btn btn-ghost", type: "button", text: "Remove", attrs: { "aria-label": `Remove ${rule}` }, on: { click: () => onRemove(rule) } }),
      ),
    );
  }
  byId("scope-empty").hidden = view.rules.length > 0;
  const sync = byId("scope-sync");
  sync.textContent = view.syncError ? "not synced" : view.syncedAt ? "synced with backend" : "not synced";
  sync.dataset["tone"] = view.syncError ? "bad" : view.syncedAt ? "good" : "warn";
  sync.title = view.syncError ?? (view.syncedAt ? `Backend accepted this list at ${formatTimestamp(view.syncedAt)}` : "");
}

export { SEVERITY_ORDER };
