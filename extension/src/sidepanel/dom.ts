// Tiny DOM helpers. Text always goes through textContent / text nodes, never innerHTML: everything
// the server (and, through it, the inspected page) sends is untrusted (docs/SPEC.md zone Z2).

export type Child = Node | string | number | null | undefined | false;

export interface Props {
  class?: string;
  text?: string;
  title?: string;
  type?: string;
  href?: string;
  target?: string;
  rel?: string;
  disabled?: boolean;
  data?: Record<string, string>;
  attrs?: Record<string, string>;
  on?: { [K in keyof HTMLElementEventMap]?: (event: HTMLElementEventMap[K]) => void };
}

export function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Props = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (props.class) el.className = props.class;
  if (props.text !== undefined) el.textContent = props.text;
  if (props.title) el.title = props.title;
  if (props.disabled !== undefined && "disabled" in el) (el as HTMLButtonElement).disabled = props.disabled;
  if (props.type && "type" in el) (el as HTMLButtonElement).type = props.type as "button" | "submit" | "reset";
  if (props.href && el instanceof HTMLAnchorElement) el.href = props.href;
  if (props.target && el instanceof HTMLAnchorElement) el.target = props.target;
  if (props.rel && el instanceof HTMLAnchorElement) el.rel = props.rel;
  for (const [key, value] of Object.entries(props.data ?? {})) el.dataset[key] = value;
  for (const [key, value] of Object.entries(props.attrs ?? {})) el.setAttribute(key, value);
  for (const [name, handler] of Object.entries(props.on ?? {})) {
    el.addEventListener(name, handler as EventListener);
  }
  append(el, children);
  return el;
}

export function append(parent: Node, children: readonly Child[]): void {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    parent.appendChild(typeof child === "object" ? child : document.createTextNode(String(child)));
  }
}

export function clear(el: Element): void {
  while (el.firstChild) el.removeChild(el.firstChild);
}

export function byId<T extends HTMLElement = HTMLElement>(id: string): T {
  const el = document.getElementById(id);
  if (!el) throw new Error(`missing element #${id}`);
  return el as T;
}

export function toast(message: string, tone: "info" | "good" | "bad" = "info"): void {
  const host = document.getElementById("toasts");
  if (!host) return;
  const el = h("div", { class: "toast", text: message, data: { tone } });
  host.appendChild(el);
  setTimeout(() => el.remove(), tone === "bad" ? 6000 : 3200);
}

export function timeOf(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? ""
    : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = h("a", { attrs: { download: filename }, href: url });
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}
