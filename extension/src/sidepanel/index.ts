// Side-panel entry point: wires the WebSocket client to the UI.

import { ReactStreamClient } from "./connection";
import { Ui } from "./ui";

const ui = new Ui();

const client = new ReactStreamClient({
  onStatus: (status, detail) => ui.setStatus(status, detail),
  onMessage: (direction, envelope) => ui.addMessage(direction, envelope),
  onHelloAck: (payload) => ui.setSession(payload),
  onNote: (text, level) => ui.addNote(text, level),
});

ui.onReconnect(() => client.reconnectNow());
window.addEventListener("pagehide", () => client.stop());

client.start();
