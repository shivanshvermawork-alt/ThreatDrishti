// Developer-only preview: serves extension/dist/ and injects dev/stub.js so the side panel can be
// opened in an ordinary browser tab, with a fake `chrome` API and a scripted fake backend.
// Nothing here ships in the extension (dist/ does not contain dev/), and no real backend is used.
//
//   npm run build && node dev/preview-server.mjs          then open http://localhost:5179/

import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { dirname, extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const dist = join(root, "dist");
const port = Number(process.env.PORT ?? 5179);
const types = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".png": "image/png", ".map": "application/json" };

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", `http://localhost:${port}`);
  try {
    if (url.pathname === "/" || url.pathname === "/sidepanel.html") {
      const html = (await readFile(join(dist, "sidepanel.html"), "utf8")).replace(
        '<script src="sidepanel.js"></script>',
        '<script src="/dev-stub.js"></script>\n    <script src="sidepanel.js"></script>',
      );
      res.writeHead(200, { "Content-Type": "text/html" }).end(html);
      return;
    }
    if (url.pathname === "/dev-stub.js") {
      const stub = await readFile(join(root, "dev", "stub.js"));
      res.writeHead(200, { "Content-Type": "text/javascript" }).end(stub);
      return;
    }
    const file = normalize(join(dist, url.pathname));
    if (!file.startsWith(dist)) throw new Error("outside dist");
    const body = await readFile(file); // read first: a missing file must not leave a half-sent response
    res.writeHead(200, { "Content-Type": types[extname(file)] ?? "application/octet-stream" }).end(body);
  } catch {
    if (!res.headersSent) res.writeHead(404);
    res.end("not found");
  }
}).listen(port, "127.0.0.1", () => console.log(`preview on http://localhost:${port}/`));
